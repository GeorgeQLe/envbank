import assert from "node:assert/strict";
import test from "node:test";
import { TestDevice, TestService, testBlob } from "./testing.ts";

async function vault(): Promise<{ service: TestService; owner: TestDevice }> {
  const service = new TestService();
  const owner = await TestDevice.create(service, "owner");
  await owner.createVault();
  return { service, owner };
}

async function expectError(response: Response, status: number, error: string): Promise<void> {
  assert.deepEqual([response.status, await response.json()], [status, { error }]);
}

test("health check and unknown routes", async () => {
  const { service } = await vault();
  assert.deepEqual(await (await service.fetch("/healthz")).json(), { status: "ok" });
  await expectError(await service.fetch("/v1/other"), 404, "not found");
  await expectError(await service.fetch("/v1/vaults/missing/records"), 404, "vault not found");
});

test("vault creation requires a name and valid device keys", async () => {
  const service = new TestService();
  const device = await TestDevice.create(service, "owner");
  for (const value of [{}, { name: "x" }, { name: "x", device: { ...device.publicKeys(), signing_public: "AA" } }]) {
    const response = await service.fetch("/v1/vaults", { method: "POST", body: JSON.stringify(value) });
    await expectError(response, 400, "vault and device fields are required");
  }
});

test("records round trip with optimistic revisions and survive a restart", async () => {
  const { service, owner } = await vault();
  const created = await owner.request("PUT", "/records/one", { expected_revision: 0, blob: testBlob(1) });
  assert.equal(created.status, 200);
  assert.equal((await created.json() as { revision: number }).revision, 1);
  await expectError(await owner.request("PUT", "/records/one", { expected_revision: 0, blob: testBlob(2) }),
    409, "record revision conflict");
  await expectError(await owner.request("PUT", "/records/one", { expected_revision: 1, blob: { version: 2 } }),
    400, "invalid record update");
  service.restart(owner.vaultID);
  const records = await (await owner.request("GET", "/records")).json() as Array<Record<string, unknown>>;
  assert.equal(records.length, 1);
  assert.deepEqual([records[0].id, records[0].revision, records[0].blob], ["one", 1, testBlob(1)]);
});

test("vault objects can be written, read and deleted at the expected revision", async () => {
  const { owner } = await vault();
  const modified_at = "2026-08-16T20:00:00Z";
  assert.equal((await owner.request("PUT", "/objects/a", { expected_revision: 0, blob: testBlob(), modified_at })).status, 200);
  assert.equal((await owner.request("GET", "/objects/a")).status, 200);
  await expectError(await owner.request("DELETE", "/objects/a", { expected_revision: 2 }), 409, "vault object revision conflict");
  assert.equal((await owner.request("DELETE", "/objects/a", { expected_revision: 1 })).status, 204);
  await expectError(await owner.request("GET", "/objects/a"), 404, "vault object not found");
});

test("requests need a current signature from a known device", async () => {
  const { service, owner } = await vault();
  const path = `/v1/vaults/${owner.vaultID}/records`;
  const send = (headers: Record<string, string>) => service.fetch(path, { headers });
  await expectError(await send({}), 401, "unknown device");
  const signed = await owner.headers("GET", path, "");
  await expectError(await send({ ...signed, "X-EnvBank-Device": "other" }), 401, "unknown device");
  await expectError(await send(await owner.headers("PUT", path, "")), 401, "invalid request signature");
  await expectError(await send(await owner.headers("GET", path, "", Date.now() - 6 * 60_000)), 401, "invalid request timestamp");
  assert.equal((await send(signed)).status, 200);
});

test("a request nonce is accepted once", async () => {
  const { service, owner } = await vault();
  const path = `/v1/vaults/${owner.vaultID}/records`;
  const headers = await owner.headers("GET", path, "");
  assert.equal((await service.fetch(path, { headers })).status, 200);
  await expectError(await service.fetch(path, { headers }), 401, "request nonce already used");
});

test("a request body over 1 MiB is refused", async () => {
  const { owner } = await vault();
  await expectError(await owner.request("PUT", "/records/big", { expected_revision: 0, blob: testBlob(1, 1 << 20) }),
    413, "request body too large");
});

test("an invited device gains access on approval and loses it on revocation", async () => {
  const { service, owner } = await vault();
  const phone = await TestDevice.create(service, "phone");
  phone.vaultID = owner.vaultID;
  const invited = await service.fetch(`/v1/vaults/${owner.vaultID}/invitations`, {
    method: "POST", body: JSON.stringify({ version: 1, ...phone.publicKeys() }),
  });
  assert.equal(invited.status, 201);
  const { device } = await invited.json() as { device: { id: string; fingerprint: string } };
  phone.id = device.id;
  assert.equal((await phone.request("GET", "/records")).status, 401);
  assert.equal((await phone.request("GET", `/invitations/${phone.id}`)).status, 200);

  const approval = { version: 1, device_id: device.id, fingerprint: device.fingerprint,
    envelope: { version: 1, ephemeral_key: owner.wrappingPublic, blob: testBlob() } };
  await expectError(await owner.request("POST", `/invitations/${phone.id}/approve`, { ...approval, fingerprint: "0" }),
    400, "invitation transition binding mismatch");
  assert.equal((await owner.request("POST", `/invitations/${phone.id}/approve`, approval)).status, 200);
  assert.equal((await phone.request("GET", "/records")).status, 200);

  await expectError(await owner.request("DELETE", "/devices/unknown"), 404, "device not found");
  assert.equal((await owner.request("DELETE", `/devices/${phone.id}`)).status, 200);
  await expectError(await phone.request("GET", "/records"), 401, "device revoked");
  await expectError(await owner.request("DELETE", `/devices/${owner.id}`), 409, "cannot revoke final active device");
});

test("access events are listed newest first in pages", async () => {
  const { owner } = await vault();
  await owner.request("GET", "/records");
  await owner.request("GET", "/devices");
  const first = await (await owner.request("GET", "/access-events?limit=1")).json() as
    { events: Array<{ operation: string }>; next_cursor: string };
  assert.deepEqual(first.events.map((event) => event.operation), ["device_list"]);
  const second = await (await owner.request("GET", `/access-events?limit=1&before=${first.next_cursor}`)).json() as typeof first;
  assert.deepEqual(second.events.map((event) => event.operation), ["record_list"]);
  await expectError(await owner.request("GET", "/access-events?limit=0"), 400, "limit must be between 1 and 500");
});

test("denied requests are recorded like the Go service records them", async () => {
  const { service, owner } = await vault();
  const phone = await TestDevice.create(service, "phone");
  phone.vaultID = owner.vaultID;
  const enrolled = await service.fetch(`/v1/vaults/${owner.vaultID}/enrollments`, {
    method: "POST", body: JSON.stringify(phone.publicKeys()),
  });
  phone.id = (await enrolled.json() as { device: { id: string } }).device.id;
  const path = `/v1/vaults/${owner.vaultID}/records`;
  const send = async (headers: Record<string, string>) => assert.equal((await service.fetch(path, { headers })).status, 401);

  await send({ "X-EnvBank-Device": "made-up" });
  await send(await owner.headers("PUT", path, ""));
  await send(await owner.headers("GET", path, "", Date.now() - 6 * 60_000));
  const pending = await phone.headers("GET", path, "");
  await send(pending);
  await send(pending);
  assert.equal((await owner.request("POST", `/enrollments/${phone.id}`, {
    envelope: { version: 1, ephemeral_key: owner.wrappingPublic, blob: testBlob() },
  })).status, 200);
  assert.equal((await owner.request("DELETE", `/devices/${phone.id}`)).status, 200);
  await send(await phone.headers("GET", path, ""));

  const { events } = await (await owner.request("GET", "/access-events")).json() as { events: Array<Record<string, unknown>> };
  const denied = events.filter((event) => event.outcome === "denied").reverse();
  assert.deepEqual(denied.map((event) => [event.reason, event.identity_id, event.identity_verified, event.operation]), [
    ["unknown_device", undefined, false, "record_list"],
    ["invalid_signature", owner.id, false, "record_list"],
    ["stale_timestamp", owner.id, true, "record_list"],
    ["pending_device", phone.id, true, "record_list"],
    ["replay", phone.id, true, "record_list"],
    ["revoked_device", phone.id, true, "record_list"],
  ]);
});

test("a revoked device is reported only to a caller that can sign for it", async () => {
  const { service, owner } = await vault();
  const storage = service.storages.get(owner.vaultID)!;
  storage.db.prepare("UPDATE devices SET revoked_at=? WHERE id=?").run("2026-01-01T00:00:00Z", owner.id);
  await expectError(await service.fetch(`/v1/vaults/${owner.vaultID}/records`, { headers: { "X-EnvBank-Device": owner.id } }),
    401, "invalid request signature");
  await expectError(await owner.request("GET", "/records"), 401, "device revoked");
});

type StoredEvent = { sequence: number; timestamp: string; identity_verified: number };

test("event pruning keeps 90 days, 10,000 verified and 2,000 unverified events", async () => {
  const { service, owner } = await vault();
  const storage = service.storages.get(owner.vaultID)!;
  const rows = () => storage.db.prepare(
    "SELECT sequence,timestamp,identity_verified FROM access_events ORDER BY sequence").all() as StoredEvent[];
  const insert = storage.db.prepare(`INSERT INTO access_events(id,timestamp,identity_verified,operation,outcome)
    VALUES (?,?,?,'record_list','succeeded')`);
  const fill = (verified: number, count: number, ageDays: (index: number) => number) => {
    for (let index = 0; index < count; index++) {
      insert.run(crypto.randomUUID(), new Date(Date.now() - ageDays(index) * 86_400_000).toISOString(), verified);
    }
  };
  const unsigned = () => service.fetch(`/v1/vaults/${owner.vaultID}/records`, { headers: { "X-EnvBank-Device": "other" } });
  const check = async (send: () => Promise<Response>, status: number) => {
    const before = rows();
    assert.equal((await send()).status, status);
    const after = rows();
    const cutoff = new Date(Date.now() - 90 * 86_400_000).toISOString();
    const known = new Set(before.map((row) => row.sequence));
    const all = [...before, ...after.filter((row) => !known.has(row.sequence))].filter((row) => row.timestamp >= cutoff);
    const kept = new Set([...all.filter((row) => row.identity_verified === 1).slice(-10_000),
      ...all.filter((row) => row.identity_verified === 0).slice(-2_000)].map((row) => row.sequence));
    assert.deepEqual(after.map((row) => row.sequence), all.map((row) => row.sequence).filter((id) => kept.has(id)));
  };

  storage.db.exec("BEGIN");
  // Clocks can move back, so some later events carry an expired timestamp.
  fill(1, 10_100, (index) => index % 50 === 0 ? 91 : 80);
  fill(0, 2_050, () => 1);
  storage.db.exec("COMMIT");
  service.restart(owner.vaultID);
  for (let round = 0; round < 3; round++) {
    await check(() => owner.request("GET", "/records"), 200);
    await check(unsigned, 401);
  }
  fill(1, 200, () => 1);
  service.restart(owner.vaultID);
  await check(() => owner.request("GET", "/records"), 200);

  // Just below both limits, a rolled-back event must not count towards them.
  for (const verified of [0, 1]) {
    storage.db.prepare(`DELETE FROM access_events WHERE sequence IN (
      SELECT sequence FROM access_events WHERE identity_verified=? ORDER BY sequence LIMIT 2)`).run(verified);
  }
  service.restart(owner.vaultID);
  await check(() => owner.request("GET", "/records"), 200);
  await check(unsigned, 401);
  const transactionSync = storage.transactionSync;
  const failOnce = async (send: () => Promise<Response>, status: number) => {
    storage.transactionSync = (callback) => transactionSync.call(storage, () => {
      callback();
      throw new Error("disk error");
    }) as never;
    assert.equal((await send()).status, status);
    storage.transactionSync = transactionSync;
  };
  await failOnce(() => owner.request("GET", "/records"), 500);
  await check(() => owner.request("GET", "/records"), 200);
  await failOnce(unsigned, 401);
  await check(unsigned, 401);
  assert.equal(rows().length, 12_000);
});

test("event pruning reads through indexes and replaces the old one", async () => {
  const { service, owner } = await vault();
  const { db } = service.storages.get(owner.vaultID)!;
  db.exec("CREATE INDEX access_events_sequence ON access_events(sequence DESC)");
  service.restart(owner.vaultID);
  assert.equal((await owner.request("GET", "/records")).status, 200);
  const indexes = db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'access_events_%' ORDER BY name").all();
  assert.deepEqual(indexes.map((row) => row.name), ["access_events_timestamp", "access_events_verified"]);
  for (const query of [
    "SELECT 1 FROM access_events WHERE timestamp < 'x' LIMIT 1",
    "SELECT count(*) FROM access_events WHERE identity_verified=1",
    "SELECT sequence FROM access_events WHERE identity_verified=1 ORDER BY sequence LIMIT 1",
  ]) {
    const plan = db.prepare("EXPLAIN QUERY PLAN " + query).all().map((row) => row.detail).join("; ");
    assert.match(plan, /^SEARCH access_events USING COVERING INDEX [a-z_]+ \([a-z_]+[=<]\?\)$/);
  }
});

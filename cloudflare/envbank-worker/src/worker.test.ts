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

test("records are deleted only at the expected revision", async () => {
  const { owner } = await vault();
  await owner.request("PUT", "/records/one", { expected_revision: 0, blob: testBlob() });
  await expectError(await owner.request("DELETE", "/records/one", {}), 400, "invalid record deletion");
  await expectError(await owner.request("DELETE", "/records/two", { expected_revision: 1 }), 404, "record not found");
  await expectError(await owner.request("DELETE", "/records/one", { expected_revision: 2 }), 409, "record revision conflict");
  assert.equal((await owner.request("DELETE", "/records/one", { expected_revision: 1 })).status, 204);
  const { events } = await (await owner.request("GET", "/access-events")).json() as { events: Array<Record<string, unknown>> };
  const deletions = events.filter((event) => event.operation === "record_delete");
  assert.deepEqual(deletions.map((event) => [event.outcome, event.reason, event.target_identity_id]), [
    ["succeeded", undefined, undefined],
    ["rejected", "revision_conflict", undefined],
    ["rejected", "not_found", undefined],
    ["rejected", "invalid_request", undefined],
  ]);
  assert.deepEqual(await (await owner.request("GET", "/records")).json(), []);
  assert.equal((await owner.request("PUT", "/records/one", { expected_revision: 0, blob: testBlob(2) })).status, 200);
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

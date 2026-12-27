// Runs the Worker under Node's test runner, without a Cloudflare account or
// network: node:sqlite stands in for Durable Object storage and Node's Web
// Crypto signs requests the way the Go client does. Import this module before
// the Worker, because it provides the "cloudflare:workers" module.
import { registerHooks } from "node:module";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { encodeBase64url, signatureMessage } from "./protocol.ts";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier !== "cloudflare:workers") return nextResolve(specifier, context);
    return {
      shortCircuit: true,
      url: "data:text/javascript," + encodeURIComponent(
        "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }"),
    };
  },
});

export class FakeStorage {
  readonly db = new DatabaseSync(":memory:");
  readonly sql = {
    exec: (query: string, ...bindings: SQLInputValue[]) => {
      if (bindings.length === 0 && /;\s*\S/.test(query)) {
        this.db.exec(query);
        return Object.assign([], { rowsWritten: 0 });
      }
      const statement = this.db.prepare(query);
      if (/^\s*SELECT/i.test(query)) return Object.assign(statement.all(...bindings), { rowsWritten: 0 });
      return Object.assign([], { rowsWritten: Number(statement.run(...bindings).changes) });
    },
  };

  transactionSync<T>(callback: () => T): T {
    this.db.exec("BEGIN");
    try {
      const result = callback();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }
}

const { default: worker, VaultDurableObject } = await import("./index.ts");

export class TestService {
  readonly storages = new Map<string, FakeStorage>();
  private readonly objects = new Map<string, InstanceType<typeof VaultDurableObject>>();
  private readonly env = {
    VAULTS: {
      idFromName: (name: string) => name,
      get: (name: string) => ({ fetch: (request: Request) => this.object(name).fetch(request) }),
    },
  } as never;

  fetch(path: string, init?: RequestInit): Promise<Response> {
    const request = new Request(`https://envbank.test${path}`, init);
    return worker.fetch(request as never, this.env) as unknown as Promise<Response>;
  }

  // restart drops the in-memory object and keeps its storage, like an eviction.
  restart(vaultID: string): void {
    this.objects.delete(vaultID);
  }

  private object(name: string): InstanceType<typeof VaultDurableObject> {
    let object = this.objects.get(name);
    if (!object) {
      const storage = this.storages.get(name) ?? new FakeStorage();
      this.storages.set(name, storage);
      const state = { storage, blockConcurrencyWhile: (callback: () => Promise<void>) => callback() };
      object = new VaultDurableObject(state as never, this.env);
      this.objects.set(name, object);
    }
    return object;
  }
}

export class TestDevice {
  id = "";
  vaultID = "";
  readonly service: TestService;
  readonly name: string;
  readonly signingPublic: string;
  readonly wrappingPublic: string;
  private readonly signingKey: CryptoKey;

  private constructor(service: TestService, name: string, signingPublic: string, wrappingPublic: string, signingKey: CryptoKey) {
    this.service = service;
    this.name = name;
    this.signingPublic = signingPublic;
    this.wrappingPublic = wrappingPublic;
    this.signingKey = signingKey;
  }

  static async create(service: TestService, name: string): Promise<TestDevice> {
    const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as CryptoKeyPair;
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer);
    const wrapping = crypto.getRandomValues(new Uint8Array(32));
    return new TestDevice(service, name, encodeBase64url(raw), encodeBase64url(wrapping), pair.privateKey);
  }

  publicKeys(): Record<string, string> {
    return { name: this.name, signing_public: this.signingPublic, wrapping_public: this.wrappingPublic };
  }

  async createVault(): Promise<void> {
    const response = await this.service.fetch("/v1/vaults", {
      method: "POST", body: JSON.stringify({ name: "test", device: this.publicKeys() }),
    });
    const created = await response.json() as { vault_id: string; device_id: string };
    this.vaultID = created.vault_id;
    this.id = created.device_id;
  }

  async headers(method: string, path: string, body: string, now = Date.now()): Promise<Record<string, string>> {
    const timestamp = new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z");
    const nonce = encodeBase64url(crypto.getRandomValues(new Uint8Array(18)));
    const message = await signatureMessage(method, path, timestamp, nonce, new TextEncoder().encode(body));
    const signature = await crypto.subtle.sign("Ed25519", this.signingKey, message as Uint8Array<ArrayBuffer>);
    return {
      "X-EnvBank-Device": this.id,
      "X-EnvBank-Timestamp": timestamp,
      "X-EnvBank-Nonce": nonce,
      "X-EnvBank-Signature": encodeBase64url(new Uint8Array(signature)),
    };
  }

  // request signs and sends one request below /v1/vaults/{vault}.
  async request(method: string, resource: string, value?: unknown): Promise<Response> {
    const path = `/v1/vaults/${this.vaultID}${resource}`;
    const body = value === undefined ? "" : JSON.stringify(value);
    const headers = await this.headers(method, path, body);
    return this.service.fetch(path, { method, headers, ...(body ? { body } : {}) });
  }
}

export function testBlob(fill = 1, size = 32): { version: number; nonce: string; ciphertext: string } {
  return {
    version: 1,
    nonce: encodeBase64url(new Uint8Array(12).fill(fill)),
    ciphertext: encodeBase64url(new Uint8Array(size).fill(fill)),
  };
}

import { beforeEach, describe, expect, it, vi } from "vitest";

// The client's only device-bound pieces: randomness, the Face ID-gated key, and the relay.
let prompts = 0;
let failNextOpen = 0;
vi.mock("expo-crypto", () => ({ getRandomBytes: (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)) }));
vi.mock("@/storage/identity", () => ({
  loadIdentity: async () => ({
    deviceId: "dev_test",
    name: "Test",
    key: {
      unlock: async (_prompt: string, use: (k: { sign: () => string }) => unknown) => {
        prompts += 1;
        await new Promise((r) => setTimeout(r, 5));
        return use({ sign: () => "sig" });
      },
    },
  }),
}));
vi.mock("@/storage/pairingStore", () => ({
  computerLabel: (p: { computerName?: string; brokerId: string }) => p.computerName || p.brokerId,
  savePairing: async () => undefined,
}));
vi.mock("@/relay/client", () => {
  class RelayRefused extends Error {}
  class RelayUnreachable extends Error {}
  class RelayClient {
    pendingCall: { call: { id: string; op?: string } } | null = null;
    async postAdmin(envelope: { call: { id: string; op?: string } }) {
      this.pendingCall = envelope;
    }
    async adminResult(): Promise<unknown> {
      const call = this.pendingCall!.call;
      if (call.op === "session.open" && failNextOpen > 0) {
        failNextOpen -= 1;
        return null; // the computer never answers
      }
      return { fake: call.op === "session.open" ? "open" : "read" };
    }
  }
  return { RelayClient, RelayRefused, RelayUnreachable };
});
vi.mock("../admin/protocol", async (orig) => {
  const real = await orig<typeof import("../admin/protocol")>();
  return {
    ...real,
    openResult: (raw: { fake: string }) =>
      raw.fake === "open"
        ? { ok: true, data: { session: "rs_1", expires_at: Math.floor(Date.now() / 1000) + 600, transport_key: TRANSPORT } }
        : { ok: true, data: { fine: true } },
  };
});

import { publicKeyOf } from "../crypto/p256";
const TRANSPORT = publicKeyOf(Uint8Array.from({ length: 32 }, (_, i) => i + 11));

const { AdminClient, NeedsUnlock } = await import("../admin/client");
const pairing = (id: string) => ({
  deviceId: "dev_test",
  deviceName: "Test",
  relay: "https://relay.test",
  mailbox: "mbx",
  deviceToken: "rd",
  brokerId: id,
  brokerPublicKey: "x",
  pairedAt: 0,
});

describe("Face ID prompts for changes", () => {
  it("asks once for a change when no read session is open, once the computer's key is known", async () => {
    const client = new AdminClient(pairing("brk_c"));
    await client.read("status.get", {}, true); // learns the transport key
    AdminClient.endSession("brk_c"); // as if the 15 minutes had passed
    prompts = 0;
    await client.write("Block example.com", "policy.block_add", { origin: "https://example.com" });
    expect(prompts).toBe(1);
  });
});

describe("Face ID prompts for reads", () => {
  beforeEach(() => {
    prompts = 0;
  });

  it("asks once when a screen makes several reads at the same time", async () => {
    const client = new AdminClient(pairing("brk_a"));
    await Promise.all(["status.get", "devices.list", "status.health", "requests.pending"].map((op) => client.read(op, {}, false)));
    expect(prompts).toBe(1);
    await client.read("audit.page", {}, false);
    expect(prompts).toBe(1);
  });

  it("does not ask again by itself after a failed open, only when the person asks", async () => {
    const client = new AdminClient(pairing("brk_b"));
    failNextOpen = 2; // both long polls come back empty
    await expect(client.read("status.get", {}, false)).rejects.toThrow();
    expect(prompts).toBe(1);
    // The reason given is the real one (the computer did not answer), not "Face ID was not completed".
    await expect(client.read("status.get", {}, false)).rejects.toThrow(/did not answer/);
    await expect(client.read("devices.list", {}, false)).rejects.not.toBeInstanceOf(NeedsUnlock);
    expect(prompts).toBe(1);
    await expect(client.read("status.get", {}, true)).resolves.toEqual({ fine: true });
    expect(prompts).toBe(2);
  });
});

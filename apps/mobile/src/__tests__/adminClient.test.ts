import { beforeEach, describe, expect, it, vi } from "vitest";

// The client's only device-bound pieces: randomness, the Face ID-gated key, and the relay.
let prompts = 0;
let failNextOpen = 0;
let posts = 0;
let polls = 0;
let answersAtOnce = false; // a relay that answers the post itself (?wait=)
let dropPost: boolean | null = null; // drop the next post: true if the relay may have had it
let unknownFor = 0; // how many opens the computer answers with "unknown_device"
const call = (envelope: { call: { op?: string } }) => envelope.call.op;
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
  updatePairing: async () => undefined,
}));
vi.mock("@/relay/client", () => {
  class RelayRefused extends Error {}
  class RelayUnreachable extends Error {
    constructor(
      readonly host = "relay.test",
      readonly mayHaveArrived = false,
    ) {
      super("unreachable");
    }
  }
  class RelayClient {
    pendingCall: { call: { id: string; op?: string } } | null = null;
    async postAdmin(envelope: { call: { id: string; op?: string } }) {
      this.pendingCall = envelope;
      posts += 1;
      if (dropPost !== null) {
        const mayHaveArrived = dropPost;
        dropPost = null;
        throw new RelayUnreachable("relay.test", mayHaveArrived);
      }
      if (call(envelope) === "session.open" && unknownFor > 0) {
        unknownFor -= 1;
        return { fake: "unknown" };
      }
      return answersAtOnce ? { fake: call(envelope) === "session.open" ? "open" : "read" } : null;
    }
    async adminResult(): Promise<unknown> {
      polls += 1;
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
      raw.fake === "unknown"
        ? { ok: false, error: { code: "unknown_device", message: "not paired" } }
        : raw.fake === "open"
        ? { ok: true, data: { session: "rs_1", expires_at: Math.floor(Date.now() / 1000) + 600, transport_key: TRANSPORT } }
        : { ok: true, data: { fine: true } },
  };
});

import { publicKeyOf } from "../crypto/p256";
const TRANSPORT = publicKeyOf(Uint8Array.from({ length: 32 }, (_, i) => i + 11));

const { AdminClient, AdminUnavailable, NeedsUnlock } = await import("../admin/client");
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

describe("one change sent in several parts", () => {
  beforeEach(() => {
    prompts = posts = polls = unknownFor = 0;
    answersAtOnce = true;
    dropPost = null;
  });
  const parts = (n: number) => Array.from({ length: n }, (_, i) => ({ part: i }));

  it("asks once for up to twelve parts, and once more for the next twelve", async () => {
    const client = new AdminClient(pairing("brk_p"));
    await client.read("status.get", {}, true);
    prompts = posts = 0;
    const seen: number[] = [];
    await client.writeAll("Import", "vault.import_sealed", parts(14), (i) => seen.push(i));
    expect(seen).toEqual([...parts(14).keys()]);
    expect([prompts, posts]).toEqual([2, 14]);
  });

  it("stops at a part that never arrived, having reported the ones before it", async () => {
    const client = new AdminClient(pairing("brk_q"));
    await client.read("status.get", {}, true);
    const seen: number[] = [];
    const sending = client.writeAll("Import", "vault.import_sealed", parts(4), (i) => {
      seen.push(i);
      if (i === 1) dropPost = false;
    });
    await expect(sending).rejects.toBeInstanceOf(AdminUnavailable);
    expect(seen).toEqual([0, 1]);
  });
});

describe("Face ID prompts for reads", () => {
  beforeEach(() => {
    prompts = 0;
    answersAtOnce = false;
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

describe("the way through the relay", () => {
  beforeEach(() => {
    prompts = posts = polls = unknownFor = 0;
    answersAtOnce = false;
    dropPost = null;
  });

  it("takes the answer from the post when the relay gives it there", async () => {
    answersAtOnce = true;
    await new AdminClient(pairing("brk_w")).read("status.get");
    expect([posts, polls]).toEqual([2, 0]); // the session, then the read
  });

  it("asks for the result when the connection dropped after the relay had the call", async () => {
    dropPost = true;
    await expect(new AdminClient(pairing("brk_x")).read("status.get")).resolves.toEqual({ fine: true });
    expect(prompts).toBe(1);
  });

  it("says at once that the relay is unreachable when it never had the call", async () => {
    dropPost = false;
    await expect(new AdminClient(pairing("brk_y")).read("status.get")).rejects.toBeInstanceOf(AdminUnavailable);
    expect(polls).toBe(0);
  });

  it("waits for a new pairing to be recorded, all in one Face ID", async () => {
    answersAtOnce = true;
    unknownFor = 1;
    const client = new AdminClient(pairing("brk_z"));
    await expect(client.greet()).resolves.toBe("approver");
    await client.read("status.get", {}, false);
    expect(prompts).toBe(1);
  });
});

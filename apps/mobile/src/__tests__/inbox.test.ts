import { afterEach, describe, expect, it, vi } from "vitest";

import { answering, emptyInbox, fetchInbox, forgetRequest, knownInbox } from "../approvals/inbox";
import type { Pairing } from "../storage/pairingStore";

// What counts as verified is classify's job, tested with real signatures in protocol.test.ts.
vi.mock("../approvals/classify", () => ({ classify: (signed: unknown) => ({ kind: "approval", signed }) }));
vi.mock("../storage/pairingStore", () => ({}));

const mini = { brokerId: "b1", relay: "https://relay.example", mailbox: "m", deviceToken: "t", deviceId: "d", brokerPublicKey: "k" } as Pairing;
const later = Math.floor(Date.now() / 1000) + 600;
const ids = (list: { signed: { request: { id: string } } }[]) => list.map((e) => e.signed.request.id);

function relay(answer: string[] | "down") {
  vi.stubGlobal("fetch", async () => {
    if (answer === "down") throw new TypeError("network");
    return new Response(JSON.stringify({ requests: answer.map((id) => ({ id, expires_at: later, envelope: { request: { id, expires_at: later } } })) }));
  });
}

describe("the list of open requests", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    ["a", "b"].forEach(forgetRequest);
  });

  it("keeps an open request while its computer cannot be reached", async () => {
    relay(["a"]);
    expect(ids((await fetchInbox([mini])).requests)).toEqual(["a"]);
    relay("down");
    const inbox = await fetchInbox([mini]);
    expect(ids(inbox.requests)).toEqual(["a"]);
    expect([inbox.unreachable, inbox.withdrawn]).toEqual([1, []]);
    expect(ids(knownInbox([mini]).requests)).toEqual(["a"]);
    expect(knownInbox([])).toEqual(emptyInbox());
  });

  it("says so when a computer takes a request back, and stops when it returns", async () => {
    relay(["a", "b"]);
    await fetchInbox([mini]);
    relay(["b"]);
    const inbox = await fetchInbox([mini]);
    expect([ids(inbox.requests), ids(inbox.withdrawn)]).toEqual([["b"], ["a"]]);
    relay(["a", "b"]);
    expect((await fetchInbox([mini])).withdrawn).toEqual([]);
  });

  it("does not call a request answered here withdrawn", async () => {
    relay(["a"]);
    await fetchInbox([mini]);
    answering("a");
    // The relay hides it as soon as it has the answer, maybe before this phone hears back.
    relay([]);
    expect((await fetchInbox([mini])).withdrawn).toEqual([]);
  });
});

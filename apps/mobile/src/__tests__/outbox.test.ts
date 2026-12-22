import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { type Alarm, deliver, dismissAnswer, outbox, outcomeText } from "../approvals/outbox";
import { RelayClient, RelayRefused, RelayUnreachable, RelayUnsure } from "../relay/client";

const about = { id: "r1", subject: "https://shop.example", computer: "Mac mini", verdict: "approve" as const, expiresAt: 100 };

function fakeAlarm() {
  const calls: string[] = [];
  const alarm: Alarm = { arm: async () => void calls.push("arm"), disarm: async () => void calls.push("disarm") };
  return { alarm, calls };
}
const settle = () => new Promise((r) => setImmediate(r));

describe("an answer on its way", () => {
  afterEach(() => dismissAnswer("r1"));

  it("is listed as sending until the relay took it, then forgotten", async () => {
    const { alarm, calls } = fakeAlarm();
    await deliver(about, async () => expect(outbox()[0].state).toBe("sending"), alarm, () => true);
    await settle();
    expect(outbox()).toEqual([]);
    expect(calls).toEqual(["arm", "disarm"]);
  });

  it("stays listed when it did not get there, and leaves the alarm on if nobody is looking", async () => {
    const { alarm, calls } = fakeAlarm();
    const fail = async () => {
      throw new RelayUnreachable("relay");
    };
    await expect(deliver(about, fail, alarm, () => false)).rejects.toThrow();
    await settle();
    expect(outbox()[0].state).toBe("unsent");
    expect(calls).toEqual(["arm"]);
    expect(outcomeText(outbox()[0], 50)).toContain("did not reach Mac mini. Open it to try again.");
    expect(outcomeText(outbox()[0], 200)).toContain("Nothing was approved from this phone.");
  });

  it("does not claim either way when the connection dropped half way", async () => {
    const { alarm } = fakeAlarm();
    for (const e of [new RelayUnsure(), new RelayUnreachable("relay", true), new RelayRefused(502)]) {
      await expect(deliver(about, () => Promise.reject(e), alarm, () => true)).rejects.toBe(e);
      expect(outbox()[0].state).toBe("unsure");
      expect(outcomeText(outbox()[0], 200)).not.toContain("Nothing was approved");
    }
  });

  it("is sent even when notifications do not work", async () => {
    const send = vi.fn(async () => {});
    const broken = { arm: () => Promise.reject(new Error("no")), disarm: () => Promise.reject(new Error("no")) };
    await deliver(about, send, broken, () => true);
    expect(send).toHaveBeenCalledOnce();
  });
});

describe("sending an answer to the relay", () => {
  const relay = new RelayClient("https://relay.example", "mbx", "token");
  const answer = {} as Parameters<RelayClient["decide"]>[1];
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });
  const replies = (...list: (number | "hang" | "down")[]) =>
    vi.stubGlobal("fetch", (_url: string, init: RequestInit) => {
      const next = list.shift();
      if (next === "down") return Promise.reject(new TypeError("network"));
      if (next === "hang") return new Promise((_, no) => init.signal!.addEventListener("abort", () => no(new Error("aborted"))));
      return Promise.resolve(new Response("{}", { status: next }));
    });
  const run = async () => {
    const result = relay.decide("r1", answer).then(() => "sent", (e: unknown) => e);
    await vi.advanceTimersByTimeAsync(60_000);
    return result;
  };

  it("never reports success for a request that was gone by the second try", async () => {
    replies("hang", 404);
    expect(await run()).toBeInstanceOf(RelayUnsure);
  });

  it("knows nothing arrived when the relay was never reached", async () => {
    replies("down", 404);
    expect(await run()).toMatchObject({ status: 404 });
    replies("down", "down", "down");
    expect(await run()).toMatchObject({ mayHaveArrived: false });
  });

  it("remembers an early silence when the last try failed at once", async () => {
    replies("hang", "down", "down");
    expect(await run()).toMatchObject({ mayHaveArrived: true });
  });

  it("succeeds once the relay takes it", async () => {
    replies("down", 202);
    expect(await run()).toBe("sent");
  });
});

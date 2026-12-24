import { describe, expect, it } from "vitest";

import type { Found } from "../approvals/inbox";
import { type AnsweredSignIn, nextStepOf } from "../approvals/nextStep";

const asked: AnsweredSignIn = { id: "a", broker_id: "b", origin: "https://shop.example", account: "work", created_at: 100 };
const found = (kind: Found["kind"], change: object = {}) =>
  ({ kind, signed: { request: { ...asked, id: "n", created_at: 101, ...change } } }) as unknown as Found;

describe("what opens by itself after an answer", () => {
  it("is the next step of a fill, whatever address of the site it moved to", () => {
    expect(nextStepOf(asked, found("fill", { follows: true }))).toBe(true);
    expect(nextStepOf(asked, found("fill", { follows: true, origin: "https://id.shop.example", login_origin: asked.origin }))).toBe(true);
    expect(nextStepOf(asked, found("fill", { follows: true, origin: "https://id.shop.example" }))).toBe(false);
  });

  it("is a code that the computer asks for while it signs in itself", () => {
    expect(nextStepOf(asked, found("approval", { wants_otp: true }))).toBe(true);
    expect(nextStepOf(asked, found("approval", { wants_otp: false }))).toBe(false);
  });

  it("is the password for the private window, only after a hand-over", () => {
    const next = found("fill", { asked_by: "agent" });
    expect(nextStepOf({ ...asked, kind: "browser_session" }, next)).toBe(true);
    expect(nextStepOf({ ...asked, kind: "browser_fill" }, next)).toBe(false);
    expect(nextStepOf({ ...asked, kind: "browser_session" }, found("fill", { asked_by: "person" }))).toBe(false);
  });

  it("is nothing of another account, site or computer, nor what was there before", () => {
    for (const change of [{ id: "a" }, { account: "home" }, { origin: "https://else.example" }, { broker_id: "c" }, { created_at: 99 }]) {
      expect(nextStepOf(asked, found("fill", { follows: true, ...change }))).toBe(false);
      expect(nextStepOf(asked, found("approval", { wants_otp: true, ...change }))).toBe(false);
    }
    for (const kind of ["session", "transfer", "handoff"] as const) expect(nextStepOf(asked, found(kind))).toBe(false);
  });
});

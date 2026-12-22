import { describe, expect, it, vi } from "vitest";

import { asksAgain, offered, rememberedOthers } from "../approvals/otherAccounts";
import type { Found } from "../approvals/inbox";

const answers: Record<string, { args: Record<string, unknown>; answer: unknown }[]> = {};
vi.mock("../admin/hooks", () => ({ remembered: (_id: string, op: string) => answers[op] ?? [] }));

const asked = { id: "r1", kind: "browser_fill", asked_by: "agent", origin: "https://code.shop.example", login_origin: "https://shop.example", account: "home", created_at: 100 };
const row = (origin: string, label: string) => ({ origin, label });
const list = [row("https://shop.example", "home"), row("https://shop.example", "work"), row("https://code.shop.example", "other")];

describe("using another account for a request", () => {
  it("knows the others only from a complete list, by the address the login is saved for", () => {
    delete answers["vault.list"];
    expect(rememberedOthers("b", asked)).toBeNull();
    answers["vault.list"] = [{ args: { query: "sh" }, answer: { accounts: list, total: 3 } }, { args: {}, answer: { accounts: list, total: 673 } }];
    expect(rememberedOthers("b", asked)).toBeNull();
    answers["vault.list"] = [{ args: { query: "" }, answer: { accounts: list, total: 3 } }];
    expect(rememberedOthers("b", asked)).toEqual(["work"]);
  });

  it("is offered only where the computer could do it", () => {
    delete answers["vault.list"];
    expect(offered("b", asked)).toBe(true);
    expect(offered("b", { ...asked, follows: true })).toBe(false);
    expect(offered("b", { ...asked, asked_by: "person" })).toBe(false);
    answers["status.get"] = [{ args: {}, answer: { ops: ["vault.list"] } }];
    expect(offered("b", asked)).toBe(false);
    answers["status.get"] = [{ args: {}, answer: { ops: ["requests.switch_account"] } }];
    answers["vault.list"] = [{ args: {}, answer: { accounts: [list[0]], total: 1 } }];
    expect(offered("b", asked)).toBe(false);
  });

  it("follows only to the request for the account that was picked", () => {
    const next = (change: object, kind = "fill") => ({ kind, signed: { request: { ...asked, id: "r2", account: "work", created_at: 101, ...change } } }) as unknown as Found;
    expect(asksAgain(asked, "work", next({}))).toBe(true);
    expect(asksAgain(asked, "work", next({ account: "home" }))).toBe(false);
    expect(asksAgain(asked, "work", next({ origin: "https://other.example" }))).toBe(false);
    expect(asksAgain(asked, "work", next({ id: "r1" }))).toBe(false);
    expect(asksAgain(asked, "work", next({}, "handoff"))).toBe(false);
  });
});

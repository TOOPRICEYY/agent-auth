import { describe, expect, it } from "vitest";

import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { type Offer, type UpdateStatus, askGitHub, blocked, buildApproval, cautions, keyCode } from "../updates/updates";
import vector from "../../../../protocol/testvectors/update-v1.json";

const A = "a".repeat(40);
const B = "b".repeat(40);
const offer: Offer = {
  commit: B, from: A, ancestry: "newer", commits: [], total: 1, files: 1, digest: "c".repeat(64), size: 10,
  changed: [], updater_changes: false, min_phone_build: 19, checks: "passed",
};
const status: UpdateStatus = {
  set_up: true, possible: true, your_code: "", you_may: true, repo: "TOOPRICEYY/agent-auth", branch: "main",
  installed: { commit: A, at: 1 }, previous: { commit: "d".repeat(40), at: 0 }, offer,
};
const input = { status, brokerId: "brk", deviceId: "dev", nowS: 1000, random: (n: number) => new Uint8Array(n).fill(7) };
const github = (answers: Record<string, [number, unknown]>) => async (url: string) => {
  const [code, body] = answers[url.split("/compare/")[1]] ?? [500, {}];
  return { status: code, json: async () => body };
};

describe("an update's approval", () => {
  it("signs what the updater on the computer accepts", () => {
    expect(keyCode(vector.public_key)).toBe(vector.code);
    expect(verifyObject(vector.public_key, vector.approval, vector.sig)).toBe(true);
    expect(Object.keys(buildApproval({ ...input, action: "install" })).sort()).toEqual(Object.keys(vector.approval).sort());
  });

  it("names the computer, both versions and the exact files", () => {
    const a = buildApproval({ ...input, action: "install" });
    expect(a).toMatchObject({ broker_id: "brk", from_commit: A, to_commit: B, digest: offer.digest, updater_changes: false, expires_at: 1300 });
    const sk = new Uint8Array(32).fill(5);
    expect(verifyObject(publicKeyOf(sk), { ...a, digest: "0".repeat(64) }, signObject(sk, a))).toBe(false);
  });

  it("says so when the updater itself changes", () => {
    expect(buildApproval({ ...input, action: "install", status: { ...status, offer: { ...offer, updater_changes: true } } }).updater_changes).toBe(true);
  });

  it("goes back only to the version before, with no files to name", () => {
    expect(buildApproval({ ...input, action: "rollback" })).toMatchObject({ to_commit: "d".repeat(40), digest: "", updater_changes: false });
    expect(() => buildApproval({ ...input, action: "rollback", status: { ...status, previous: null } })).toThrow();
  });

  it("is not made for a version or files that are not named exactly", () => {
    for (const bad of [{ commit: "main" }, { digest: "" }]) {
      expect(() => buildApproval({ ...input, action: "install", status: { ...status, offer: { ...offer, ...bad } } })).toThrow();
    }
  });
});

describe("the phone's own look at GitHub", () => {
  const ahead = { status: "ahead", total_commits: 2, commits: [{ sha: "1", commit: { message: "First\n\nmore" } }, { sha: "2", commit: { message: "Second" } }] };

  it("lists the changes itself, newest first", async () => {
    const said = await askGitHub(status, github({ [`${B}...main`]: [200, { status: "identical" }], [`${A}...${B}`]: [200, ahead] }));
    expect(said).toMatchObject({ state: "agrees", total: 2, commits: [{ title: "Second" }, { title: "First" }] });
  });

  it("refuses a version that is not on the branch, unknown, or older", async () => {
    expect((await askGitHub(status, github({ [`${B}...main`]: [200, { status: "diverged" }] }))).state).toBe("differs");
    expect((await askGitHub(status, github({ [`${B}...main`]: [404, {}] }))).state).toBe("differs");
    const said = await askGitHub(status, github({ [`${B}...main`]: [200, { status: "ahead" }], [`${A}...${B}`]: [200, { status: "behind" }] }));
    expect(said.state).toBe("differs");
    expect(blocked(offer, said, 20)).toMatch(/Do not install/);
  });

  it("does not take silence for a yes", async () => {
    const said = await askGitHub(status, github({}));
    expect(said.state).toBe("unreachable");
    expect(cautions(offer, said).join()).toMatch(/could not ask GitHub/);
  });
});

it("does not offer a version this app is too old for", () => {
  expect(blocked({ ...offer, min_phone_build: 21 }, { state: "agrees" }, 20)).toMatch(/TestFlight/);
  expect(blocked({ ...offer, min_phone_build: 20 }, { state: "agrees" }, 20)).toBeNull();
});

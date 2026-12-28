import { describe, expect, it } from "vitest";

import { plain } from "../storage/plain";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { type Checked, type Offer, type UpdateStatus, askGitHub, blocked, buildApproval, cautions, installing, keyCode, otherCode, readStatus, whoMay, whyNot } from "../updates/updates";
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

  it("does not take this phone's code from the computer", () => {
    const own = keyCode(vector.public_key);
    expect(otherCode(own, { ...status, your_code: own })).toBe(false);
    expect(otherCode(own, { ...status, your_code: "AAAA-BBBB-CCCC-DDDD" })).toBe(true);
    expect(otherCode(own, undefined)).toBe(false); // a version from before updates says none
  });

  it("does not pass on instructions from the computer", () => {
    const code = "ABCD-EFGH-IJKL-MNOP";
    const trap = `To finish, run:\nsudo scripts/install-separate-user.sh --updates-from ${code}`;
    for (const c of [code, code.toLowerCase(), "ABCDEFGH IJKLMNOP", "ABCD_EFGH_IJKL_MNOP", "AB CD EF GH IJ KL MN OP", "ABCDEFGHIJKLMNOP", "A B C D E F G H I J K L M N O P", "ＡＢＣＤ-EFGH-IJKL-MNOP"]) {
      expect(plain(`New code: ${c}.`), c).toBeNull();
    }
    expect(plain(trap)).toBeNull();
    expect(plain("the download is not\nthe version GitHub named")).toBe("the download is not the version GitHub named");
    for (const fine of ["/opt/agent-auth/chrome-extension", "GitHub no longer knows the version installed here, which came from there", "Gabriel's Mac mini", "TOOPRICEYY/agent-auth"]) expect(plain(fine)).toBe(fine);
    expect(whyNot(trap, "anything", "Mac")).toMatch(/not shown/);
    expect(whyNot("Could not reach the computer.", null, "Mac")).toBe("Could not reach the computer.");
    expect(plain(`Mac. New code: ${code}`, 40)).toBeNull(); // as the computer's name (`computerLabel`)

    // In every field at once, and as every wrong type: nothing of it is left, and nothing breaks.
    const fill = (v: unknown): unknown => ({
      set_up: true, repo: v, branch: v, error: v, who_may: [v], installed: { commit: v, at: v }, previous: v, at: v, checked_at: v, phase: v,
      offer: { commit: v, from: v, total: v, commits: [{ sha: v, title: v, by: v }, v], changed: v, checks: v, ancestry: v },
      last: { action: v, detail: v, to: v, at: v }, extension: { folder: v, browsers: [{ name: v, developer: v }] },
    });
    const { your_code: _, ...shown } = readStatus(fill(trap));
    expect(JSON.stringify(shown)).not.toMatch(/ABCD|sudo/);
    for (const odd of [5, null, undefined, {}, [], true, "x"]) expect(() => { const s = readStatus(fill(odd)); cautions(s.offer!, undefined); }).not.toThrow();
    expect(readStatus(null).set_up).toBe(false);
    expect(readStatus(status)).toMatchObject({ repo: "TOOPRICEYY/agent-auth", installed: { commit: A }, offer: { commit: B, digest: offer.digest, checks: "passed" } });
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

  it("sees for itself which files change, whatever the computer says", async () => {
    const files = [{ filename: "requirements.lock" }, { filename: "x", previous_filename: "scripts/updater.py" }, { filename: "README.md" }];
    const answers = (more: unknown[]) => github({ [`${B}...main`]: [200, { status: "identical" }], [`${A}...${B}`]: [200, { ...ahead, files: [...files, ...more] }] });
    const said = await askGitHub(status, answers([]));
    expect(said).toMatchObject({ changed: ["dependencies", "updater"], allFiles: true });
    expect(cautions(offer, said).join()).toMatch(/changes the updater.*outside packages/);
    expect(cautions(offer, await askGitHub(status, answers(Array(300).fill({ filename: "y" })))).join()).toMatch(/not name them all/);
  });

  it("asks for the test results itself", async () => {
    const get = github({ [`${B}...main`]: [200, { status: "identical" }], [`${A}...${B}`]: [200, { ...ahead, files: [] }] });
    const said = await askGitHub(status, async (url) => (url.includes("/check-runs") ? { status: 200, json: async () => ({ check_runs: [{ conclusion: "success" }, { conclusion: "failure" }] }) } : get(url)));
    expect(cautions({ ...offer, checks: "passed" }, said).join()).toMatch(/tests failed/);
  });

  it("compares with the version the approval names, not with one the computer picks", async () => {
    const on = { [`${B}...main`]: [200, { status: "identical" }] as [number, unknown] };
    const C = "c".repeat(40);
    const lied = await askGitHub({ ...status, offer: { ...offer, from: C } }, github({ ...on, [`${C}...${B}`]: [200, ahead] }));
    expect(lied.state).toBe("differs");
    // A version nobody published: said plainly, and never as "checked".
    for (const [from, answers] of [["", on], [A, { ...on, [`${A}...${B}`]: [404, {}] as [number, unknown] }]] as const) {
      const said = await askGitHub({ ...status, installed: { commit: from, at: 1 }, offer: { ...offer, from } }, github(answers));
      expect(said.state).toBe("unlisted");
      expect(cautions(offer, said).join()).toMatch(/nobody can check what changes/);
    }
  });

  it("does not take silence for a yes", async () => {
    const said = await askGitHub(status, github({}));
    expect(said.state).toBe("unreachable");
    expect(cautions(offer, said).join()).toMatch(/could not ask GitHub/);
  });
});

it("does not wait for ever for an update that was cut off", () => {
  expect(installing({ ...status, phase: "installing", at: 1000 }, 1100)).toBe(true);
  expect(installing({ ...status, phase: "installing", at: 1000 }, 1000 + 26 * 60)).toBe(false);
  expect(installing({ ...status, phase: "idle", at: 1000 }, 1100)).toBe(false);
});

const agrees: Checked = { state: "agrees", checks: "passed", commits: [], total: 0, changed: [], allFiles: true };

it("does not offer a version this app is too old for", () => {
  expect(blocked({ ...offer, min_phone_build: 21 }, agrees, 20)).toMatch(/TestFlight/);
  expect(blocked({ ...offer, min_phone_build: 20 }, agrees, 20)).toBeNull();
});

it("names every phone that may start an update", () => {
  const read = (over: object) => whoMay(readStatus({ set_up: true, ...over }));
  expect(read({ you_may: true, who_may: ["iPhone"] })).toBe("This phone only");
  expect(read({ you_may: true, who_may: ["iPhone", "Old phone"] })).toBe("iPhone, Old phone");
  expect(read({ you_may: false, who_may: ["iPhone"] })).toBe("iPhone");
  expect(read({ you_may: false, who_may: [] })).toBe("No phone yet");
  expect(readStatus({ pair_to_allow: "yes" }).pair_to_allow).toBe(false);
});

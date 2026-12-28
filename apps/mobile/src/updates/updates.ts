import { sha256 } from "@noble/hashes/sha2.js";

import { b64uDecode, b64uEncode } from "../protocol/base64url";
import { plain } from "../storage/plain";

/**
 * Updating agent-auth on a computer, from this phone (docs/UPDATES.md).
 *
 * The computer installs a version only with an approval signed here, for
 * exactly the bytes it has downloaded. The part of it that checks the
 * signature runs as root, apart from the broker, and knows this phone's key.
 * Pure functions only, apart from `askGitHub`.
 */

export interface Version {
  commit: string;
  at: number;
}

export interface Commit {
  sha: string;
  title: string;
  by: string;
  at: string;
}

export interface Offer {
  commit: string;
  from: string;
  /** "newer": the installed version is part of this one's history. "unknown": the installed one was never published. */
  ancestry: "newer" | "unknown";
  commits: Commit[];
  total: number;
  files: number;
  digest: string;
  size: number;
  changed: ("dependencies" | "installer" | "updater")[];
  updater_changes: boolean;
  min_phone_build: number;
  checks: "passed" | "failed" | "running" | "none" | "unknown";
}

export interface UpdateStatus {
  set_up: boolean;
  possible: boolean;
  /** The computer's idea of this phone's code. Only to compare: what is typed at the computer is `keyCode` of the key held here. */
  your_code: string;
  you_may?: boolean;
  who_may?: string[];
  /** Pairing this phone at the computer, again if need be, lets it approve updates. */
  pair_to_allow?: boolean;
  repo?: string;
  branch?: string;
  /** Something is left for the updater that it has not taken up yet. */
  waiting?: boolean;
  phase?: "idle" | "checking" | "installing";
  /** When the updater last wrote any of this. */
  at?: number;
  error?: string;
  checked_at?: number;
  installed?: Version;
  previous?: Version | null;
  offer?: Offer | null;
  last?: { action: "install" | "rollback" | "refused"; ok: boolean; from: string; to: string; at: number; detail: string } | null;
  extension?: { folder: string; browsers: { name: string; version: string; current: boolean; managed: boolean; developer?: "on" | "off" | "" }[] };
}

/** One line on the extension in one Chrome. */
export function extensionLine(b: NonNullable<UpdateStatus["extension"]>["browsers"][number]): string {
  if (!b.managed) return "Loaded from a folder that updates do not reach";
  if (b.developer === "off") return `${b.current ? "Up to date" : "Older, and still working"}, but Developer mode is off in that Chrome. Turn it on at chrome://extensions, or it stops when Chrome restarts and does not update`;
  if (b.current) return "Up to date";
  return b.developer === "on" ? "Older. It starts on the new files by itself when no sign-in is under way" : "Older. Reload it at chrome://extensions: agent-auth could not tell whether Developer mode is on there";
}

export interface UpdateApproval {
  v: 1;
  kind: "update_approval";
  id: string;
  broker_id: string;
  device_id: string;
  action: "install" | "rollback";
  repo: string;
  from_commit: string;
  to_commit: string;
  digest: string;
  updater_changes: boolean;
  issued_at: number;
  expires_at: number;
}

/**
 * The computer names another code for this phone than the phone's own key has.
 *
 * The code says which phone may install software there with full rights, so it
 * must not come from the computer: one that was taken over would give the
 * code of a phone it added itself.
 */
export const otherCode = (own: string, status: UpdateStatus | undefined): boolean => !!status?.your_code && status.your_code !== own;

/** Which phones may start an update there, in the computer's words apart from this one. */
export function whoMay(status: UpdateStatus): string {
  const all = status.who_may ?? [];
  if (status.you_may && all.length <= 1) return "This phone only";
  return all.length ? all.join(", ") : "No phone yet";
}

/** Refusals the app has words of its own for (`explain`). */
const OWN_WORDS = new Set(["unknown_op", "unknown_device", "not_confirmed", "owner_only", "too_large", "expired"]);

/** Why something was not done or cannot be shown. `code`: the computer's refusal, or null where the words are the app's anyway. */
export function whyNot(error: string | null, code: string | null, name: string): string | null {
  if (!error || code === null || OWN_WORDS.has(code)) return error;
  return `${name} refused. It says: ${quoted(error)}`;
}

/** The computer's words, or that they are left out (see `plain`). */
export const quoted = (text: unknown): string => plain(text) ?? "(not shown: it could be mistaken for a code or a command)";

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const list = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.filter((x) => x && typeof x === "object") : []);
const hex = (v: unknown, pattern: RegExp): string => (typeof v === "string" && pattern.test(v) ? v : "");
const oneOf = <T extends string>(v: unknown, all: readonly T[], otherwise: T): T => (all.includes(v as T) ? (v as T) : otherwise);

/**
 * The computer's answer, as far as it is what it should be. Everything the
 * screen shows of it comes through here: each field has its type, and no text
 * in it can pass for a setup code.
 */
export function readStatus(raw: unknown): UpdateStatus {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, any>;
  const version = (v: any): Version | null => (v && typeof v === "object" ? { commit: hex(v.commit, COMMIT), at: num(v.at) } : null);
  const o = r.offer;
  return {
    set_up: r.set_up === true,
    possible: r.possible === true,
    your_code: typeof r.your_code === "string" ? r.your_code : "", // compared, never shown
    you_may: r.you_may === true,
    who_may: (Array.isArray(r.who_may) ? r.who_may : []).map(quoted),
    pair_to_allow: r.pair_to_allow === true,
    repo: typeof r.repo === "string" && plain(r.repo) === r.repo ? r.repo : "",
    branch: typeof r.branch === "string" && plain(r.branch) === r.branch ? r.branch : "",
    waiting: r.waiting === true,
    phase: oneOf(r.phase, ["idle", "checking", "installing"] as const, "idle"),
    at: num(r.at),
    error: r.error ? quoted(r.error) : "",
    checked_at: num(r.checked_at),
    installed: version(r.installed) ?? undefined,
    previous: version(r.previous),
    offer: o && typeof o === "object" ? {
      commit: hex(o.commit, COMMIT),
      from: hex(o.from, COMMIT),
      ancestry: oneOf(o.ancestry, ["newer", "unknown"] as const, "unknown"),
      commits: list(o.commits).map((c) => ({ sha: hex(c.sha, COMMIT), title: quoted(c.title), by: quoted(c.by), at: "" })),
      total: num(o.total),
      files: num(o.files),
      digest: hex(o.digest, /^[0-9a-f]{64}$/),
      size: num(o.size),
      changed: (["dependencies", "installer", "updater"] as const).filter((kind) => Array.isArray(o.changed) && o.changed.includes(kind)),
      updater_changes: o.updater_changes === true,
      min_phone_build: num(o.min_phone_build),
      checks: oneOf(o.checks, ["passed", "failed", "running", "none", "unknown"] as const, "unknown"),
    } : null,
    last: r.last && typeof r.last === "object" ? {
      action: oneOf(r.last.action, ["install", "rollback", "refused"] as const, "refused"),
      ok: r.last.ok === true,
      from: hex(r.last.from, COMMIT),
      to: hex(r.last.to, COMMIT),
      at: num(r.last.at),
      detail: r.last.detail ? quoted(r.last.detail) : "",
    } : null,
    extension: {
      folder: quoted(r.extension?.folder),
      browsers: list(r.extension?.browsers).map((b) => ({
        name: quoted(b.name), version: "", current: b.current === true, managed: b.managed === true, developer: oneOf(b.developer, ["on", "off", ""] as const, ""),
      })),
    },
  };
}

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** 16 letters for this phone's key: the first 80 bits of its SHA-256. Typed at the computer once, to name this phone. */
export function keyCode(publicKey: string): string {
  const bits = Array.from(sha256(b64uDecode(publicKey)).slice(0, 10), (b) => b.toString(2).padStart(8, "0")).join("");
  const text = (bits.match(/.{5}/g) ?? []).map((five) => LETTERS[parseInt(five, 2)]).join("");
  return (text.match(/.{4}/g) ?? []).join("-");
}

/** Longer than any update takes. */
export const INSTALL_LIMIT_S = 25 * 60;

/** An update is under way. One that has said so for too long was cut off, and must not lock the screen for ever. */
export function installing(status: UpdateStatus, nowS: number): boolean {
  return status.phase === "installing" && nowS - (status.at ?? 0) < INSTALL_LIMIT_S;
}

const COMMIT = /^[0-9a-f]{40}$/;
const GOOD_FOR_S = 300;

/** What gets signed: this computer, from this version, to these exact bytes. */
export function buildApproval(input: {
  action: "install" | "rollback";
  status: UpdateStatus;
  brokerId: string;
  deviceId: string;
  nowS: number;
  random: (n: number) => Uint8Array;
}): UpdateApproval {
  const { action, status } = input;
  const to = action === "install" ? status.offer : status.previous;
  if (!to || !status.installed || !status.repo) throw new Error("There is no version to approve.");
  if (!COMMIT.test(to.commit) && !(action === "rollback" && to.commit === "")) throw new Error("The computer did not name an exact version.");
  const digest = action === "install" ? (status.offer?.digest ?? "") : "";
  if (action === "install" && !/^[0-9a-f]{64}$/.test(digest)) throw new Error("The computer did not say which files it would install.");
  return {
    v: 1,
    kind: "update_approval",
    id: b64uEncode(input.random(18)),
    broker_id: input.brokerId,
    device_id: input.deviceId,
    action,
    repo: status.repo,
    from_commit: status.installed.commit,
    to_commit: to.commit,
    digest,
    updater_changes: action === "install" && status.offer?.updater_changes === true,
    issued_at: input.nowS,
    expires_at: input.nowS + GOOD_FOR_S,
  };
}

/** What GitHub tells this phone itself about the offered version, not by way of the computer. */
export type Checked =
  | { state: "agrees"; checks: Offer["checks"]; commits: Commit[]; total: number; changed: Offer["changed"]; /** GitHub names no more than so many files. */ allFiles: boolean }
  /** On the branch, but GitHub does not know the version the computer says it runs, so there is nothing to compare with. */
  | { state: "unlisted"; checks: Offer["checks"] }
  | { state: "differs"; why: string }
  | { state: "unreachable" };

/** The files worth a second look, as in scripts/updater.py. */
const WATCHED: Record<string, Offer["changed"][number]> = {
  "requirements.lock": "dependencies",
  "requirements-build.lock": "dependencies",
  "scripts/install-separate-user.sh": "installer",
  "scripts/updater.py": "updater",
};
const FILES_NAMED = 300;

type Fetch = (url: string) => Promise<{ status: number; json(): Promise<unknown> }>;

interface Compared {
  status?: string;
  total_commits?: number;
  files?: { filename?: string; previous_filename?: string }[];
  commits?: { sha: string; commit?: { message?: string; author?: { name?: string }; committer?: { date?: string } } }[];
}

/** How the tests of a version went, in the words scripts/updater.py uses. */
async function testsOf(url: string, get: Fetch): Promise<Offer["checks"]> {
  const r = await get(url);
  if (r.status !== 200) return "unknown";
  const runs = ((await r.json()) as { check_runs?: { conclusion: string | null }[] }).check_runs ?? [];
  if (!runs.length) return "none";
  if (runs.some((c) => ["failure", "timed_out", "cancelled", "action_required", "startup_failure"].includes(c.conclusion ?? ""))) return "failed";
  return runs.some((c) => c.conclusion === null) ? "running" : "passed";
}

/** The phone's own answer where it has one, else the computer's. */
export const testsSaid = (offer: Offer, checked: Checked | undefined): Offer["checks"] =>
  (checked?.state === "agrees" || checked?.state === "unlisted") && checked.checks !== "unknown" ? checked.checks : offer.checks;

/**
 * Ask GitHub directly whether the offered version is on the branch, and what
 * is in it. The computer's account of it came through the broker, so without
 * this a broker that was taken over could describe one version and offer
 * another. It compares with the version the approval will name as the installed
 * one, which the updater checks: a wrong one there gets nothing installed.
 */
export async function askGitHub(status: UpdateStatus, get: Fetch = (url) => fetch(url)): Promise<Checked> {
  const { offer, repo, branch } = status;
  if (!offer || !repo || !branch || !/^[\w.-]+\/[\w.-]+$/.test(repo) || !COMMIT.test(offer.commit)) return { state: "unreachable" };
  const compare = `https://api.github.com/repos/${repo}/compare/`;
  try {
    const on = await get(`${compare}${offer.commit}...${encodeURIComponent(branch)}`);
    if (on.status === 404) return { state: "differs", why: `GitHub does not know this version in ${repo}.` };
    if (on.status !== 200) return { state: "unreachable" };
    const where = ((await on.json()) as Compared).status;
    if (where !== "identical" && where !== "ahead") return { state: "differs", why: `This version is not on the ${branch} branch of ${repo}.` };
    const from = status.installed?.commit ?? "";
    const checks = await testsOf(`https://api.github.com/repos/${repo}/commits/${offer.commit}/check-runs?per_page=100`, get);
    if (offer.from !== from) return { state: "differs", why: "The computer compared this version with another one than it says it runs." };
    if (!COMMIT.test(from)) return { state: "unlisted", checks };
    const diff = await get(`${compare}${from}...${offer.commit}`);
    if (diff.status === 404) return { state: "unlisted", checks };
    if (diff.status !== 200) return { state: "unreachable" };
    const body = (await diff.json()) as Compared;
    if (body.status !== "ahead") return { state: "differs", why: "This version does not build on the one installed now." };
    const commits = (body.commits ?? []).slice(-60).reverse();
    const files = body.files ?? [];
    const touched = files.flatMap((f) => [f.filename, f.previous_filename]).map((name) => WATCHED[name ?? ""]);
    return {
      state: "agrees",
      checks,
      changed: [...new Set(touched.filter((kind) => kind !== undefined))],
      allFiles: Array.isArray(body.files) && files.length < FILES_NAMED,
      total: body.total_commits ?? commits.length,
      commits: commits.map((c) => ({
        sha: c.sha,
        title: quoted((c.commit?.message ?? "").split("\n")[0].slice(0, 140)),
        by: quoted(c.commit?.author?.name ?? ""),
        at: c.commit?.committer?.date ?? "",
      })),
    };
  } catch {
    return { state: "unreachable" };
  }
}

/** Why this offer cannot be approved here, or null. */
export function blocked(offer: Offer, checked: Checked | undefined, phoneBuild: number | null): string | null {
  if (checked?.state === "differs") return `${checked.why} Do not install it: something between you and GitHub is not telling the truth.`;
  if (phoneBuild !== null && offer.min_phone_build > phoneBuild) {
    return `This version needs build ${offer.min_phone_build} of this app or newer, and this is build ${phoneBuild}. Update the app in TestFlight first, or this phone could no longer approve anything there.`;
  }
  return null;
}

/** What to look at twice before saying yes. */
export function cautions(offer: Offer, checked: Checked | undefined): string[] {
  const out: string[] = [];
  const tests = testsSaid(offer, checked);
  if (tests === "failed") out.push("Its tests failed on GitHub.");
  else if (tests === "running") out.push("Its tests are still running on GitHub.");
  else if (tests !== "passed") out.push("GitHub has no test result for it.");
  // The computer's word and this phone's own look: either is enough to say so.
  const changed = new Set([...offer.changed, ...(checked?.state === "agrees" ? checked.changed : [])]);
  if (checked?.state === "unlisted" || (checked?.state !== "agrees" && offer.ancestry !== "newer")) {
    out.push("GitHub does not know the version this computer says it runs, so nobody can check what changes. Install only if you put a version of your own there.");
  }
  if (checked?.state === "agrees" && !checked.allFiles) out.push("So many files change that GitHub does not name them all.");
  if (offer.updater_changes || changed.has("updater")) out.push("It changes the updater, the part that runs with full rights over the computer.");
  if (changed.has("dependencies")) out.push("It changes which outside packages are installed.");
  if (changed.has("installer")) out.push("It changes the installer. That part only takes effect when the installer is run at the computer.");
  if (checked?.state === "unreachable") out.push("This phone could not ask GitHub itself, so the list below is the computer's word.");
  return out;
}

export const short = (commit: string | undefined): string => (commit ? commit.slice(0, 7) : "not published");

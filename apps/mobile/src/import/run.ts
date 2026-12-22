import type { Random } from "../crypto/sealed";
import { type ApproverRecord, type Me, type Trusted, trustedApprovers } from "./approvers";
import type { Login } from "./export";
import { type VaultItem, TooLong, sealLogin, sealersFor } from "./seal";

/** From the chosen logins to the computer's vault. The screen is app/import.tsx. */

/** The two things this needs from AdminClient. */
export interface ImportClient {
  read<T>(op: string, args: Record<string, unknown>, interactive?: boolean): Promise<T>;
  writeAll<T>(prompt: string, op: string, argsList: Record<string, unknown>[], onAnswer: (index: number, answer: T) => void): Promise<void>;
}

interface Site {
  approvers: string[];
  blocked: boolean;
  stored: { label: string; kinds: string[] }[];
}
interface Targets {
  approvers: ApproverRecord[];
  sites: Record<string, Site>;
  /** The computer can keep seeds that only phones open. Absent from one that is too old to. */
  phone_codes?: boolean;
}

export interface Plan {
  /** What can be stored, with the approvers each goes to. */
  ready: { login: Login; approvers: string[] }[];
  approvers: Map<string, Trusted>;
  /** Sites none of the approvers this phone can vouch for may unlock. */
  unsealable: string[];
  /** Authenticator codes left out because the computer's agent-auth is too old to keep them on the phone. */
  codesTooOld: number;
  /** Sites whose codes are left out because the owner's rules accept no phone there. */
  codesNoPhone: string[];
  /** Approvers a chosen site accepts that this phone cannot vouch for, who could be given the keys later. */
  leftOut: { id: string; name: string }[];
  /** Passwords and seeds the computer already has for the same site and account. */
  alreadyStored: number;
  /** Sites the agent is blocked from. Imported all the same; the block stays. */
  blocked: string[];
}

const SITES_PER_READ = 200;

export async function planImport(client: ImportClient, me: Me, logins: Login[]): Promise<Plan> {
  const origins = [...new Set(logins.map((l) => l.origin))].sort();
  const sites = new Map<string, Site>();
  const records = new Map<string, ApproverRecord>();
  let keepsCodes = true;
  for (let i = 0; i < origins.length; i += SITES_PER_READ) {
    const got = await client.read<Targets>("vault.import_targets", { origins: origins.slice(i, i + SITES_PER_READ) }, true);
    for (const [origin, site] of Object.entries(got.sites)) sites.set(origin, site);
    for (const r of got.approvers) records.set(r.device_id, r);
    keepsCodes &&= got.phone_codes === true;
  }
  const trusted = trustedApprovers([...records.values()], me);
  const plan: Plan = { ready: [], approvers: trusted, unsealable: [], codesTooOld: 0, codesNoPhone: [], leftOut: [], alreadyStored: 0, blocked: [] };
  const leftOut = new Map<string, string>();
  const unsealable = new Set<string>();
  for (const given of logins) {
    let login = given;
    const site = sites.get(login.origin);
    const accepted = site?.approvers ?? [];
    for (const id of accepted) if (!trusted.has(id)) leftOut.set(id, records.get(id)?.label ?? "another device");
    const approvers = accepted.filter((id) => trusted.has(id));
    if (!approvers.length) {
      unsealable.add(login.origin);
      continue;
    }
    if (login.totp && !(keepsCodes && approvers.some((id) => trusted.get(id)?.kind === "phone"))) {
      if (keepsCodes) plan.codesNoPhone.push(login.origin);
      else plan.codesTooOld += 1;
      login = { ...login, totp: undefined };
      if (!login.password && !login.passkeys.length) continue;
    }
    const kinds = site?.stored.find((s) => s.label === login.label)?.kinds ?? [];
    plan.alreadyStored += Number(!!login.password && kinds.includes("password")) + Number(!!login.totp && kinds.includes("totp"));
    plan.ready.push({ login, approvers });
  }
  plan.unsealable = [...unsealable];
  plan.leftOut = [...leftOut].map(([id, name]) => ({ id, name }));
  plan.blocked = [...sites].filter(([, s]) => s.blocked).map(([o]) => o);
  return plan;
}

export interface ImportCounts {
  password: number;
  totp: number;
  passkey: number;
  skipped: number;
}

export interface Progress {
  phase: "sealing" | "sending";
  done: number;
  total: number;
}

// The relay refuses an envelope over 256 KB. Sealing the call grows it by a third.
const MAX_BATCH_CHARS = 150_000;
const MAX_BATCH_ITEMS = 400;

export function batches(items: [string, VaultItem][]): Record<string, VaultItem>[] {
  const out: Record<string, VaultItem>[] = [];
  let size = 0;
  let count = 0;
  for (const [id, item] of items) {
    // Labels may hold non-ASCII text, at most 4 bytes per character.
    const n = id.length + JSON.stringify(item).length + 3 * (item.label.length * 2) + 8;
    if (!out.length || size + n > MAX_BATCH_CHARS || count >= MAX_BATCH_ITEMS) {
      out.push({});
      size = count = 0;
    }
    out[out.length - 1][id] = item;
    size += n;
    count += 1;
  }
  return out;
}

/** Sealed once and kept by the caller, so sending again after a lost answer sends the same items. */
export async function sealPlan(
  plan: Plan,
  nowS: number,
  random: Random,
  onProgress: (p: Progress) => void = () => undefined,
): Promise<{ batches: Record<string, VaultItem>[]; tooLong: string[] }> {
  const items: [string, VaultItem][] = [];
  const tooLong: string[] = [];
  const all = sealersFor(new Map([...plan.approvers].map(([id, a]) => [id, a.encPublicKey])), random);
  const phones = new Set([...plan.approvers].filter(([, a]) => a.kind === "phone").map(([id]) => id));
  for (const [i, { login, approvers }] of plan.ready.entries()) {
    try {
      items.push(...sealLogin(login, new Map(approvers.map((id) => [id, all.get(id)!])), phones, nowS, random));
    } catch (e) {
      if (!(e instanceof TooLong)) throw e;
      tooLong.push(login.origin);
    }
    if (i % 20 === 19) {
      onProgress({ phase: "sealing", done: i + 1, total: plan.ready.length });
      await new Promise((r) => setTimeout(r, 0)); // let the screen draw
    }
  }
  return { batches: batches(items), tooLong };
}

/** `sent` remembers finished batches across tries; a failed try throws and can be repeated with the same one. */
export async function sendImport(
  client: ImportClient,
  prompt: string,
  sealed: Record<string, VaultItem>[],
  options: { replace: boolean; source: string },
  sent: Map<number, ImportCounts>,
  onProgress: (p: Progress) => void = () => undefined,
): Promise<ImportCounts> {
  const left = sealed.map((_, i) => i).filter((i) => !sent.has(i));
  if (left.length) {
    onProgress({ phase: "sending", done: sent.size, total: sealed.length });
    await client.writeAll<{ counts: ImportCounts }>(
      prompt,
      "vault.import_sealed",
      left.map((i) => ({ items: sealed[i], replace: options.replace, source: options.source })),
      (n, answer) => {
        sent.set(left[n], answer.counts);
        onProgress({ phase: "sending", done: sent.size, total: sealed.length });
      },
    );
  }
  const total: ImportCounts = { password: 0, totp: 0, passkey: 0, skipped: 0 };
  for (const c of sent.values()) for (const k of Object.keys(total) as (keyof ImportCounts)[]) total[k] += c[k];
  return total;
}

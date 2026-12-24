import { RelayClient } from "@/relay/client";
import { type Pairing, computerLabel } from "@/storage/pairingStore";
import type { SignedFillRequest, SignedHandoffRequest, SignedRequest, SignedSessionRequest, SignedTransferRequest } from "@/protocol/types";

import { classify } from "./classify";

/** A verified request together with the computer it came from. */
export interface Entry<T> {
  pairing: Pairing;
  signed: T;
}

export interface Inbox {
  requests: Entry<SignedRequest>[];
  transfers: Entry<SignedTransferRequest>[];
  /** Logins the Chrome extension asks to fill into the person's own browser. */
  fills: Entry<SignedFillRequest>[];
  /** Requests to sign the person's own Chrome in by handing it a session. */
  sessions: Entry<SignedSessionRequest>[];
  /** Pages the broker opened without a window, for the person to sign in by hand. */
  handoffs: Entry<SignedHandoffRequest>[];
  /** Requests a relay offered that failed verification. Shown as a count, never as content. */
  dropped: number;
  /** How many paired computers' relays could not be reached. */
  unreachable: number;
  /** Which ones. Requests already seen from them stay listed. */
  unreachableComputers: Pairing[];
  /** Requests seen before that their computer no longer lists, though their time is not up and they were not answered here. */
  withdrawn: Found[];
}

export const emptyInbox = (): Inbox => ({
  requests: [],
  transfers: [],
  fills: [],
  sessions: [],
  handoffs: [],
  dropped: 0,
  unreachable: 0,
  unreachableComputers: [],
  withdrawn: [],
});

/** Any verified request, tagged with which screen shows it. */
export type Found =
  | ({ kind: "approval" } & Entry<SignedRequest>)
  | ({ kind: "transfer" } & Entry<SignedTransferRequest>)
  | ({ kind: "fill" } & Entry<SignedFillRequest>)
  | ({ kind: "session" } & Entry<SignedSessionRequest>)
  | ({ kind: "handoff" } & Entry<SignedHandoffRequest>);

export const relayFor = (pairing: Pairing): RelayClient =>
  new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);

// Requests that passed the signature check, by id. A screen opened from the
// list or from a push finds its request here instead of asking every relay
// again. Only verified envelopes are ever stored, so nothing shown from here
// skipped the check.
const verified = new Map<string, Found>();

const nowS = () => Math.floor(Date.now() / 1000);

function remember(found: Found): void {
  verified.set(found.signed.request.id, found);
}

// Requests that left their computer's list before their time, by id: the agent
// stopped waiting, or another device answered. Kept so the list can say so.
const withdrawn = new Map<string, Found>();

// Answered from this phone: the relay hides these at once, which is not a withdrawal.
const answeredHere = new Set<string>();

/** Note that this phone is sending an answer to a request. */
export function answering(id: string): void {
  answeredHere.add(id);
}

/** Forget a request that was answered here, or whose end the person has been told. */
export function forgetRequest(id: string): void {
  verified.delete(id);
  withdrawn.delete(id);
}

// What each computer's relay listed last, verified or not: what `changedAt` compares with.
const listedAt = new Map<string, string[]>();

/** Whether this computer's relay lists something else than when it was last read. Waits up to `waitS` for that, if the relay can. */
export async function changedAt(pairing: Pairing, waitS: number): Promise<boolean> {
  const seen = listedAt.get(pairing.brokerId) ?? [];
  const now = (await relayFor(pairing).pending({ waitS, seen })).map((item) => item.id);
  return now.length !== seen.length || now.some((id) => !seen.includes(id));
}

/** What one computer's relay holds for this phone, verified. Throws if the relay cannot be reached. */
async function fetchOne(pairing: Pairing): Promise<{ found: Found[]; dropped: number }> {
  const pending = await relayFor(pairing).pending();
  listedAt.set(pairing.brokerId, pending.map((item) => item.id));
  const broker = { id: pairing.brokerId, publicKey: pairing.brokerPublicKey };
  const now = nowS();
  const found: Found[] = [];
  let dropped = 0;
  for (const item of pending) {
    const result = classify(item.envelope, broker, pairing.deviceId, now);
    if (result.kind === "dropped") dropped += 1;
    else if (result.kind !== "ignore") found.push({ ...result, pairing } as Found);
  }
  // This computer's part of the cache is replaced by what it holds now.
  const listed = new Set(found.map((f) => f.signed.request.id));
  for (const [id, entry] of verified) {
    if (entry.pairing.brokerId !== pairing.brokerId) continue;
    verified.delete(id);
    if (!listed.has(id) && !answeredHere.has(id) && entry.signed.request.expires_at > now) withdrawn.set(id, entry);
  }
  // A relay that has just restarted lists nothing until the computer puts its requests back.
  for (const id of listed) withdrawn.delete(id);
  for (const [id, entry] of withdrawn) if (entry.signed.request.expires_at <= now) withdrawn.delete(id);
  found.forEach(remember);
  return { found, dropped };
}

function add(inbox: Inbox, found: Found): void {
  if (found.kind === "approval") inbox.requests.push(found);
  else if (found.kind === "transfer") inbox.transfers.push(found);
  else if (found.kind === "fill") inbox.fills.push(found);
  else if (found.kind === "session") inbox.sessions.push(found);
  else inbox.handoffs.push(found);
}

/** Requests from these computers that were verified before and still have time left. */
function known(pairings: Pairing[]): Found[] {
  const now = nowS();
  return [...verified.values()].filter((f) => f.signed.request.expires_at > now && pairings.some((p) => p.brokerId === f.pairing.brokerId));
}

/** The list as last known, to show while the computers are asked again. */
export function knownInbox(pairings: Pairing[]): Inbox {
  const inbox = emptyInbox();
  known(pairings).forEach((f) => add(inbox, f));
  return inbox;
}

/**
 * Fetch what is pending for every paired computer and keep only what that
 * computer really signed. Each envelope is checked against the key of the
 * pairing whose mailbox it arrived in, so one computer (or its relay) cannot
 * speak for another.
 */
export async function fetchInbox(pairings: Pairing[]): Promise<Inbox> {
  const inbox = emptyInbox();
  await Promise.all(
    pairings.map(async (pairing) => {
      try {
        const { found, dropped } = await fetchOne(pairing);
        found.forEach((f) => add(inbox, f));
        inbox.dropped += dropped;
      } catch {
        inbox.unreachable += 1;
        inbox.unreachableComputers.push(pairing);
        // Not hearing from it does not mean it stopped asking.
        for (const entry of known([pairing])) add(inbox, entry);
      }
    }),
  );
  inbox.withdrawn = [...withdrawn.values()].filter((f) => pairings.some((p) => p.brokerId === f.pairing.brokerId));
  return inbox;
}

/**
 * What an empty list means. A computer that did not answer may be holding a
 * request, so its silence is never reported as nothing waiting.
 */
export function emptyText(unreachable: Pairing[], paired: number): string {
  if (unreachable.length === 0) return "Nothing waiting for you.";
  const unknown = `Can't tell whether ${unreachable.map(computerLabel).join(" or ")} has a request for you.`;
  const answered = paired - unreachable.length;
  return answered > 0 ? `${unknown} Nothing is waiting from your other computer${answered === 1 ? "" : "s"}.` : unknown;
}

export type Lookup = { found: Found } | { found: null; unreachable: Pairing[] };

/**
 * One request by id. Answers from what was already verified when it can, and
 * otherwise as soon as any computer's relay returns it: a second computer
 * whose relay is down does not hold this one up.
 */
export async function findRequest(id: string, pairings: Pairing[], fresh = false): Promise<Lookup> {
  const known = verified.get(id);
  if (known && !fresh) {
    if (known.signed.request.expires_at > nowS()) return { found: known };
    verified.delete(id);
  }
  const unreachable: Pairing[] = [];
  return new Promise<Lookup>((resolve) => {
    let waiting = pairings.length;
    if (waiting === 0) return resolve({ found: null, unreachable });
    for (const pairing of pairings) {
      fetchOne(pairing)
        .then(({ found }) => {
          const match = found.find((f) => f.signed.request.id === id);
          if (match) resolve({ found: match });
        })
        .catch(() => unreachable.push(pairing))
        .finally(() => {
          waiting -= 1;
          if (waiting === 0) resolve({ found: null, unreachable });
        });
    }
  });
}

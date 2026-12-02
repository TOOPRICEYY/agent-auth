import { RelayClient } from "@/relay/client";
import type { Pairing } from "@/storage/pairingStore";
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
  /** Which ones. */
  unreachableComputers: Pairing[];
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
});

/** Any verified request, tagged with which screen shows it. */
export type Found =
  | ({ kind: "approval" } & Entry<SignedRequest>)
  | ({ kind: "transfer" } & Entry<SignedTransferRequest>)
  | ({ kind: "fill" } & Entry<SignedFillRequest>)
  | ({ kind: "session" } & Entry<SignedSessionRequest>)
  | ({ kind: "handoff" } & Entry<SignedHandoffRequest>);

export type RequestKind = Found["kind"];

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

/** Forget a request that has been answered or is gone. */
export function forgetRequest(id: string): void {
  verified.delete(id);
}

/** What one computer's relay holds for this phone, verified. Throws if the relay cannot be reached. */
async function fetchOne(pairing: Pairing): Promise<{ found: Found[]; dropped: number }> {
  const pending = await relayFor(pairing).pending();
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
  for (const [id, entry] of verified) if (entry.pairing.brokerId === pairing.brokerId) verified.delete(id);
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
      }
    }),
  );
  return inbox;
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

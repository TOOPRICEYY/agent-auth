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
  /** Paired computers whose relay could not be reached. */
  unreachable: number;
}

export const relayFor = (pairing: Pairing): RelayClient =>
  new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);

/**
 * Fetch what is pending for every paired computer and keep only what that
 * computer really signed. Each envelope is checked against the key of the
 * pairing whose mailbox it arrived in, so one computer (or its relay) cannot
 * speak for another.
 */
export async function fetchInbox(pairings: Pairing[]): Promise<Inbox> {
  const inbox: Inbox = { requests: [], transfers: [], fills: [], sessions: [], handoffs: [], dropped: 0, unreachable: 0 };
  const now = Math.floor(Date.now() / 1000);
  await Promise.all(
    pairings.map(async (pairing) => {
      let pending;
      try {
        pending = await relayFor(pairing).pending();
      } catch {
        inbox.unreachable += 1;
        return;
      }
      const broker = { id: pairing.brokerId, publicKey: pairing.brokerPublicKey };
      for (const item of pending) {
        const result = classify(item.envelope, broker, pairing.deviceId, now);
        if (result.kind === "approval") inbox.requests.push({ pairing, signed: result.signed });
        else if (result.kind === "transfer") inbox.transfers.push({ pairing, signed: result.signed });
        else if (result.kind === "fill") inbox.fills.push({ pairing, signed: result.signed });
        else if (result.kind === "session") inbox.sessions.push({ pairing, signed: result.signed });
        else if (result.kind === "handoff") inbox.handoffs.push({ pairing, signed: result.signed });
        else if (result.kind === "dropped") inbox.dropped += 1;
      }
    }),
  );
  return inbox;
}

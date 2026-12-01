import { RelayClient } from "@/relay/client";
import type { Pairing } from "@/storage/pairingStore";
import type { SignedRequest } from "@/protocol/types";

import { checkRequest } from "./decide";

export interface Inbox {
  requests: SignedRequest[];
  /** Requests the relay offered that failed verification. Shown as a count, never as content. */
  dropped: number;
}

export const relayFor = (pairing: Pairing): RelayClient =>
  new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);

/** Fetch pending requests and keep only those the paired computer really signed. */
export async function fetchInbox(pairing: Pairing): Promise<Inbox> {
  const pending = await relayFor(pairing).pending();
  const now = Math.floor(Date.now() / 1000);
  const broker = { id: pairing.brokerId, publicKey: pairing.brokerPublicKey };
  const requests: SignedRequest[] = [];
  let dropped = 0;
  for (const item of pending) {
    const problem = checkRequest(item.envelope, broker, now);
    if (problem === null) requests.push(item.envelope);
    else if (problem !== "expired") dropped += 1;
  }
  return { requests, dropped };
}

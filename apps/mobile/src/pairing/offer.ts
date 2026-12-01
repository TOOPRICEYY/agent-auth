import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { b64uDecode, b64uEncode } from "../protocol/base64url";
import { canonicalBytes } from "../protocol/canonical";

/** What the QR code on the computer carries. Twin of agent_auth/pairing.py. */
export interface PairingOffer {
  relay: string;
  mailbox: string;
  device_token: string;
  broker_id: string;
  broker_pub: string;
  /** Seen only by the camera, never sent anywhere. Proves we scanned the screen. */
  secret: string;
}

const PREFIX = "agentauth://pair#";
// Version 2: the pairing proof also covers the approver's kind and machine id.
// A version 1 side would compute a different proof, so it is refused up front.
const OFFER_VERSION = 2;
const FIELDS = ["relay", "mailbox", "device_token", "broker_id", "broker_pub", "secret"] as const;

export function parseOffer(uri: string): PairingOffer {
  if (!uri.startsWith(PREFIX)) throw new Error("This is not an agent-auth pairing code.");
  const body = JSON.parse(new TextDecoder().decode(b64uDecode(uri.slice(PREFIX.length)))) as Record<string, unknown>;
  if (body.v !== OFFER_VERSION) {
    const older = typeof body.v === "number" && body.v < OFFER_VERSION;
    throw new Error(
      older
        ? "This pairing code is from an older agent-auth. Update agent-auth on the computer."
        : "This pairing code is from a newer version. Update the app.",
    );
  }
  for (const field of FIELDS) {
    if (typeof body[field] !== "string" || !body[field]) throw new Error("The pairing code is incomplete.");
  }
  const offer = Object.fromEntries(FIELDS.map((f) => [f, body[f]])) as unknown as PairingOffer;
  const development = typeof __DEV__ !== "undefined" && __DEV__; // Expo Go allows http, for working on the app
  if (/^http:\/\//.test(offer.relay) && !development) {
    // The system refuses plain http from an app, and would say so only as
    // "fetch failed". Say what to do on the computer instead.
    throw new Error(
      "This code points at a relay without HTTPS, which a phone cannot use. On the computer, run " +
        "\"agent-auth relay install\" (it adds HTTPS through Tailscale), then \"agent-auth pair\" again.",
    );
  }
  if (!/^https?:\/\//.test(offer.relay)) throw new Error("The pairing code has a bad relay address.");
  return offer;
}

/** What the broker records about an approver. Every field is covered by the proof. */
export interface PairingDevice {
  device_id: string;
  name: string;
  public_key: string;
  enc_public_key: string;
  /** This app is always a phone. Desktop approvers send "mac" and their machine id. */
  kind: "phone" | "mac";
  machine_id: string;
}

export function pairingProof(secret: string, device: PairingDevice): string {
  const covered = {
    device_id: device.device_id,
    name: device.name,
    public_key: device.public_key,
    enc_public_key: device.enc_public_key,
    kind: device.kind,
    machine_id: device.machine_id,
  };
  return b64uEncode(hmac(sha256, b64uDecode(secret), canonicalBytes(covered)));
}

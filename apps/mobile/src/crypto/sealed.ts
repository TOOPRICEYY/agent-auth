import { gcm } from "@noble/ciphers/aes.js";
import { p256 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { b64uDecode, b64uEncode } from "../protocol/base64url";
import { canonicalBytes } from "../protocol/canonical";

/**
 * Sealed boxes: encrypt to a P-256 public key. Twin of agent_auth/sealed.py,
 * which explains the construction and why the context string matters.
 *
 *   shared = ECDH(esk, recipient)                  32-byte x coordinate
 *   key    = HKDF-SHA256(shared, salt = epk || recipient, info, 32)
 *   ct     = nonce(12) || AES-256-GCM(key, nonce, plaintext, aad = info)
 */

export interface SealedBox {
  epk: string;
  ct: string;
}

/** Source of randomness. Passed in because React Native has no global one. */
export type Random = (length: number) => Uint8Array;

export class OpenError extends Error {
  constructor() {
    super("sealed box did not open");
  }
}

function derive(secretKey: Uint8Array, theirPoint: Uint8Array, epk: Uint8Array, recipient: Uint8Array, info: Uint8Array) {
  // Compressed output is 0x02/0x03 followed by x; ECDH uses x alone.
  // getSharedSecret rejects points that are not on the curve.
  const shared = p256.getSharedSecret(secretKey, theirPoint, true).slice(1);
  const salt = new Uint8Array(epk.length + recipient.length);
  salt.set(epk);
  salt.set(recipient, epk.length);
  return hkdf(sha256, shared, salt, info, 32);
}

function newScalar(random: Random): Uint8Array {
  let esk = random(32);
  while (!p256.utils.isValidSecretKey(esk)) esk = random(32);
  return esk;
}

export function seal(recipientPub: string, plaintext: Uint8Array, info: Uint8Array, random: Random): SealedBox {
  const recipient = b64uDecode(recipientPub);
  const esk = newScalar(random);
  const epk = p256.getPublicKey(esk, false);
  const key = derive(esk, recipient, epk, recipient, info);
  const nonce = random(12);
  const body = gcm(key, nonce, info).encrypt(plaintext);
  const ct = new Uint8Array(12 + body.length);
  ct.set(nonce);
  ct.set(body, 12);
  esk.fill(0);
  key.fill(0);
  return { epk: b64uEncode(epk), ct: b64uEncode(ct) };
}

/**
 * Seals many boxes to one recipient with one ephemeral key, for an import of
 * hundreds of items: the two curve operations then happen once, not once per
 * box, which on a phone is the difference between a moment and minutes.
 *
 * Safe because each box still gets its own key. HKDF mixes in `info`, and the
 * callers' `info` names the item, so no two boxes share a key; the nonce is
 * fresh besides. Each call must be given a different `info`. On the wire
 * these are ordinary boxes, and `openBox` cannot tell them apart.
 */
export function boxesFor(recipientPub: string, random: Random): (plaintext: Uint8Array, info: Uint8Array) => SealedBox {
  const recipient = b64uDecode(recipientPub);
  const esk = newScalar(random);
  const epk = p256.getPublicKey(esk, false);
  const shared = p256.getSharedSecret(esk, recipient, true).slice(1);
  esk.fill(0);
  const salt = new Uint8Array(epk.length + recipient.length);
  salt.set(epk);
  salt.set(recipient, epk.length);
  return (plaintext, info) => {
    const key = hkdf(sha256, shared, salt, info, 32);
    const nonce = random(12);
    const body = gcm(key, nonce, info).encrypt(plaintext);
    const ct = new Uint8Array(12 + body.length);
    ct.set(nonce);
    ct.set(body, 12);
    key.fill(0);
    return { epk: b64uEncode(epk), ct: b64uEncode(ct) };
  };
}

export function openBox(secretKey: Uint8Array, box: SealedBox, info: Uint8Array): Uint8Array {
  try {
    const epk = b64uDecode(box.epk);
    const raw = b64uDecode(box.ct);
    const key = derive(secretKey, epk, epk, p256.getPublicKey(secretKey, false), info);
    try {
      return gcm(key, raw.slice(0, 12), info).decrypt(raw.slice(12));
    } finally {
      key.fill(0);
    }
  } catch {
    throw new OpenError();
  }
}

// Contexts. Canonical JSON, so both languages build identical bytes.

export const vaultKeyInfo = (origin: string, account: string, item: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/vault-key/v1", origin, account, item });

/** For the key of a seed that only phones may use. A purpose of its own, so it cannot be asked for as a vault key. */
export const codeKeyInfo = (origin: string, account: string, item: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/phone-code-key/v1", origin, account, item });

/** What the item's own ciphertext is bound to, so items cannot be swapped between accounts. */
export const itemInfo = (origin: string, account: string, item: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/vault-item/v1", origin, account, item });

export const replyKeyInfo = (requestId: string, item: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/reply-key/v1", request_id: requestId, item });

export const otpInfo = (requestId: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/otp/v1", request_id: requestId });

export const fillKeyInfo = (requestId: string, item: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/fill-key/v1", request_id: requestId, item });

export const fillOtpInfo = (requestId: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/fill-otp/v1", request_id: requestId });
export const adminCallInfo = (callId: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/admin-call/v1", call_id: callId });

export const adminResultInfo = (callId: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/admin-result/v1", call_id: callId });

/** A secret an admin call carries in (vault.put), sealed to the broker's transport key for this call and field only. */
export const adminSecretInfo = (callId: string, field: string): Uint8Array =>
  canonicalBytes({ purpose: "agent-auth/admin-secret/v1", call_id: callId, field });

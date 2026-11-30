import { p256 } from "@noble/curves/nist.js";

import { b64uDecode, b64uEncode } from "../protocol/base64url";
import { canonicalBytes } from "../protocol/canonical";

/**
 * ECDSA P-256 over canonical JSON. Twin of approvals/signing.py.
 * Signatures are raw r||s, public keys are uncompressed SEC1 points, both base64url.
 */

export function publicKeyOf(secretKey: Uint8Array): string {
  return b64uEncode(p256.getPublicKey(secretKey, false));
}

export function signObject(secretKey: Uint8Array, obj: unknown): string {
  return b64uEncode(p256.sign(canonicalBytes(obj), secretKey));
}

export function verifyObject(publicKey: string, obj: unknown, sig: string): boolean {
  try {
    // lowS: false because the broker signs with OpenSSL, which does not
    // normalise s to the low half. Either value is a valid ECDSA signature.
    return p256.verify(b64uDecode(sig), canonicalBytes(obj), b64uDecode(publicKey), { lowS: false });
  } catch {
    return false;
  }
}

export const isValidSecretKey = (bytes: Uint8Array): boolean => p256.utils.isValidSecretKey(bytes);

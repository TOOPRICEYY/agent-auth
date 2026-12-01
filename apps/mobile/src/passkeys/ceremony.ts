import { sha256 } from "@noble/hashes/sha2.js";

import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import type { ApprovalRequest, WebAuthnResult } from "../protocol/types";

/**
 * Enclave mode: the agent's passkey lives in this phone's Secure Enclave and
 * the phone signs each sign-in itself. Twin of src/agent_auth/webauthn.py and
 * apps/mac/Sources/ApproverCore/WebAuthn.swift; protocol/testvectors pins all
 * three to the same bytes.
 *
 * The computer asking is not trusted with what gets signed. This file decides,
 * from the request on screen alone:
 *   - the clientDataJSON names exactly the origin shown, for this ceremony;
 *   - the site id (rp_id) is that origin's host or a parent domain of it;
 *   - the authenticator data, which names the site the signature is valid
 *     for, is built here. A computer that shows "github.com" cannot get a
 *     signature a bank would accept.
 */

/** What this phone remembers about a passkey it made. The key itself stays in the Enclave. */
export interface StoredPasskey {
  credentialId: string;
  rpId: string;
  origin: string;
  account: string;
  userName: string;
  brokerId: string;
  createdAt: number;
}

export type CeremonyProblem =
  | "other_device" // the key is on another approver
  | "insecure_origin"
  | "rp_id_mismatch"
  | "bad_client_data"
  | "not_held"; // asked to sign with a key this phone does not have

export type CeremonyPlan =
  | { op: "create"; rpId: string; userName: string }
  | { op: "get"; rpId: string; passkey: StoredPasskey; authenticatorData: Uint8Array; message: Uint8Array };

const UP = 0x01;
const UV = 0x04;
const AT = 0x40;

export function rpIdMatches(rpId: string, origin: string): boolean {
  let host: string;
  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    return false;
  }
  const id = rpId.toLowerCase();
  return id.length > 0 && (host === id || host.endsWith(`.${id}`));
}

function secureOrigin(origin: string): boolean {
  return origin.startsWith("https://") || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
}

function checkClientData(raw: Uint8Array, kind: string, origin: string): boolean {
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  } catch {
    return false;
  }
  if (typeof data !== "object" || data === null) return false;
  const d = data as Record<string, unknown>;
  if (d.type !== kind || d.origin !== origin || d.crossOrigin === true) return false;
  // A site's challenge is random; one this short is not a real challenge.
  if (typeof d.challenge !== "string" || !/^[A-Za-z0-9_-]+$/.test(d.challenge)) return false;
  try {
    return b64uDecode(d.challenge).length >= 16;
  } catch {
    return false;
  }
}

/** rpIdHash (32) || flags (1) || signCount (4) || attested credential data. */
export function authenticatorData(rpId: string, flags: number, attested?: Uint8Array): Uint8Array {
  const out = new Uint8Array(37 + (attested?.length ?? 0));
  out.set(sha256(utf8(rpId)));
  out[32] = flags;
  // The counter stays 0, as Apple's own passkeys do. A key that can never be
  // copied has no clone to detect, and 0 tells the site not to compare.
  if (attested) out.set(attested, 37);
  return out;
}

/** The new key as a COSE_Key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}, canonical CBOR. */
export function coseEs256(point: Uint8Array): Uint8Array {
  if (point.length !== 65 || point[0] !== 4) throw new Error("not an uncompressed P-256 point");
  const out = new Uint8Array(77);
  out.set([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
  out.set(point.subarray(1, 33), 10);
  out.set([0x22, 0x58, 0x20], 42);
  out.set(point.subarray(33), 45);
  return out;
}

/** AAGUID (16 zero bytes: claims no particular model) || id length || id || COSE key. */
export function attestedCredential(credentialId: Uint8Array, point: Uint8Array): Uint8Array {
  const cose = coseEs256(point);
  const out = new Uint8Array(18 + credentialId.length + cose.length);
  out[16] = credentialId.length >> 8;
  out[17] = credentialId.length & 0xff;
  out.set(credentialId, 18);
  out.set(cose, 18 + credentialId.length);
  return out;
}

/** What gets signed for a sign-in: authenticatorData || SHA-256(clientDataJSON). */
export function assertionMessage(authData: Uint8Array, clientData: Uint8Array): Uint8Array {
  const out = new Uint8Array(authData.length + 32);
  out.set(authData);
  out.set(sha256(clientData), authData.length);
  return out;
}

/**
 * Decide whether this phone may perform the ceremony in `request`, and what
 * exactly it would sign. Runs before anything is shown as approvable, and
 * again (the same function) at the moment of signing.
 */
export function planCeremony(
  request: ApprovalRequest,
  deviceId: string,
  held: StoredPasskey[],
): CeremonyPlan | CeremonyProblem {
  const w = request.webauthn;
  if (!w) throw new Error("not a passkey ceremony");
  if (w.device_id !== deviceId) return "other_device";
  if (!secureOrigin(request.origin)) return "insecure_origin";
  if (!rpIdMatches(w.rp_id, request.origin)) return "rp_id_mismatch";
  let clientData: Uint8Array;
  try {
    clientData = b64uDecode(w.client_data_json);
  } catch {
    return "bad_client_data";
  }
  if (!checkClientData(clientData, `webauthn.${w.op}`, request.origin)) return "bad_client_data";
  if (w.op === "create") return { op: "create", rpId: w.rp_id, userName: w.user_name };
  // Only a key made for this site, and from a request for this same origin.
  const passkey = held.find((p) => w.credential_ids.includes(p.credentialId) && p.rpId === w.rp_id);
  if (!passkey) return "not_held";
  const auth = authenticatorData(w.rp_id, UP | UV);
  return { op: "get", rpId: w.rp_id, passkey, authenticatorData: auth, message: assertionMessage(auth, clientData) };
}

export const PROBLEM_TEXT: Record<CeremonyProblem, string> = {
  other_device: "This passkey is held on another of your approvers. Approve there.",
  insecure_origin: "The site is not using HTTPS, so its passkey cannot be used.",
  rp_id_mismatch: "The passkey request names a different site from the one shown. Deny it.",
  bad_client_data: "The passkey request does not match the site shown. Deny it.",
  not_held: "This phone does not hold the passkey the site asked for.",
};

/** The result for a sign-in, once the Enclave has signed `plan.message` (DER signature). */
export function getResult(plan: Extract<CeremonyPlan, { op: "get" }>, signatureDer: Uint8Array): WebAuthnResult {
  return {
    credential_id: plan.passkey.credentialId,
    authenticator_data: b64uEncode(plan.authenticatorData),
    signature: b64uEncode(signatureDer),
    public_key: "",
  };
}

/** The result for a new passkey, once the Enclave has made the key. */
export function createResult(rpId: string, credentialId: Uint8Array, point: Uint8Array): WebAuthnResult {
  return {
    credential_id: b64uEncode(credentialId),
    authenticator_data: b64uEncode(authenticatorData(rpId, UP | UV | AT, attestedCredential(credentialId, point))),
    signature: "",
    public_key: b64uEncode(point),
  };
}

import { gcm } from "@noble/ciphers/aes.js";
import { p256 } from "@noble/curves/nist.js";

import { type Random, type SealedBox, boxesFor, codeKeyInfo, itemInfo, vaultKeyInfo } from "../crypto/sealed";
import { b64uEncode, utf8 } from "../protocol/base64url";
import type { Login, Passkey } from "./export";

/**
 * Turns logins into finished vault items on this phone. Twin of
 * LocalVault._put (agent_auth/vault/local.py): each secret under its own
 * random key, and that key sealed to each approver. What leaves this file is
 * ciphertext, so the computer that stores it never sees the login.
 */
export interface VaultItem {
  origin: string;
  label: string;
  /** "phone_totp": an authenticator seed only phones can open (approvals/phoneCode.ts). */
  kind: "password" | "phone_totp" | "passkey";
  created: number;
  meta: Record<string, string | number>;
  ct: string;
  keys: Record<string, SealedBox>;
}

const PKCS8_HEAD = [
  0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
];

/** A P-256 private key as PKCS#8 with its public half: the form the broker writes and Chrome loads. */
export function pkcs8(secretKey: Uint8Array): Uint8Array {
  return Uint8Array.from([...PKCS8_HEAD, ...secretKey, 0xa1, 0x44, 0x03, 0x42, 0x00, ...p256.getPublicKey(secretKey, false)]);
}

const base64 = (bytes: Uint8Array) => {
  const text = b64uEncode(bytes).replace(/-/g, "+").replace(/_/g, "/");
  return text + "=".repeat((4 - (text.length % 4)) % 4);
};

/** The vault refuses a longer ciphertext (vault/local.py, _B64U). No real login comes near it. */
const MAX_CT = 4096;
export class TooLong extends Error {}

export type Sealers = Map<string, (plaintext: Uint8Array, info: Uint8Array) => SealedBox>;

/** One sealer per approver, for a whole import. See `boxesFor` on why they are reused. */
export const sealersFor = (approvers: Map<string, string>, random: Random): Sealers =>
  new Map([...approvers].map(([id, key]) => [id, boxesFor(key, random)]));

function item(
  login: Login,
  kind: VaultItem["kind"],
  secret: object,
  meta: VaultItem["meta"],
  sealers: Sealers,
  nowS: number,
  random: Random,
): [string, VaultItem] {
  const { origin, label } = login;
  const id = `itm_${b64uEncode(random(12))}`;
  const key = random(32);
  const nonce = random(12);
  const plain = utf8(JSON.stringify(secret));
  try {
    const body = gcm(key, nonce, itemInfo(origin, label, id)).encrypt(plain);
    const ct = new Uint8Array(12 + body.length);
    ct.set(nonce);
    ct.set(body, 12);
    const text = b64uEncode(ct);
    if (text.length > MAX_CT) throw new TooLong(`the ${kind} for ${origin} is too long to store`);
    const info = (kind === "phone_totp" ? codeKeyInfo : vaultKeyInfo)(origin, label, id);
    const keys = Object.fromEntries([...sealers].map(([device, seal]) => [device, seal(key, info)]));
    return [id, { origin, label, kind, created: nowS, meta, ct: text, keys }];
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}

const passkeySecret = (p: Passkey) => {
  const key = pkcs8(p.secretKey);
  try {
    return { credential_id: p.credentialId, user_handle: p.userHandle, private_key_pkcs8: base64(key), user_name: p.userName };
  } finally {
    key.fill(0);
  }
};

/**
 * Every item for one login, as [item id, item]. `sealers` are the approvers
 * this site accepts, `phones` the ones among them that are phones: an
 * authenticator seed goes to those only, and never to a computer.
 */
export function sealLogin(login: Login, sealers: Sealers, phones: ReadonlySet<string>, nowS: number, random: Random): [string, VaultItem][] {
  if (!sealers.size) throw new Error("no approver to seal to");
  const toPhones = new Map([...sealers].filter(([id]) => phones.has(id)));
  if (login.totp && !toPhones.size) throw new Error("no phone to seal the authenticator code to");
  const make = (kind: VaultItem["kind"], secret: object, meta: VaultItem["meta"] = {}, to = sealers) =>
    item(login, kind, secret, meta, to, nowS, random);
  return [
    ...(login.password ? [make("password", login.password)] : []),
    ...(login.totp ? [make("phone_totp", login.totp, {}, toPhones)] : []),
    // The format carries no use counter. Synced passkeys always report 0, and a site must accept that.
    ...login.passkeys.map((p) => make("passkey", passkeySecret(p), { rp_id: p.rpId, credential_id: p.credentialId, sign_count: 0 })),
  ];
}

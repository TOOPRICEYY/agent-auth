import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";

/** Time-based codes (RFC 6238), computed on this phone. Twin of agent_auth/auth/totp.py. */
export interface TotpSeed {
  secret: string; // base32
  digits: number;
  period: number;
  algorithm: string;
}

const HASHES = { SHA1: sha1, SHA256: sha256, SHA512: sha512 } as const;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(buffer >> bits) & 31];
    }
    buffer &= (1 << bits) - 1;
  }
  return bits ? out + B32[(buffer << (5 - bits)) & 31] : out;
}

export function fromBase32(text: string): Uint8Array {
  const clean = text.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (!/^[A-Z2-7]+$/.test(clean) || [1, 3, 6].includes(clean.length % 8)) throw new Error("not a base32 key");
  const out = new Uint8Array(Math.floor((clean.length * 5) / 8));
  let buffer = 0;
  let bits = 0;
  let at = 0;
  for (const c of clean) {
    buffer = (buffer << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (buffer >> bits) & 255;
    }
    buffer &= (1 << bits) - 1;
  }
  return out;
}

/** What the vault and this phone can use: the same limits as the broker's (vault/importers.py). */
export function usableSeed(seed: TotpSeed): boolean {
  let bytes: Uint8Array;
  try {
    bytes = fromBase32(seed.secret);
  } catch {
    return false;
  }
  return (
    bytes.length >= 10 &&
    seed.algorithm in HASHES &&
    [6, 7, 8].includes(seed.digits) &&
    Number.isInteger(seed.period) &&
    seed.period >= 15 &&
    seed.period <= 120
  );
}

export function totpCode(seed: TotpSeed, atS: number): string {
  const hash = HASHES[seed.algorithm as keyof typeof HASHES];
  if (!hash) throw new Error("this kind of code is not supported");
  const counter = new Uint8Array(8);
  new DataView(counter.buffer).setBigUint64(0, BigInt(Math.floor(atS / seed.period)));
  const key = fromBase32(seed.secret);
  const mac = hmac(hash, key, counter);
  key.fill(0);
  const at = mac[mac.length - 1] & 15;
  const n = (((mac[at] & 127) << 24) | (mac[at + 1] << 16) | (mac[at + 2] << 8) | mac[at + 3]) >>> 0;
  return String(n % 10 ** seed.digits).padStart(seed.digits, "0");
}

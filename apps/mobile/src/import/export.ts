import { p256 } from "@noble/curves/nist.js";

import { b64uDecode } from "../protocol/base64url";

/**
 * What another password manager handed this phone, turned into logins the
 * vault can hold. Twin of the rules in agent_auth/vault/importers.py: the same
 * exports must give the same logins whichever way they come in.
 *
 * Pure: no storage, no network, no logging. Reasons for leaving something out
 * name the site at most, never a username, password, seed or key.
 */

/** One credential, as modules/credential-exchange hands it over. Binary fields are base64url. */
export type ExportedCredential =
  | { type: "password"; username: string; password: string }
  | { type: "totp"; username: string; secret: string; digits: number; period: number; algorithm: string }
  | { type: "passkey"; credentialId: string; rpId: string; userHandle: string; userName: string; key: string };

export interface ExportedData {
  /** The app it came from, as that app names itself. */
  exporter: string;
  items: { urls: string[]; credentials: ExportedCredential[] }[];
}

export interface TotpSeed {
  secret: string; // base32
  digits: number;
  period: number;
  algorithm: string;
}

export interface Passkey {
  credentialId: string; // standard base64, as the vault stores it
  rpId: string;
  userHandle: string; // standard base64
  userName: string;
  secretKey: Uint8Array; // the P-256 scalar
}

/** Everything the export holds for one site and one username. */
export interface Login {
  origin: string;
  label: string;
  password?: { username: string; password: string };
  totp?: TotpSeed;
  passkeys: Passkey[];
  /** Every https address the export listed with it. Offered to the owner in address.ts, never used by itself. */
  addresses: string[];
}

export interface Skipped {
  origin: string; // "" when there was no usable web address
  reason: string;
}

export interface ParsedExport {
  exporter: string;
  logins: Login[];
  skipped: Skipped[];
}

const MAX_LABEL = 200;
const NO_ADDRESS = "no web address (an app login or a note)";

/**
 * "https://GitHub.com/login" → "https://github.com", exactly as the broker
 * writes origins (policy/engine.py, origin_of). Written out rather than left
 * to `URL`, whose host handling differs between JavaScript engines: the vault
 * key is sealed under this very text.
 */
export function webOrigin(url: string): { origin: string; problem: string } {
  const text = url.trim();
  if (!text) return { origin: "", problem: NO_ADDRESS };
  const m = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(?:[^/?#@]*@)?([^/?#:@]+)(?::(\d{1,5}))?(?:[/?#].*)?$/i.exec(text);
  const scheme = (m?.[1] ?? "https").toLowerCase();
  if (!m || (scheme !== "https" && scheme !== "http")) return { origin: "", problem: "not a web address (an app login)" };
  const host = m[2].toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  if (!labels.every((l) => /^[a-z0-9_-]{1,63}$/.test(l)) || (!m[1] && labels.length < 2)) {
    return { origin: "", problem: "a web address this app cannot read" };
  }
  const port = m[3] === undefined ? 0 : Number(m[3]);
  if (port > 65535) return { origin: "", problem: "a web address this app cannot read" };
  const suffix = port === 0 || port === (scheme === "https" ? 443 : 80) ? "" : `:${port}`;
  const origin = `${scheme}://${host}${suffix}`;
  return { origin, problem: scheme === "https" ? "" : "not HTTPS: a secret typed there can be read in transit" };
}

/** WebAuthn's rule: the relying party id is the site's host or a parent domain of it. */
export function rpIdMatches(rpId: string, origin: string): boolean {
  const host = origin.replace(/^https?:\/\//, "").replace(/:\d+$/, "");
  return host === rpId || host.endsWith(`.${rpId}`);
}

// eslint-disable-next-line no-control-regex
const clean = (text: string) => text.replace(/[\x00-\x1f\x7f]/g, "").trim();
/** At most `n` characters without cutting an emoji in half. */
const cut = (text: string, n: number) => [...text].slice(0, n).join("").trim();
const labelFrom = (username: string) => cut(clean(username), MAX_LABEL) || "default";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(bytes: Uint8Array): string {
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

/**
 * Apple's type for the seed is plain bytes, and does not say whether they are
 * the key or its base32 text. Text is recognisable: 16 random bytes all
 * landing on base32 letters and digits happens about once in 10^10 even
 * allowing lower case, so bytes that do are taken as text.
 */
export function seedFrom(raw: Uint8Array): string {
  const text = String.fromCharCode(...raw).replace(/[ -]/g, "").replace(/=+$/, "").toUpperCase();
  return text.length >= 16 && /^[A-Z2-7]+$/.test(text) ? text : base32(raw);
}

function totpFrom(c: Extract<ExportedCredential, { type: "totp" }>): TotpSeed {
  const secret = seedFrom(b64uDecode(c.secret));
  const algorithm = c.algorithm.toUpperCase().replace("-", "");
  const ok =
    Math.floor((secret.length * 5) / 8) >= 10 &&
    ![1, 3, 6].includes(secret.length % 8) && // no whole number of bytes: not base32
    ["SHA1", "SHA256", "SHA512"].includes(algorithm) &&
    [6, 7, 8].includes(c.digits) &&
    Number.isInteger(c.period) &&
    c.period >= 15 &&
    c.period <= 120;
  if (!ok) throw new Error("authenticator seed not understood (only time-based codes of 6 to 8 digits are supported)");
  return { secret, digits: c.digits, period: c.period, algorithm };
}

/** Reads one DER value: its tag, its content, and what follows it. */
function der(bytes: Uint8Array): { tag: number; body: Uint8Array; rest: Uint8Array } {
  let length = bytes[1];
  let at = 2;
  if (length === undefined) throw new Error("short");
  if (length & 0x80) {
    const n = length & 0x7f;
    if (n < 1 || n > 2) throw new Error("length");
    length = 0;
    for (let i = 0; i < n; i++) length = (length << 8) | (bytes[at++] ?? 0);
  }
  if (at + length > bytes.length) throw new Error("short");
  return { tag: bytes[0], body: bytes.subarray(at, at + length), rest: bytes.subarray(at + length) };
}

const same = (a: Uint8Array, b: number[]) => a.length === b.length && b.every((x, i) => a[i] === x);
const EC_PUBLIC_KEY = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/** The scalar inside a PKCS#8 P-256 private key. The other way round is `pkcs8` in seal.ts. */
export function p256Scalar(pkcs8: Uint8Array): Uint8Array {
  let secret: Uint8Array;
  try {
    const version = der(der(pkcs8).body);
    const algorithm = der(version.rest);
    const kind = der(algorithm.body);
    if (!same(kind.body, EC_PUBLIC_KEY)) throw new Error("kind");
    if (!same(der(kind.rest).body, P256)) throw new Error("curve");
    const inner = der(der(algorithm.rest).body); // OCTET STRING holding ECPrivateKey
    const key = der(der(inner.body).rest); // after its version
    if (key.tag !== 4 || key.body.length > 32) throw new Error("scalar");
    secret = new Uint8Array(32);
    secret.set(key.body, 32 - key.body.length);
  } catch {
    throw new Error("passkey is not a P-256 (ES256) key, the only kind Chrome's authenticator can load");
  }
  if (!p256.utils.isValidSecretKey(secret)) throw new Error("passkey private key is not valid");
  return secret;
}

/** Standard base64 with padding: the encoding the vault and Chrome's DevTools protocol use. */
export function toBase64(b64u: string): string {
  const text = b64u.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  return text + "=".repeat((4 - (text.length % 4)) % 4);
}

function passkeyFrom(c: Extract<ExportedCredential, { type: "passkey" }>): Passkey {
  const rpId = c.rpId.trim().toLowerCase().replace(/\.$/, "");
  if (!rpId || !rpId.split(".").every((l) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l))) {
    throw new Error("passkey has no usable site id");
  }
  const id = b64uDecode(c.credentialId);
  if (id.length < 1 || id.length > 767) throw new Error("passkey credential id is missing or too long");
  if (b64uDecode(c.userHandle).length > 64) throw new Error("passkey user handle is longer than WebAuthn allows");
  return {
    credentialId: toBase64(c.credentialId),
    rpId,
    userHandle: toBase64(c.userHandle),
    userName: cut(clean(c.userName), MAX_LABEL),
    secretKey: p256Scalar(b64uDecode(c.key)),
  };
}

const equal = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * One Login per site and username. Identical copies merge. Two different
 * passwords, seeds or keys for the same account are a conflict: nothing here
 * can tell which is current, so neither is offered and the site is listed.
 */
export function readExport(data: ExportedData): ParsedExport {
  const logins = new Map<string, Login>();
  const skipped: Skipped[] = [];
  const conflicts = new Set<string>();
  const byCredential = new Map<string, { login: Login; passkey: Passkey }>();
  const badCredentials = new Set<string>();

  let listed: string[] = []; // the current item's https addresses
  const at = (origin: string, label: string): Login => {
    const key = `${origin}\n${label}`;
    let login = logins.get(key);
    if (!login) logins.set(key, (login = { origin, label, passkeys: [], addresses: [] }));
    login.addresses = [...new Set([...login.addresses, ...listed])];
    return login;
  };
  const set = <K extends "password" | "totp">(origin: string, label: string, kind: K, value: NonNullable<Login[K]>) => {
    const key = `${origin}\n${label}\n${kind}`;
    if (conflicts.has(key)) return;
    const login = at(origin, label);
    if (login[kind] === undefined) {
      login[kind] = value;
    } else if (!equal(login[kind], value)) {
      delete login[kind];
      conflicts.add(key);
      const what = kind === "password" ? "passwords" : "authenticator seeds";
      skipped.push({ origin, reason: `two different ${what} for the same account; add the right one by hand` });
    }
  };

  for (const item of data.items) {
    const origins = item.urls.map(webOrigin);
    const usable = origins.find((o) => !o.problem);
    listed = origins.filter((o) => !o.problem).map((o) => o.origin);
    const first = origins[0] ?? { origin: "", problem: NO_ADDRESS };
    const username = clean(item.credentials.map((c) => (c.type === "password" ? c.username : "")).find(Boolean) ?? "");
    let left = false; // one line per item for a missing address, not one per credential
    for (const c of item.credentials) {
      if (c.type === "passkey") {
        let passkey: Passkey;
        try {
          passkey = passkeyFrom(c);
        } catch (e) {
          const reason = e instanceof Error && e.message.startsWith("passkey") ? e.message : "passkey could not be read";
          skipped.push({ origin: usable?.origin ?? "", reason });
          continue;
        }
        const id = passkey.credentialId;
        const known = byCredential.get(id);
        if (badCredentials.has(id)) continue;
        if (known) {
          if (known.passkey.rpId !== passkey.rpId || !equal([...known.passkey.secretKey], [...passkey.secretKey])) {
            known.login.passkeys = known.login.passkeys.filter((p) => p !== known.passkey);
            badCredentials.add(id);
            skipped.push({ origin: known.login.origin, reason: "two different passkeys with the same id" });
          }
          continue;
        }
        // Used on an address of the item that the passkey covers, else on the site it names itself.
        const origin = origins.find((o) => !o.problem && rpIdMatches(passkey.rpId, o.origin))?.origin ?? `https://${passkey.rpId}`;
        const login = at(origin, labelFrom(passkey.userName || username));
        login.passkeys.push(passkey);
        byCredential.set(id, { login, passkey });
        continue;
      }
      if (c.type === "password" && !c.password) continue; // nothing secret to store
      if (!usable) {
        if (!left) skipped.push({ origin: first.origin, reason: first.problem });
        left = true;
        continue;
      }
      if (c.type === "password") {
        set(usable.origin, labelFrom(username), "password", { username: c.username.trim(), password: c.password });
      } else {
        try {
          set(usable.origin, labelFrom(username || c.username), "totp", totpFrom(c));
        } catch {
          skipped.push({ origin: usable.origin, reason: "authenticator seed not understood (only time-based codes of 6 to 8 digits are supported)" });
        }
      }
    }
  }
  const found = [...logins.values()].filter((l) => l.password || l.totp || l.passkeys.length);
  found.sort((a, b) => (a.origin === b.origin ? (a.label < b.label ? -1 : 1) : a.origin < b.origin ? -1 : 1));
  return { exporter: cut(clean(data.exporter), 60) || "another app", logins: found, skipped };
}

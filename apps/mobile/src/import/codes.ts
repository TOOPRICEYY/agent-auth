import { gcm } from "@noble/ciphers/aes.js";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { type TotpSeed, base32, fromBase32, usableSeed } from "../otp/totp";
import { b64uDecode, utf8 } from "../protocol/base64url";

/**
 * Reads what authenticator apps and sites hand out: the QR code of a site's
 * setup page, Google Authenticator's transfer codes, and the backup files of
 * 2FAS and Aegis, whose encrypted ones are opened here with their password.
 *
 * Pure: no storage, no network, no logging. Nothing here puts a seed or a
 * password into an error message.
 */
export interface FoundCode {
  /** The app's or site's own words, for the owner to recognise it by. Never proof of which site it is for. */
  issuer: string;
  account: string;
  seed: TotpSeed;
}

export interface CodesRead {
  codes: FoundCode[];
  /** What was there and cannot be used, named as the app names it. */
  skipped: { name: string; reason: string }[];
  /** Google Authenticator splits a long list over several QR codes. `index` counts from 0. */
  part?: { id: number; index: number; of: number };
}

export class NotCodes extends Error {}
/** The file is encrypted and needs the password set when it was made. */
export class NeedsPassword extends Error {}
export class WrongPassword extends Error {
  constructor() {
    super("That password does not open this file.");
  }
}

const COUNTER = "counts instead of using the time, which agent-auth does not support";
const STEAM = "a Steam code, which has a format of its own";
const ODD = "a kind of code agent-auth does not support";

// eslint-disable-next-line no-control-regex
const clean = (text: unknown) => [...String(text ?? "").replace(/[\x00-\x1f\x7f]/g, "").trim()].slice(0, 200).join("");
const nameOf = (issuer: string, account: string) => [issuer, account].filter(Boolean).join(" · ") || "a code with no name";

function add(out: CodesRead, kind: string, issuer: string, account: string, seed: TotpSeed): void {
  const name = nameOf(issuer, account);
  if (kind === "hotp") out.skipped.push({ name, reason: COUNTER });
  else if (kind === "steam" || issuer.toLowerCase() === "steam") out.skipped.push({ name, reason: STEAM });
  else if (kind !== "totp" || !usableSeed(seed)) out.skipped.push({ name, reason: ODD });
  else out.codes.push({ issuer, account, seed: { ...seed, secret: base32(fromBase32(seed.secret)) } });
}

const number = (value: unknown, otherwise: number) => (value === undefined || value === null || value === "" ? otherwise : Number(value));
const hashName = (value: unknown) => String(value || "SHA1").toUpperCase().replace(/^HMAC|-/g, "");

const decode = (text: string) => {
  try {
    return decodeURIComponent(text.replace(/\+/g, "%20"));
  } catch {
    return text;
  }
};

/** Written out rather than left to `URL`, which React Native only half implements. */
function parts(uri: string): { kind: string; path: string; query: Map<string, string> } {
  const m = /^otpauth(?:-migration)?:\/\/([^/?#]*)(?:\/([^?#]*))?(?:\?([^#]*))?/i.exec(uri.trim());
  if (!m) throw new NotCodes("That is not an authenticator code.");
  const query = new Map<string, string>();
  for (const pair of (m[3] ?? "").split("&")) {
    const at = pair.indexOf("=");
    if (at > 0) query.set(pair.slice(0, at).toLowerCase(), pair.slice(at + 1));
  }
  return { kind: m[1].toLowerCase(), path: m[2] ?? "", query };
}

function readOne(uri: string, out: CodesRead): void {
  const { kind, path, query } = parts(uri);
  const label = decode(path);
  const colon = label.indexOf(":");
  const issuer = clean(decode(query.get("issuer") ?? "") || (colon > 0 ? label.slice(0, colon) : ""));
  const account = clean(colon >= 0 ? label.slice(colon + 1) : label);
  add(out, kind, issuer, account, {
    secret: decode(query.get("secret") ?? ""),
    digits: number(query.get("digits"), 6),
    period: number(query.get("period"), 30),
    algorithm: hashName(query.get("algorithm")),
  });
}

// -- Google Authenticator: a protocol buffer in base64 -----------------------------

type Field = { no: number; value: number | Uint8Array };

function* fields(bytes: Uint8Array): Generator<Field> {
  let at = 0;
  const varint = () => {
    let n = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = bytes[at++];
      if (byte === undefined || shift > 63) throw new Error("damaged");
      n += (byte & 127) * 2 ** shift;
      if (byte < 128) return n;
    }
  };
  while (at < bytes.length) {
    const tag = varint();
    const no = Math.floor(tag / 8);
    if ((tag & 7) === 0) yield { no, value: varint() };
    else if ((tag & 7) === 2) {
      const length = varint();
      if (at + length > bytes.length) throw new Error("damaged");
      yield { no, value: bytes.subarray(at, (at += length)) };
    } else throw new Error("damaged");
  }
}

const G_HASH = ["SHA1", "SHA1", "SHA256", "SHA512", "MD5"];

function readGoogle(uri: string, out: CodesRead): void {
  try {
    const data = decodeURIComponent(parts(uri).query.get("data") ?? "").replace(/[\s=]/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    const part = { id: 0, index: 0, of: 1 };
    let any = false;
    for (const { no, value } of fields(b64uDecode(data))) {
      if (no === 3) part.of = Number(value);
      else if (no === 4) part.index = Number(value);
      else if (no === 5) part.id = Number(value);
      else if (no === 1 && typeof value !== "number") {
        any = true;
        const f = new Map([...fields(value)].map((x) => [x.no, x.value]));
        const text = (n: number) => clean(new TextDecoder().decode((f.get(n) as Uint8Array | undefined) ?? new Uint8Array()));
        const issuer = text(3);
        // The name repeats the issuer: "GitHub:gabe".
        const account = issuer && text(2).toLowerCase().startsWith(`${issuer.toLowerCase()}:`) ? text(2).slice(issuer.length + 1).trim() : text(2);
        const digits = Number(f.get(5) ?? 0);
        const type = Number(f.get(6) ?? 0);
        add(out, type === 1 ? "hotp" : "totp", issuer, account, {
          secret: base32((f.get(1) as Uint8Array | undefined) ?? new Uint8Array()),
          digits: digits === 2 ? 8 : 6,
          period: 30,
          algorithm: G_HASH[Number(f.get(4) ?? 0)] ?? "?",
        });
      }
    }
    if (!any || !(part.of >= 1 && part.of <= 100 && part.index >= 0 && part.index < part.of)) throw new Error("damaged");
    out.part = part;
  } catch {
    throw new NotCodes("That Google Authenticator code could not be read. Try again.");
  }
}

/** A scanned QR code, or text holding one address per line. */
export function readCodes(text: string): CodesRead {
  const out: CodesRead = { codes: [], skipped: [] };
  const lines = text.split(/[\r\n]+/).map((l) => l.trim()).filter((l) => /^otpauth(-migration)?:/i.test(l));
  if (!lines.length) throw new NotCodes("There is no authenticator code in that.");
  for (const line of lines) {
    if (/^otpauth-migration:/i.test(line)) readGoogle(line, out);
    else readOne(line, out);
  }
  return out;
}

// -- backup files ---------------------------------------------------------------------

const b64 = (text: string) => b64uDecode(text.replace(/[\s=]/g, "").replace(/\+/g, "-").replace(/\//g, "_"));
const hex = (text: string) => {
  if (!/^([0-9a-f]{2})*$/i.test(text)) throw new Error("damaged");
  return Uint8Array.from(text.match(/../g) ?? [], (h) => parseInt(h, 16));
};
const joined = (a: Uint8Array, b: Uint8Array) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
};
const DAMAGED = "This file is damaged, or from a version this app does not know.";

interface TwoFas {
  schemaVersion?: number;
  services?: { name?: string; secret?: string; otp?: { issuer?: string; account?: string; label?: string; tokenType?: string; digits?: number; period?: number; algorithm?: string } }[];
  servicesEncrypted?: string;
}
interface AegisDb {
  entries?: { type?: string; name?: string; issuer?: string; info?: { secret?: string; algo?: string; digits?: number; period?: number } }[];
}
interface AegisSlot {
  type?: number;
  key: string;
  key_params: { nonce: string; tag: string };
  n: number;
  r: number;
  p: number;
  salt: string;
}
interface Aegis {
  header: { slots?: AegisSlot[] | null; params?: { nonce: string; tag: string } | null };
  db: string | AegisDb;
}

function open(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array): Uint8Array | null {
  try {
    return gcm(key, nonce).decrypt(sealed);
  } catch {
    return null; // for these formats that is the wrong password
  }
}

async function twoFas(file: TwoFas, password: string | undefined): Promise<TwoFas["services"]> {
  if (!file.servicesEncrypted) return file.services;
  if (password === undefined) throw new NeedsPassword();
  const [data, salt, iv] = file.servicesEncrypted.split(":").map(b64);
  if (!iv) throw new Error("damaged");
  const key = await pbkdf2Async(sha256, utf8(password), salt, { c: 10_000, dkLen: 32 });
  const plain = open(key, iv, data);
  key.fill(0);
  if (!plain) throw new WrongPassword();
  const services = JSON.parse(new TextDecoder().decode(plain)) as TwoFas["services"];
  plain.fill(0);
  return services;
}

async function aegis(file: Aegis, password: string | undefined): Promise<AegisDb> {
  if (typeof file.db !== "string") return file.db;
  const slots = (file.header.slots ?? []).filter((s) => s.type === 1);
  if (!slots.length || !file.header.params) throw new Error("damaged");
  if (password === undefined) throw new NeedsPassword();
  for (const s of slots) {
    // The file says how hard to work. Ten times what Aegis writes is not a backup, it is a way to hang the phone.
    if (!(s.n <= 2 ** 18 && s.r <= 16 && s.p <= 4)) throw new Error("damaged");
    const wrap = await scryptAsync(utf8(password), hex(s.salt), { N: s.n, r: s.r, p: s.p, dkLen: 32, maxmem: 2 ** 30 });
    const master = open(wrap, hex(s.key_params.nonce), joined(hex(s.key), hex(s.key_params.tag)));
    wrap.fill(0);
    if (!master) continue;
    const plain = open(master, hex(file.header.params.nonce), joined(b64(file.db), hex(file.header.params.tag)));
    master.fill(0);
    if (!plain) throw new Error("damaged");
    const db = JSON.parse(new TextDecoder().decode(plain)) as AegisDb;
    plain.fill(0);
    return db;
  }
  throw new WrongPassword();
}

/** A backup file. Throws `NeedsPassword` for an encrypted one until its password is given. */
export async function readFile(text: string, password?: string): Promise<CodesRead> {
  if (!text.trimStart().startsWith("{")) return readCodes(text);
  const out: CodesRead = { codes: [], skipped: [] };
  try {
    const file = JSON.parse(text) as Record<string, unknown>;
    if ("kdfParams" in file && "encryptedData" in file) {
      throw new NotCodes(
        "Ente Auth's encrypted file takes more memory and time to open than this app has. In Ente, open a code's menu, show its QR code and scan or copy that.",
      );
    }
    if ("services" in file || "servicesEncrypted" in file) {
      for (const s of (await twoFas(file as TwoFas, password)) ?? []) {
        const otp = s.otp ?? {};
        add(out, String(otp.tokenType || "TOTP").toLowerCase(), clean(otp.issuer || s.name), clean(otp.account || otp.label), {
          secret: String(s.secret ?? ""),
          digits: number(otp.digits, 6),
          period: number(otp.period, 30),
          algorithm: hashName(otp.algorithm),
        });
      }
    } else if ("header" in file && "db" in file) {
      for (const e of (await aegis(file as unknown as Aegis, password)).entries ?? []) {
        add(out, String(e.type ?? "").toLowerCase(), clean(e.issuer), clean(e.name), {
          secret: String(e.info?.secret ?? ""),
          digits: number(e.info?.digits, 6),
          period: number(e.info?.period, 30),
          algorithm: hashName(e.info?.algo),
        });
      }
    } else throw new NotCodes("This is not a backup agent-auth knows. It reads files from 2FAS and Aegis.");
  } catch (e) {
    if (e instanceof NotCodes || e instanceof NeedsPassword || e instanceof WrongPassword) throw e;
    throw new NotCodes(DAMAGED);
  }
  return out;
}

// -- which login a code belongs to ---------------------------------------------------

export interface Place {
  origin: string;
  label: string;
}

const words = (text: string) => text.toLowerCase().replace(/\.(com|org|net|io|co)\b/g, "").replace(/[^a-z0-9]+/g, "");

/**
 * Saved logins this code may be for, likeliest first. Only ever offered: the
 * name in a QR code is whatever its maker wrote, so the owner picks.
 */
export function suggest(code: FoundCode, logins: Place[], limit = 4): Place[] {
  const issuer = words(code.issuer || code.account.split("@")[1] || "");
  const account = code.account.toLowerCase();
  const score = (l: Place) => {
    const host = l.origin.replace(/^https:\/\//, "").split(":")[0].split(".");
    const site = host.slice(0, -1).map(words);
    const named = issuer.length > 1 && site.includes(issuer) ? 4 : issuer.length > 3 && site.some((s) => s.length > 3 && (s.includes(issuer) || issuer.includes(s))) ? 2 : 0;
    return named ? named + (account && l.label.toLowerCase() === account ? 1 : 0) : 0;
  };
  return logins
    .map((l) => ({ l, s: score(l) }))
    .filter((x) => x.s > 0)
    .sort((a, b) => b.s - a.s || (a.l.origin < b.l.origin ? -1 : 1))
    .slice(0, limit)
    .map((x) => x.l);
}

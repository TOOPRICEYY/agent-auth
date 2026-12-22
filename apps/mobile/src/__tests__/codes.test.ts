import { gcm } from "@noble/ciphers/aes.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import { type Releaser, buildDecision } from "../approvals/decide";
import { CodeUnreadable, hasPhoneCode, phoneCode } from "../approvals/phoneCode";
import { publicKeyOf } from "../crypto/p256";
import { codeKeyInfo, fillOtpInfo, itemInfo, openBox, otpInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { buildFillDecision } from "../fill/fill";
import { NeedsPassword, NotCodes, WrongPassword, readCodes, readFile, suggest } from "../import/codes";
import { openSaved } from "../import/move";
import { sealLogin, sealersFor } from "../import/seal";
import { base32, fromBase32, totpCode, usableSeed } from "../otp/totp";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import type { ApprovalRequest, FillRequest, SealedCode, TransferRequest } from "../protocol/types";
import { type DeviceCard, buildTransferDecision } from "../transfer/transfer";

// Throwaway keys and seeds, made for these tests.
const key = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => i + n);
const PHONE = key(33);
const RFC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 6238's SHA-1 key
const seed = (over: object = {}) => ({ secret: RFC, digits: 6, period: 30, algorithm: "SHA1", ...over });
let n = 1;
const random = (len: number) => Uint8Array.from({ length: len }, () => (n = (Math.imul(n, 1664525) + 1013904223) >>> 0) >>> 24);
const std = (b: Uint8Array) => Buffer.from(b).toString("base64");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("working out a code", () => {
  it("matches RFC 6238", () => {
    const at = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];
    expect(at.map((t) => totpCode(seed({ digits: 8 }), t))).toEqual(["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]);
    const sha256Seed = seed({ digits: 8, algorithm: "SHA256", secret: base32(utf8("12345678901234567890123456789012")) });
    const sha512Seed = seed({ digits: 8, algorithm: "SHA512", secret: base32(utf8("1234567890".repeat(6) + "1234")) });
    expect([totpCode(sha256Seed, 59), totpCode(sha512Seed, 59)]).toEqual(["46119246", "90693936"]);
  });

  it("reads base32 as people write it, and refuses what is not", () => {
    expect(fromBase32("jbsw y3dp-ehpk 3pxp")).toEqual(fromBase32("JBSWY3DPEHPK3PXP===="));
    for (const bad of ["", "A", "ABC1", "JBSWY3DPEHPK3PX!"]) expect(() => fromBase32(bad)).toThrow();
    expect(usableSeed(seed({ digits: 5 }))).toBe(false);
    expect(usableSeed(seed({ secret: "GEZDGNBV" }))).toBe(false);
    expect(usableSeed(seed({ algorithm: "MD5" }))).toBe(false);
  });
});

// -- a QR code from Google Authenticator, written by hand from its .proto --------------

const varint = (v: number): number[] => (v < 128 ? [v] : [(v & 127) | 128, ...varint(Math.floor(v / 128))]);
const num = (no: number, v: number) => [...varint(no * 8), ...varint(v)];
const bytes = (no: number, v: Uint8Array) => [...varint(no * 8 + 2), ...varint(v.length), ...v];
const account = (o: { secret?: Uint8Array; name: string; issuer: string; algorithm?: number; digits?: number; type?: number }) =>
  bytes(1, Uint8Array.from([
    ...bytes(1, o.secret ?? utf8("12345678901234567890")), ...bytes(2, utf8(o.name)), ...bytes(3, utf8(o.issuer)),
    ...num(4, o.algorithm ?? 1), ...num(5, o.digits ?? 1), ...num(6, o.type ?? 2),
  ]));
const google = (...body: number[][]) => `otpauth-migration://offline?data=${encodeURIComponent(std(Uint8Array.from(body.flat())))}`;

describe("reading a QR code", () => {
  it("takes a site's setup code", () => {
    const { codes } = readCodes("otpauth://totp/GitHub:gabe%40example.com?secret=gezd%20gnbvgy3tqojqgezdgnbvgy3tqojq&issuer=GitHub&digits=6");
    expect(codes).toEqual([{ issuer: "GitHub", account: "gabe@example.com", seed: seed() }]);
    expect(readCodes(`otpauth://totp/me?secret=${RFC}&algorithm=HmacSHA256&period=60&digits=8`).codes[0]).toEqual({
      issuer: "", account: "me", seed: seed({ algorithm: "SHA256", period: 60, digits: 8 }),
    });
  });

  it("takes Google Authenticator's transfer codes, and knows how many there are", () => {
    const read = readCodes(google(
      account({ name: "GitHub:gabe", issuer: "GitHub" }), account({ name: "plain", issuer: "", algorithm: 2, digits: 2 }),
      account({ name: "counter", issuer: "Bank", type: 1 }), num(2, 1), num(3, 3), num(4, 1), num(5, 2_000_000_000),
    ));
    expect(read.codes).toEqual([
      { issuer: "GitHub", account: "gabe", seed: seed() },
      { issuer: "", account: "plain", seed: seed({ algorithm: "SHA256", digits: 8 }) },
    ]);
    expect(read.skipped).toEqual([{ name: "Bank · counter", reason: expect.stringContaining("instead of using the time") }]);
    expect(read.part).toEqual({ id: 2_000_000_000, index: 1, of: 3 });
  });

  it("says no to anything else, and never repeats what it read", () => {
    expect(() => readCodes("https://example.com")).toThrow(NotCodes);
    expect(() => readCodes("otpauth-migration://offline?data=AAAA")).toThrow(NotCodes);
    expect(() => readCodes(google(account({ name: "x", issuer: "y" })).slice(0, 70))).toThrow(NotCodes);
    const odd = readCodes("otpauth://totp/x?secret=hunter2!&issuer=Shop\notpauth://steam/Steam:x?secret=" + RFC);
    expect(odd.codes).toEqual([]);
    expect(odd.skipped).toHaveLength(2);
    expect(JSON.stringify(odd)).not.toMatch(/hunter2|GEZDG/);
  });
});

describe("opening a backup file", () => {
  const services = [
    { name: "GitHub", secret: RFC, otp: { account: "gabe", tokenType: "TOTP", digits: 6, period: 30, algorithm: "SHA1" } },
    { name: "Old bank", secret: RFC, otp: { tokenType: "HOTP" } },
  ];
  const twoFas = (password: string) => {
    const [salt, iv] = [random(256), random(12)];
    const k = pbkdf2(sha256, utf8(password), salt, { c: 10_000, dkLen: 32 });
    return JSON.stringify({ schemaVersion: 4, services: [], servicesEncrypted: [gcm(k, iv).encrypt(utf8(JSON.stringify(services))), salt, iv].map(std).join(":") });
  };
  const db = { version: 3, entries: [{ type: "totp", name: "gabe", issuer: "GitHub", info: { secret: RFC, algo: "SHA1", digits: 6, period: 30 } }, { type: "steam", name: "g", issuer: "Steam", info: { secret: RFC } }] };
  const aegis = (password: string, N = 1024) => {
    const [salt, master, a, b] = [random(32), random(32), random(12), random(12)];
    const wrapped = gcm(scrypt(utf8(password), salt, { N: Math.min(N, 1024), r: 8, p: 1, dkLen: 32 }), a).encrypt(master);
    const body = gcm(master, b).encrypt(utf8(JSON.stringify(db)));
    return JSON.stringify({
      version: 1,
      header: {
        slots: [{ type: 2, key: "00" }, { type: 1, key: hex(wrapped.slice(0, 32)), key_params: { nonce: hex(a), tag: hex(wrapped.slice(32)) }, n: N, r: 8, p: 1, salt: hex(salt) }],
        params: { nonce: hex(b), tag: hex(body.slice(-16)) },
      },
      db: std(body.slice(0, -16)),
    });
  };

  it("opens 2FAS and Aegis with their password, and only with it", async () => {
    for (const file of [twoFas("throwaway"), aegis("throwaway")]) {
      await expect(readFile(file)).rejects.toThrow(NeedsPassword);
      await expect(readFile(file, "wrong")).rejects.toThrow(WrongPassword);
      const { codes, skipped } = await readFile(file, "throwaway");
      expect(codes).toEqual([{ issuer: "GitHub", account: "gabe", seed: seed() }]);
      expect(skipped).toHaveLength(1);
    }
  });

  it("reads them unencrypted too, and a list of addresses", async () => {
    expect((await readFile(JSON.stringify({ schemaVersion: 4, services }))).codes).toHaveLength(1);
    expect((await readFile(JSON.stringify({ version: 1, header: { slots: null, params: null }, db }))).codes).toHaveLength(1);
    expect((await readFile(`otpauth://totp/a?secret=${RFC}\n\notpauth://totp/b?secret=${RFC}`)).codes).toHaveLength(2);
  });

  it("refuses files it cannot open, without hanging the phone", async () => {
    await expect(readFile(JSON.stringify({ version: 1, kdfParams: {}, encryptedData: "", encryptionNonce: "" }))).rejects.toThrow(/Ente/);
    await expect(readFile(aegis("x", 2 ** 24), "x")).rejects.toThrow(/damaged/);
    for (const bad of ["{", "{}", '{"servicesEncrypted":"a:b"}', '{"header":{},"db":"AAAA"}', "hello"]) await expect(readFile(bad, "x")).rejects.toThrow(NotCodes);
  });
});

describe("which login a code is for", () => {
  const logins = [
    { origin: "https://github.com", label: "work" }, { origin: "https://github.com", label: "gabe@example.com" },
    { origin: "https://signin.ebay.com", label: "g" }, { origin: "https://github.com.evil.example", label: "x" }, { origin: "https://news.example", label: "gabe@example.com" },
  ];
  it("offers the named site, the same account first, and nothing on a mere shared email", () => {
    const got = suggest({ issuer: "GitHub", account: "gabe@example.com", seed: seed() }, logins);
    expect(got.slice(0, 2)).toEqual([logins[1], logins[0]]);
    expect(got).not.toContain(logins[4]);
    expect(suggest({ issuer: "eBay", account: "", seed: seed() }, logins)).toEqual([logins[2]]);
    expect(suggest({ issuer: "", account: "gabe", seed: seed() }, logins)).toEqual([]);
  });
});

// -- answering a request ---------------------------------------------------------------

const NOW = 1_800_000_000;
const [SITE, LOGIN] = ["https://github.com", "gabe"];
const releaser: Releaser = { open: (box, info) => openBox(PHONE, box, info), random };

function sealedCode(origin = SITE, label = LOGIN, over: object = {}): SealedCode {
  const login = { origin, label, totp: seed(over), passkeys: [], addresses: [] };
  const [[item, i]] = sealLogin(login, sealersFor(new Map([["dev_phone", publicKeyOf(PHONE)]]), random), new Set(["dev_phone"]), NOW, random);
  return { item, device_id: "dev_phone", data: i.ct, ...i.keys.dev_phone };
}
const reply = key(65);
const request = (over: Partial<ApprovalRequest> = {}): ApprovalRequest => ({
  v: 1, id: "req", broker_id: "brk", created_at: NOW, expires_at: NOW + 60, origin: SITE, account: LOGIN, methods: ["otp"],
  agent: { client: "c", session: "s" }, reason: "", max_ttl_s: 0, wants_otp: true, reply_key: publicKeyOf(reply), keys: [], codes: [sealedCode()], ...over,
});
const sent = (d: ReturnType<typeof buildDecision>) => new TextDecoder().decode(openBox(reply, d.otp!, otpInfo("req")));

describe("answering with a code from this phone", () => {
  it("sends one code and no key", () => {
    const d = buildDecision(request(), "dev_phone", { verdict: "approve" }, NOW, releaser);
    expect(sent(d)).toBe(totpCode(seed(), NOW));
    expect(d.keys).toEqual([]);
    expect(JSON.stringify(d)).not.toContain(RFC);
    expect(buildDecision(request(), "dev_phone", { verdict: "deny" }, NOW, releaser).otp).toBeNull();
    expect(sent(buildDecision(request(), "dev_phone", { verdict: "approve", otp: "123456" }, NOW, releaser))).toBe("123456");
  });

  it("does not send a code that is about to run out", () => {
    const late = NOW - (NOW % 30) + 28;
    expect(sent(buildDecision(request(), "dev_phone", { verdict: "approve" }, late, releaser))).toBe(totpCode(seed(), late + 5));
  });

  it("opens only the code of the login on screen", () => {
    for (const over of [{ origin: "https://evil.example" }, { account: "someone" }]) {
      expect(() => buildDecision(request(over), "dev_phone", { verdict: "approve" }, NOW, releaser)).toThrow(CodeUnreadable);
    }
    expect(hasPhoneCode(request(), "dev_other")).toBe(false);
    expect(hasPhoneCode({ ...request(), texted: true }, "dev_phone")).toBe(false);
    expect(() => phoneCode({ ...request(), codes: [{ ...sealedCode(), data: "AAAA" }] }, "dev_phone", releaser, NOW)).toThrow(CodeUnreadable);
  });

  it("gives a computer nothing when it asks for the seed's key as an ordinary vault key", () => {
    const { data: _, ...asKey } = sealedCode();
    expect(() => buildDecision(request({ codes: undefined, wants_otp: false, keys: [asKey] }), "dev_phone", { verdict: "approve" }, NOW, releaser)).toThrow();
  });

  it("seals the code to the Chrome this phone scanned, under the login's own address", () => {
    const chrome = key(97);
    const pinned = { name: "Chrome", enc_public_key: publicKeyOf(chrome), pin: b64uEncode(key(1)) };
    const fill: FillRequest = {
      v: 1, kind: "browser_fill", id: "fill", broker_id: "brk", created_at: NOW, expires_at: NOW + 60, origin: "https://accounts.github.com", login_origin: SITE,
      link: "code", account: LOGIN, methods: ["otp"], browser: { enc_public_key: pinned.enc_public_key, nonce: "n", code: "1234" }, wants_otp: true, keys: [], codes: [sealedCode()],
    };
    const d = buildFillDecision(fill, "dev_phone", "approve", NOW, pinned, releaser);
    expect(new TextDecoder().decode(openBox(chrome, d.otp!, fillOtpInfo("fill")))).toBe(totpCode(seed(), NOW));
    expect(d.keys).toEqual([]);
    expect(() => buildFillDecision({ ...fill, login_origin: undefined, link: undefined }, "dev_phone", "approve", NOW, pinned, releaser)).toThrow(CodeUnreadable);
  });
});

describe("sharing with another device", () => {
  it("hands a code's key to a phone and never to a Mac", () => {
    const other = key(129);
    const { item, epk, ct } = sealedCode();
    const card: DeviceCard = { device_id: "dev_new", name: "New", public_key: publicKeyOf(key(161)), enc_public_key: publicKeyOf(other), kind: "phone", machine_id: "" };
    const transfer: TransferRequest = {
      v: 1, kind: "key_transfer", id: "t", broker_id: "brk", created_at: NOW, expires_at: NOW + 60, device_id: "dev_phone",
      new_device: { device_id: "dev_new", name: "New", enc_public_key: card.enc_public_key }, items: [{ item, origin: SITE, account: LOGIN, epk, ct, code: true }],
    };
    const [k] = buildTransferDecision(transfer, "dev_phone", "approve", NOW, card, releaser).decision.keys;
    expect(openBox(other, k, codeKeyInfo(SITE, LOGIN, item))).toHaveLength(32);
    const mac = buildTransferDecision(transfer, "dev_phone", "approve", NOW, { ...card, kind: "mac" }, releaser);
    expect([mac.decision.keys, mac.skipped]).toEqual([[], 1]);
    // A computer that leaves the mark out gets nothing either.
    expect(buildTransferDecision({ ...transfer, items: [{ item, origin: SITE, account: LOGIN, epk, ct }] }, "dev_phone", "approve", NOW, { ...card, kind: "mac" }, releaser).decision.keys).toEqual([]);
  });
});

describe("moving codes saved earlier", () => {
  it("opens what the computer holds for this phone, and names what does not open", () => {
    const [k, nonce, item] = [random(32), random(12), "itm_oldstyle1"];
    const body = gcm(k, nonce, itemInfo(SITE, LOGIN, item)).encrypt(utf8(JSON.stringify(seed())));
    const box = seal(publicKeyOf(PHONE), k, vaultKeyInfo(SITE, LOGIN, item), random);
    const saved = { item, origin: SITE, account: LOGIN, data: b64uEncode(Uint8Array.from([...nonce, ...body])), ...box };
    const got = openSaved([saved, { ...saved, origin: "https://other.example" }], releaser);
    expect(got.logins).toEqual([{ origin: SITE, label: LOGIN, totp: seed(), passkeys: [], addresses: [] }]);
    expect(got.unreadable).toEqual(["https://other.example"]);
    expect(b64uDecode(saved.data)).toHaveLength(12 + body.length);
  });
});

import { existsSync, readFileSync, writeFileSync } from "node:fs";

import { p256 } from "@noble/curves/nist.js";
import { describe, expect, it } from "vitest";

import { publicKeyOf, signObject } from "../crypto/p256";
import { boxesFor, openBox, vaultKeyInfo } from "../crypto/sealed";
import { elsewhere, otherAddresses, withAddress } from "../import/address";
import { type ApproverRecord, trustedApprovers } from "../import/approvers";
import { type ExportedCredential, type ExportedData, p256Scalar, readExport, seedFrom, webOrigin } from "../import/export";
import { type ImportClient, type ImportCounts, batches, planImport, sealPlan, sendImport } from "../import/run";
import { type VaultItem, pkcs8, sealLogin, sealersFor } from "../import/seal";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";

// Fixed, public test keys. Never use them for anything else.
const key = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => i + n);
const PHONE = { sign: key(1), enc: key(33) };
const MAC = { sign: key(65), enc: key(97) };
const SITE = key(129);
const NOW = 1_800_000_000;
const me = { deviceId: "dev_phone", publicKey: publicKeyOf(PHONE.sign), encPublicKey: publicKeyOf(PHONE.enc) };

function counter(): (n: number) => Uint8Array {
  let next = 7; // a 32-bit generator: a short cycle would repeat item ids
  return (n) => Uint8Array.from({ length: n }, () => (next = (Math.imul(next, 1664525) + 1013904223) >>> 0) >>> 24);
}

const passkey = (rpId: string, userName: string, secret = SITE, id = "Y3JlZC0x"): ExportedCredential => ({
  type: "passkey",
  credentialId: id,
  rpId,
  userHandle: "dXNlci0x",
  userName,
  key: b64uEncode(pkcs8(secret)),
});
const password = (username: string, value: string): ExportedCredential => ({ type: "password", username, password: value });
const totp = (over: object = {}): ExportedCredential => ({
  type: "totp",
  username: "",
  secret: b64uEncode(utf8("12345678901234567890")),
  digits: 6,
  period: 30,
  algorithm: "SHA1",
  ...over,
});
const data = (...items: [string[], ...ExportedCredential[]][]): ExportedData => ({
  exporter: "Passwords",
  items: items.map(([urls, ...credentials]) => ({ urls, credentials })),
});

describe("reading an export", () => {
  it("puts one account's password, code and passkey together", () => {
    const { logins, skipped } = readExport(data([["https://GitHub.com/login"], password("gabe", "pw"), totp(), passkey("github.com", "gabe")]));
    expect(skipped).toEqual([]);
    expect(logins).toHaveLength(1);
    expect(logins[0]).toMatchObject({ origin: "https://github.com", label: "gabe", password: { username: "gabe", password: "pw" } });
    expect(logins[0].totp?.secret).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); // RFC 6238's key
    expect(logins[0].passkeys[0]).toMatchObject({ rpId: "github.com", credentialId: "Y3JlZC0x" });
  });

  it("files a passkey with no address under the site it names, or the item address it covers", () => {
    expect(readExport(data([[], passkey("github.com", "gabe")])).logins[0].origin).toBe("https://github.com");
    expect(readExport(data([["https://accounts.google.com"], passkey("google.com", "g")])).logins[0].origin).toBe("https://accounts.google.com");
    expect(readExport(data([["https://evil.example"], passkey("google.com", "g")])).logins[0].origin).toBe("https://google.com");
  });

  it("uses the first https address, and says why the rest cannot be used", () => {
    expect(readExport(data([["http://a.example", "https://b.example"], password("x", "pw")])).logins[0].origin).toBe("https://b.example");
    const { logins, skipped } = readExport(data([["http://a.example"], password("x", "pw"), totp()], [[], password("x", "pw")]));
    expect(logins).toEqual([]);
    expect(skipped).toHaveLength(2);
    expect(skipped[0].reason).toMatch(/not HTTPS/);
    expect(skipped[1].reason).toMatch(/no web address/);
  });

  it("merges copies and refuses to pick between two different passwords", () => {
    const same = readExport(data([["https://a.example"], password("x", "pw")], [["https://a.example/login"], password("x", "pw")]));
    expect(same.logins).toHaveLength(1);
    expect(same.skipped).toEqual([]);
    const differ = readExport(
      data([["https://a.example"], password("x", "one")], [["https://a.example"], password("x", "two")], [["https://a.example"], password("x", "one")]),
    );
    expect(differ.logins).toEqual([]);
    expect(differ.skipped).toHaveLength(1);
  });

  it("drops both of two different passkeys that claim one id", () => {
    const { logins, skipped } = readExport(data([[], passkey("a.example", "x")], [[], passkey("a.example", "x", key(161))]));
    expect(logins).toEqual([]);
    expect(skipped).toHaveLength(1);
  });

  it("leaves out what Chrome or the vault cannot use, without repeating secrets", () => {
    const { logins, skipped } = readExport(
      data(
        [["https://a.example"], { ...passkey("a.example", "x"), key: b64uEncode(utf8("hunter2 not a key")) } as ExportedCredential],
        [["https://b.example"], totp({ algorithm: "unknown" })],
        [["https://c.example"], totp({ secret: b64uEncode(utf8("short")) })],
        [["https://d.example"], password("x", "")],
      ),
    );
    expect(logins).toEqual([]);
    expect(skipped.map((s) => s.origin)).toEqual(["https://a.example", "https://b.example", "https://c.example"]);
    expect(JSON.stringify(skipped)).not.toContain("hunter2");
  });

  it("reads a seed given as bytes or as its base32 text", () => {
    expect(seedFrom(utf8("12345678901234567890"))).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(seedFrom(utf8("jbsw y3dp ehpk 3pxp"))).toBe("JBSWY3DPEHPK3PXP");
    expect(seedFrom(Uint8Array.from([0, 1, 2, 250, 251, 252, 253, 254, 255, 9]))).toHaveLength(16);
  });

  it("keeps labels short and printable", () => {
    const [login] = readExport(data([["https://a.example"], password(`\u0007 ${"😀".repeat(300)}`, "pw")])).logins;
    expect([...login.label]).toHaveLength(200);
    expect(readExport(data([["https://a.example"], password("", "pw")])).logins[0].label).toBe("default");
  });

  it("reads P-256 keys only", () => {
    expect(p256Scalar(pkcs8(SITE))).toEqual(SITE);
    const other = pkcs8(SITE);
    other[25] = 0x08; // another curve's identifier
    expect(() => p256Scalar(other)).toThrow(/P-256/);
    for (let n = 0; n < 60; n++) expect(() => p256Scalar(pkcs8(SITE).subarray(0, n))).toThrow();
  });
});

describe("the address a login is saved under", () => {
  const one = (...item: [string[], ...ExportedCredential[]]) => readExport(data(item)).logins[0];

  it("is never changed by itself, only offered", () => {
    const amazon = one(["https://amazon.com", "https://signin.example"], password("x", "pw"));
    expect(amazon.origin).toBe("https://amazon.com");
    expect(otherAddresses(amazon)).toEqual(["https://signin.example", "https://www.amazon.com"]);
    expect(otherAddresses(one(["https://www.a.example:8443"], password("x", "pw")))).toEqual(["https://a.example:8443"]);
    expect(otherAddresses(one(["https://login.live.example"], password("x", "pw")))).toEqual([]);
  });

  it("takes what the owner types, in the broker's form", () => {
    const amazon = one(["https://amazon.com"], password("x", "pw"));
    expect(withAddress(amazon, "WWW.Amazon.com/ap/signin", [amazon])).toMatchObject({ login: { origin: "https://www.amazon.com", password: { password: "pw" } } });
    for (const bad of ["", "http://www.amazon.com", "not an address"]) expect(withAddress(amazon, bad, [amazon])).toHaveProperty("problem");
  });

  it("keeps a passkey on the site it was made for", () => {
    const google = one([], passkey("google.com", "x"));
    expect(withAddress(google, "accounts.google.com", [google])).toMatchObject({ login: { origin: "https://accounts.google.com" } });
    expect(withAddress(google, "google.com.evil.example", [google])).toHaveProperty("problem");
  });

  it("does not put one login on top of another", () => {
    const { logins } = readExport(data([["https://a.example"], password("x", "one")], [["https://www.a.example"], password("x", "two")]));
    expect(withAddress(logins[0], "www.a.example", logins)).toHaveProperty("problem");
  });

  it("notices another site", () => {
    expect(elsewhere("https://www.amazon.com", "https://amazon.com")).toBe(false);
    expect(elsewhere("https://accounts.zoho.com", "https://www.zoho.com")).toBe(false);
    expect(elsewhere("https://notamazon.com", "https://amazon.com")).toBe(true);
  });
});

const macRecord = (over: Partial<ApproverRecord> = {}, signer = PHONE.sign): ApproverRecord => {
  const r = {
    device_id: "dev_mac",
    name: "Mac mini",
    public_key: publicKeyOf(MAC.sign),
    enc_public_key: publicKeyOf(MAC.enc),
    kind: "mac" as const,
    machine_id: "machine-1",
    endorser_id: "dev_phone",
    endorsed_at: NOW,
    ...over,
  };
  const { kind, label: _label, endorsement_sig: _sig, ...rest } = { label: "", endorsement_sig: "", ...r };
  return { ...r, label: "Desk", endorsement_sig: signObject(signer, { v: 1, kind: "approver_endorsement", device_kind: kind, ...rest }) };
};

describe("who an import is encrypted to", () => {
  it("is this phone and what it signed for, directly or through another", () => {
    const third = macRecord({ device_id: "dev_3", public_key: publicKeyOf(key(161)), enc_public_key: publicKeyOf(key(193)), endorser_id: "dev_mac" }, MAC.sign);
    const all = trustedApprovers([third, macRecord()], me);
    expect([...all.keys()].sort()).toEqual(["dev_3", "dev_mac", "dev_phone"]);
  });

  it("is never a key the computer made up", () => {
    const mine = { ...macRecord(), device_id: "dev_phone", enc_public_key: publicKeyOf(key(161)) };
    const swapped = { ...macRecord(), enc_public_key: publicKeyOf(key(161)) }; // a real signature, another key
    const forged = macRecord({ device_id: "dev_x" }, key(161));
    const orphan = macRecord({ device_id: "dev_y", endorser_id: "dev_unknown" });
    const all = trustedApprovers([mine, swapped, forged, orphan], me);
    expect([...all]).toEqual([["dev_phone", { encPublicKey: me.encPublicKey, kind: "phone" }]]);
  });
});

/** Answers like the computer would. */
class FakeComputer implements ImportClient {
  calls: Record<string, unknown>[] = [];
  failAt = -1;
  phoneCodes: boolean | undefined = true;
  constructor(readonly sites: Record<string, { approvers: string[]; blocked?: boolean; stored?: { label: string; kinds: string[] }[] }>) {}
  async read<T>(_op: string, args: Record<string, unknown>): Promise<T> {
    const sites = Object.fromEntries((args.origins as string[]).map((o) => [o, { blocked: false, stored: [], ...this.sites[o] }]));
    return { phone_codes: this.phoneCodes, approvers: [macRecord(), macRecord({ device_id: "dev_other", endorser_id: "dev_gone" })], sites } as T;
  }
  async writeAll<T>(_p: string, _op: string, args: Record<string, unknown>[], onAnswer: (i: number, a: T) => void) {
    for (const [i, a] of args.entries()) {
      if (this.calls.length === this.failAt) {
        this.failAt = -1;
        throw new Error("lost");
      }
      this.calls.push(a);
      const n = Object.keys(a.items as object).length;
      onAnswer(i, { counts: { password: n, totp: 0, passkey: 0, skipped: 0 } } as T);
    }
  }
}

describe("sending an import", () => {
  const { logins } = readExport(
    data([["https://a.example"], password("x", "pw")], [["https://b.example"], password("y", "pw")], [["https://c.example"], password("z", "pw")]),
  );

  it("plans per site, and names who is left out", async () => {
    const plan = await planImport(
      new FakeComputer({
        "https://a.example": { approvers: ["dev_phone", "dev_mac"], stored: [{ label: "x", kinds: ["password"] }] },
        "https://b.example": { approvers: ["dev_phone", "dev_other"], blocked: true },
        "https://c.example": { approvers: ["dev_other"] },
      }),
      me,
      logins,
    );
    expect(plan.ready.map((r) => r.approvers)).toEqual([["dev_phone", "dev_mac"], ["dev_phone"]]);
    expect(plan.leftOut).toEqual([{ id: "dev_other", name: "Desk" }]);
    expect(plan.unsealable).toEqual(["https://c.example"]);
    expect(plan.alreadyStored).toBe(1);
    expect(plan.blocked).toEqual(["https://b.example"]);
    const sealed = await sealPlan(plan, NOW, counter());
    expect(Object.values(sealed.batches[0]).map((i) => Object.keys(i.keys))).toEqual([["dev_phone", "dev_mac"], ["dev_phone"]]);
  });

  it("sends an authenticator code to phones only, or not at all", async () => {
    const both = readExport(data([["https://a.example"], password("x", "pw"), totp()], [["https://b.example"], totp({ username: "y" })])).logins;
    const computer = new FakeComputer({
      "https://a.example": { approvers: ["dev_phone", "dev_mac"] },
      "https://b.example": { approvers: ["dev_mac"] },
    });
    const plan = await planImport(computer, me, both);
    expect(plan.codesNoPhone).toEqual(["https://b.example"]);
    const items = Object.values((await sealPlan(plan, NOW, counter())).batches[0]);
    expect(items.map((i) => [i.kind, Object.keys(i.keys)])).toEqual([["password", ["dev_phone", "dev_mac"]], ["phone_totp", ["dev_phone"]]]);

    computer.phoneCodes = undefined; // a computer from before this existed would only take a seed it can read later
    const old = await planImport(computer, me, both);
    expect(old.codesTooOld).toBe(2);
    expect(old.ready.map((x) => [x.login.origin, x.login.totp])).toEqual([["https://a.example", undefined]]);
  });

  it("splits a large import to fit the relay, and resumes after a lost answer without re-encrypting", async () => {
    const many = readExport(data(...Array.from({ length: 900 }, (_, i) => [[`https://s${i}.example`], password("x", "p".repeat(40))] as [string[], ExportedCredential]))).logins;
    const computer = new FakeComputer(Object.fromEntries(many.map((l) => [l.origin, { approvers: ["dev_phone", "dev_mac"] }])));
    const { batches: sealed } = await sealPlan(await planImport(computer, me, many), NOW, counter());
    expect(sealed.length).toBeGreaterThan(3);
    for (const b of sealed) expect((JSON.stringify(b).length * 4) / 3).toBeLessThan(240 * 1024);
    const sent = new Map<number, ImportCounts>();
    computer.failAt = 2;
    await expect(sendImport(computer, "", sealed, { replace: false, source: "x" }, sent)).rejects.toThrow("lost");
    expect(sent.size).toBe(2);
    const counts = await sendImport(computer, "", sealed, { replace: false, source: "x" }, sent);
    expect(counts.password).toBe(900);
    expect(new Set(computer.calls.flatMap((c) => Object.keys(c.items as object))).size).toBe(900);
    expect(computer.calls).toHaveLength(sealed.length);
  });

  it("leaves out a login too long for the vault and sends the rest", async () => {
    const two = readExport(data([["https://a.example"], password("x", "p".repeat(5000))], [["https://b.example"], password("y", "pw")])).logins;
    const computer = new FakeComputer({ "https://a.example": { approvers: ["dev_phone"] }, "https://b.example": { approvers: ["dev_phone"] } });
    const out = await sealPlan(await planImport(computer, me, two), NOW, counter());
    expect(out.tooLong).toEqual(["https://a.example"]);
    expect(Object.keys(out.batches[0])).toHaveLength(1);
  });

  it("keeps item order and count across batches", () => {
    const item = { label: "x", ct: "a".repeat(3000) } as VaultItem;
    const out = batches(Array.from({ length: 120 }, (_, i) => [`itm_${i}`, item]));
    expect(out.flatMap((b) => Object.keys(b))).toEqual(Array.from({ length: 120 }, (_, i) => `itm_${i}`));
  });
});

describe("one ephemeral key for many boxes", () => {
  it("still gives each box a key of its own", () => {
    const seal = boxesFor(me.encPublicKey, counter());
    const [a, b] = ["itm_a", "itm_b"].map((id) => ({ info: vaultKeyInfo("https://a.example", "x", id) }));
    const boxA = seal(utf8("one"), a.info);
    const boxB = seal(utf8("two"), b.info);
    expect(boxA.epk).toBe(boxB.epk);
    expect(openBox(PHONE.enc, boxA, a.info)).toEqual(utf8("one"));
    expect(openBox(PHONE.enc, boxB, b.info)).toEqual(utf8("two"));
    expect(() => openBox(PHONE.enc, boxA, b.info)).toThrow();
  });
});

describe("the vector the broker checks", () => {
  it("writes items the broker stores and opens", () => {
    const random = counter();
    const { logins } = readExport(
      data([["https://GitHub.com/login"], password("gábe “work”", 'p"w\\ü😀'), totp(), passkey("github.com", "gábe “work”")]),
    );
    const sealers = sealersFor(new Map([["dev_phone", me.encPublicKey], ["dev_mac", publicKeyOf(MAC.enc)]]), random);
    const urls = [
      "https://GitHub.com/login?x=1#y", "github.com", "github.com/login", "https://a.example:443/", "https://a.example:8443", "https://user:pw@a.example/",
      "https://a.example.", "http://a.example", "https://xn--bcher-kva.example", "https://a_b.example", "https://A.EXAMPLE",
    ];
    const vector = {
      note: "Written by apps/mobile import.test.ts with GEN_VECTORS=1; checked by tests/test_phone_import.py. Fixed, public test keys.",
      devices: {
        dev_phone: { sign: b64uEncode(PHONE.sign), enc: b64uEncode(PHONE.enc) },
        dev_mac: { sign: b64uEncode(MAC.sign), enc: b64uEncode(MAC.enc) },
      },
      site_public_key: b64uEncode(p256.getPublicKey(SITE, false)),
      mac_record: macRecord(),
      origins: Object.fromEntries(urls.map((u) => [u, webOrigin(u).origin])),
      items: Object.fromEntries(logins.flatMap((l) => sealLogin(l, sealers, new Set(["dev_phone"]), NOW, random))),
    };
    expect(Object.values(vector.items).map((i) => i.kind)).toEqual(["password", "phone_totp", "passkey"]);
    expect(b64uDecode(vector.site_public_key)).toHaveLength(65);
    const path = new URL("../../../../protocol/testvectors/device-import-v1.json", import.meta.url);
    if (process.env.GEN_VECTORS === "1" || !existsSync(path)) writeFileSync(path, JSON.stringify(vector, null, 2) + "\n");
    else expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(vector);
  });
});

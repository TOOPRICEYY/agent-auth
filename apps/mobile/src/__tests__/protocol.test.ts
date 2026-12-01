import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { type Releaser, buildDecision, checkRequest, grantChoices, signDecision } from "../approvals/decide";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { OpenError, openBox, otpInfo, replyKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { extractCode } from "../otp/capture";
import { pairingProof, parseOffer } from "../pairing/offer";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { canonicalString, sha256B64u } from "../protocol/canonical";
import type { SignedRequest } from "../protocol/types";

const VECTORS = new URL("../../../../protocol/testvectors/", import.meta.url);
const broker = JSON.parse(readFileSync(new URL("broker-v1.json", VECTORS), "utf8"));
const signed: SignedRequest = { request: broker.request, sig: broker.sig };
const brokerKey = { id: "brk_test", publicKey: broker.broker_public_key as string };
const LIVE = broker.request.created_at + 10;

// A fixed, public test key. Never use it for anything else.
const DEVICE_SK = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const DEVICE_ENC_SK = b64uDecode(broker.device_enc_secret);
const REPLY_SK = b64uDecode(broker.reply_secret);

/** Predictable "randomness", so the committed vector is reproducible. Tests only. */
function counter(): (n: number) => Uint8Array {
  let next = 7;
  return (n) => Uint8Array.from({ length: n }, () => next++ & 0xff);
}
const releaser = (): Releaser => ({ open: (box, info) => openBox(DEVICE_ENC_SK, box, info), random: counter() });

describe("interop with the Python broker", () => {
  it("produces the same canonical bytes and hash", () => {
    expect(canonicalString(broker.request)).toBe(broker.canonical);
    expect(sha256B64u(utf8(broker.canonical))).toBe(broker.request_hash);
  });

  it("verifies a request the broker signed", () => {
    expect(checkRequest(signed, brokerKey, LIVE)).toBeNull();
  });

  it("computes the same pairing proof", () => {
    expect(pairingProof(broker.pairing.secret, broker.pairing.device)).toBe(broker.pairing.proof);
  });

  it("signs a decision the broker can verify (device-v1.json)", async () => {
    const choice = { verdict: "approve", scope: "timed", ttlS: 900 } as const;
    const decision = buildDecision(broker.request, "dev_test", choice, LIVE, releaser());
    const out = await signDecision(decision, async (obj) => signObject(DEVICE_SK, obj));
    const vector = { note: "Signed with a fixed test key.", device_public_key: publicKeyOf(DEVICE_SK), ...out };
    const file = new URL("device-v1.json", VECTORS);
    if (process.env.GEN_VECTORS === "1" || !existsSync(file)) {
      writeFileSync(file, `${JSON.stringify(vector, null, 2)}\n`);
    }
    // Signing is deterministic (RFC 6979), so the committed vector must match exactly.
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual(vector);
    expect(verifyObject(vector.device_public_key, out.decision, out.sig)).toBe(true);
  });
});

describe("sealed boxes", () => {
  const wrapped = broker.request.keys[0];
  const info = vaultKeyInfo(broker.request.origin, broker.request.account, wrapped.item);

  it("opens a vault key the broker sealed to this phone", () => {
    expect(b64uEncode(openBox(DEVICE_ENC_SK, wrapped, info))).toBe(broker.item_key);
  });

  it("does not open under another site, account or item", () => {
    const { origin, account } = broker.request;
    expect(() => openBox(DEVICE_ENC_SK, wrapped, vaultKeyInfo("https://bank.example", account, wrapped.item))).toThrow(OpenError);
    expect(() => openBox(DEVICE_ENC_SK, wrapped, vaultKeyInfo(origin, "personal", wrapped.item))).toThrow(OpenError);
    expect(() => openBox(DEVICE_ENC_SK, wrapped, vaultKeyInfo(origin, account, "itm_other"))).toThrow(OpenError);
  });

  it("does not open with another key or after tampering", () => {
    expect(() => openBox(REPLY_SK, wrapped, info)).toThrow(OpenError);
    const raw = b64uDecode(wrapped.ct);
    raw[raw.length - 1] ^= 1;
    expect(() => openBox(DEVICE_ENC_SK, { epk: wrapped.epk, ct: b64uEncode(raw) }, info)).toThrow(OpenError);
    expect(() => openBox(DEVICE_ENC_SK, { epk: "AAAA", ct: wrapped.ct }, info)).toThrow(OpenError);
  });

  it("releases only this phone's keys, re-sealed to the request", () => {
    const decision = buildDecision(broker.request, "dev_test", { verdict: "approve" }, LIVE, releaser());
    expect(decision.keys.map((k) => k.item)).toEqual(["itm_test"]);
    const back = openBox(REPLY_SK, decision.keys[0], replyKeyInfo(broker.request.id, "itm_test"));
    expect(b64uEncode(back)).toBe(broker.item_key);
    // The reply box is useless for any other request.
    expect(() => openBox(REPLY_SK, decision.keys[0], replyKeyInfo("req_other", "itm_test"))).toThrow(OpenError);
  });

  it("seals the one-time code so the relay cannot read it", () => {
    const decision = buildDecision(broker.request, "dev_test", { verdict: "approve", otp: "482913" }, LIVE, releaser());
    expect(JSON.stringify(decision)).not.toContain("482913");
    const code = openBox(REPLY_SK, decision.otp!, otpInfo(broker.request.id));
    expect(new TextDecoder().decode(code)).toBe("482913");
  });

  it("refuses to approve a key-bearing request without the device key", () => {
    expect(() => buildDecision(broker.request, "dev_test", { verdict: "approve" }, LIVE)).toThrow();
  });

  it("round-trips its own boxes", () => {
    const box = seal(publicKeyOf(DEVICE_ENC_SK), utf8("hello"), utf8("ctx"), counter());
    expect(new TextDecoder().decode(openBox(DEVICE_ENC_SK, box, utf8("ctx")))).toBe("hello");
  });
});

describe("request checks", () => {
  it("rejects a request whose contents were changed in transit", () => {
    const moved: SignedRequest = { request: { ...broker.request, origin: "https://evil.example" }, sig: broker.sig };
    expect(checkRequest(moved, brokerKey, LIVE)).toBe("bad_signature");
  });

  it("rejects a request signed by some other key", () => {
    expect(checkRequest(signed, { ...brokerKey, publicKey: publicKeyOf(DEVICE_SK) }, LIVE)).toBe("bad_signature");
  });

  it("rejects expired requests and other brokers", () => {
    expect(checkRequest(signed, brokerKey, broker.request.expires_at)).toBe("expired");
    expect(checkRequest(signed, { ...brokerKey, id: "brk_other" }, LIVE)).toBe("wrong_broker");
  });
});

describe("decisions", () => {
  it("never grants longer than policy allows, and a deny carries nothing", () => {
    const long = buildDecision(broker.request, "d", { verdict: "approve", scope: "timed", ttlS: 99999 }, LIVE);
    expect(long.keys).toEqual([]); // "d" holds none of this request's keys
    expect(long.ttl_s).toBe(broker.request.max_ttl_s);
    const deny = buildDecision(broker.request, "d", { verdict: "deny", scope: "timed", ttlS: 900, otp: "123456" }, LIVE);
    expect(deny).toMatchObject({ scope: "once", ttl_s: 0, otp: null, keys: [] });
  });

  it("offers only the grant lengths policy allows", () => {
    expect(grantChoices(0)).toEqual([]);
    expect(grantChoices(3600).map((c) => c.ttlS)).toEqual([900, 3600]);
  });
});

describe("helpers", () => {
  it("round-trips base64url", () => {
    for (const n of [0, 1, 2, 3, 31, 32, 65]) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + 250) & 0xff);
      expect(Array.from(b64uDecode(b64uEncode(bytes)))).toEqual(Array.from(bytes));
    }
    expect(b64uEncode(Uint8Array.from([251, 255]))).toBe("-_8");
  });

  it("refuses to sign floats or undefined", () => {
    expect(() => canonicalString({ a: 1.5 })).toThrow();
    expect(() => canonicalString({ a: undefined })).toThrow();
  });

  it("parses a pairing code and rejects anything else", () => {
    const body = { v: 1, relay: "https://r.example", mailbox: "m", device_token: "t", broker_id: "b", broker_pub: "p", secret: "s" };
    const uri = `agentauth://pair#${b64uEncode(utf8(JSON.stringify(body)))}`;
    expect(parseOffer(uri).relay).toBe("https://r.example");
    expect(() => parseOffer("https://example.com")).toThrow();
    expect(() => parseOffer(`agentauth://pair#${b64uEncode(utf8(JSON.stringify({ ...body, relay: "javascript:1" })))}`)).toThrow();
  });

  it("finds the code in an SMS", () => {
    expect(extractCode("Your GitHub code is 482913. Don't share it.")).toBe("482913");
    expect(extractCode("Call 18005551234 now")).toBeNull();
  });
});

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { buildDecision, checkRequest, grantChoices, signDecision } from "../approvals/decide";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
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
    const decision = buildDecision(broker.request, "dev_test", { verdict: "approve", scope: "timed", ttlS: 900 }, LIVE);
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
    expect(long.ttl_s).toBe(broker.request.max_ttl_s);
    const deny = buildDecision(broker.request, "d", { verdict: "deny", scope: "timed", ttlS: 900, otp: "123456" }, LIVE);
    expect(deny).toMatchObject({ scope: "once", ttl_s: 0, otp: null });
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

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { classify } from "../approvals/classify";
import { type Releaser, buildDecision, checkRequest, grantChoices, signDecision } from "../approvals/decide";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { OpenError, type SealedBox, openBox, otpInfo, replyKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { fillKeyInfo, fillOtpInfo } from "../crypto/sealed";
import {
  FillMismatch,
  askedByAgent,
  browserCardUri,
  browserMatches,
  buildFillDecision,
  buildPick,
  buildTextInstead,
  checkFill,
  fillWhat,
  linkChoices,
  macInput,
  parseBrowserCard,
  isBrowserCard,
} from "../fill/fill";
import { allTyped, answersOf, asksPrivate, carriesOn, isMatchNumber, pageLine, pageText, soundsLikeChange } from "../fill/ask";
import { codeFrom, codeOfAnother, extractCode } from "../otp/capture";
import { pairingProof, parseOffer } from "../pairing/offer";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { sameSite } from "../protocol/site";
import { canonicalBytes, canonicalString, sha256B64u } from "../protocol/canonical";
import { PhoneStream, StreamOpening, buildHandoffDecision, checkHandoff, streamKeys } from "../handoff/handoff";
import type {
  FillRequest,
  PageAsk,
  SignedFillRequest,
  SignedHandoffRequest,
  SignedRequest,
  SignedSessionRequest,
  SignedTransferRequest,
} from "../protocol/types";
import { buildSessionDecision, checkSession, sessionAskedBy, sessionMacInput, sessionWith } from "../session/session";
import {
  TransferMismatch,
  buildTransferDecision,
  cardMatches,
  checkTransfer,
  deviceCardUri,
  parseDeviceCard,
  transferSummary,
} from "../transfer/transfer";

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
    // The same phone answering the key transfer in the broker vector.
    const built = buildTransferDecision(transfer.request, "dev_test", "approve", LIVE, newPhone, releaser());
    const vector = {
      note: "Signed with a fixed test key.",
      device_public_key: publicKeyOf(DEVICE_SK),
      ...out,
      handoff: handoffAnswer(),
      transfer: {
        decision: built.decision,
        sig: signObject(DEVICE_SK, built.decision),
        endorsement: { endorsement: built.endorsement, sig: signObject(DEVICE_SK, built.endorsement!) },
      },
      fill: fillAnswer(),
      fill_agent: agentFillAnswer(),
      session: sessionAnswer(),
    };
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

const transfer: SignedTransferRequest = { request: broker.transfer.request, sig: broker.transfer.sig };
const newPhone = parseDeviceCard(broker.transfer.new_device_card);
const NEW_PHONE_SK = b64uDecode(broker.transfer.new_device_secret);

describe("key transfer to a second phone", () => {
  it("accepts a transfer the broker signed, addressed to this phone", () => {
    expect(checkTransfer(transfer, brokerKey, "dev_test", LIVE)).toBeNull();
    expect(checkTransfer(transfer, brokerKey, "dev_new", LIVE)).toBe("not_for_me");
    expect(checkTransfer(transfer, brokerKey, "dev_test", transfer.request.expires_at)).toBe("expired");
    const edited = { request: { ...transfer.request, new_device: { ...transfer.request.new_device, name: "x" } }, sig: transfer.sig };
    expect(checkTransfer(edited, brokerKey, "dev_test", LIVE)).toBe("bad_signature");
  });

  it("re-seals each key so the new phone, and only it, can open them", () => {
    const { decision, skipped } = buildTransferDecision(transfer.request, "dev_test", "approve", LIVE, newPhone, releaser());
    expect(skipped).toBe(0);
    expect(decision.keys.map((k) => k.item)).toEqual(["itm_test"]);
    const info = vaultKeyInfo(broker.request.origin, broker.request.account, "itm_test");
    expect(b64uEncode(openBox(NEW_PHONE_SK, decision.keys[0], info))).toBe(broker.item_key);
    expect(() => openBox(REPLY_SK, decision.keys[0], info)).toThrow(OpenError);
  });

  it("signs for the device exactly as scanned, so the computer cannot relabel it", () => {
    const mac = { ...newPhone, kind: "mac" as const, machine_id: "0123456789abcdef0123456789abcdef" };
    expect(parseDeviceCard(deviceCardUri(mac))).toEqual(mac);
    // A code from before kind and machine_id were on it reads as a phone.
    const { kind: _k, machine_id: _m, ...old } = newPhone;
    expect(parseDeviceCard(`agentauth://device#${b64uEncode(utf8(JSON.stringify({ v: 1, ...old })))}`)).toEqual(newPhone);
    expect(() => parseDeviceCard(deviceCardUri({ ...newPhone, kind: "toaster" as never }))).toThrow();
    const { endorsement } = buildTransferDecision(transfer.request, "dev_test", "approve", LIVE, mac, releaser());
    expect(endorsement).toEqual({
      v: 1,
      kind: "approver_endorsement",
      device_id: "dev_new",
      name: "New phone",
      public_key: mac.public_key,
      enc_public_key: mac.enc_public_key,
      device_kind: "mac",
      machine_id: mac.machine_id,
      endorser_id: "dev_test",
      endorsed_at: LIVE,
    });
    // A denial signs for nobody.
    expect(buildTransferDecision(transfer.request, "dev_test", "deny", LIVE).endorsement).toBeUndefined();
  });

  it("shares nothing when the scanned phone is not the one the computer named", () => {
    // The attack this exists for: a compromised computer names its own key as "the new phone".
    const attackerKey = publicKeyOf(REPLY_SK);
    const lying = { ...transfer.request, new_device: { ...transfer.request.new_device, enc_public_key: attackerKey } };
    expect(cardMatches(lying, newPhone)).toBe(false);
    expect(() => buildTransferDecision(lying, "dev_test", "approve", LIVE, newPhone, releaser())).toThrow(TransferMismatch);
    // Same device id with a different key, and the reverse, are both mismatches.
    expect(cardMatches(transfer.request, { ...newPhone, enc_public_key: attackerKey })).toBe(false);
    expect(cardMatches(transfer.request, { ...newPhone, device_id: "dev_other" })).toBe(false);
  });

  it("cannot be approved without a scan, and a deny carries no keys", () => {
    expect(() => buildTransferDecision(transfer.request, "dev_test", "approve", LIVE)).toThrow();
    const { decision } = buildTransferDecision(transfer.request, "dev_test", "deny", LIVE);
    expect(decision).toMatchObject({ kind: "key_transfer", verdict: "deny", keys: [] });
  });

  it("leaves out items whose labels were changed, and shares the rest", () => {
    const relabelled = { ...transfer.request.items[0], item: "itm_two", origin: "https://bank.example" };
    const request = { ...transfer.request, items: [...transfer.request.items, relabelled] };
    const { decision, skipped } = buildTransferDecision(request, "dev_test", "approve", LIVE, newPhone, releaser());
    expect(skipped).toBe(1);
    expect(decision.keys.map((k) => k.item)).toEqual(["itm_test"]);
    expect(transferSummary(request)).toEqual({ logins: 2, sites: ["https://bank.example", "https://github.com"] });
  });

  it("round-trips a device card and rejects other codes", () => {
    expect(parseDeviceCard(deviceCardUri(newPhone))).toEqual(newPhone);
    expect(() => parseDeviceCard("agentauth://pair#abc")).toThrow();
    expect(() => parseDeviceCard("agentauth://device#!!!")).toThrow();
    expect(() => parseDeviceCard(`agentauth://device#${b64uEncode(utf8(JSON.stringify({ v: 1, device_id: "d" })))}`)).toThrow();
  });
});

describe("sorting what the relay hands over", () => {
  it("tells sign-in requests from transfers and never mixes them", () => {
    expect(classify(signed, brokerKey, "dev_test", LIVE).kind).toBe("approval");
    expect(classify(transfer, brokerKey, "dev_test", LIVE).kind).toBe("transfer");
    // A validly signed transfer is still not a sign-in request, and the reverse.
    expect(checkRequest(transfer as unknown as SignedRequest, brokerKey, LIVE)).toBe("bad_version");
    expect(checkTransfer(signed as unknown as SignedTransferRequest, brokerKey, "dev_test", LIVE)).toBe("bad_version");
  });

  it("ignores what is expired or for another phone, and drops what fails checks", () => {
    expect(classify(transfer, brokerKey, "dev_new", LIVE).kind).toBe("ignore");
    expect(classify(signed, brokerKey, "dev_test", broker.request.expires_at).kind).toBe("ignore");
    const other = { ...brokerKey, publicKey: publicKeyOf(DEVICE_SK) };
    expect(classify(signed, other, "dev_test", LIVE).kind).toBe("dropped"); // another computer's key
    for (const junk of [null, 5, {}, { request: 1 }, { request: { v: 1, x: 1.5 }, sig: "AA" }, { request: {}, sig: 3 }]) {
      expect(classify(junk, brokerKey, "dev_test", LIVE).kind).toBe("dropped");
    }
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
    const body = { v: 2, relay: "https://r.example", mailbox: "m", device_token: "t", broker_id: "b", broker_pub: "p", secret: "s" };
    const uri = `agentauth://pair#${b64uEncode(utf8(JSON.stringify(body)))}`;
    expect(parseOffer(uri).relay).toBe("https://r.example");
    expect(() => parseOffer("https://example.com")).toThrow();
    const versioned = (v: number) => `agentauth://pair#${b64uEncode(utf8(JSON.stringify({ ...body, v })))}`;
    expect(() => parseOffer(versioned(1))).toThrow(/older/);
    expect(() => parseOffer(versioned(3))).toThrow(/newer/);
    expect(() => parseOffer(`agentauth://pair#${b64uEncode(utf8(JSON.stringify({ ...body, relay: "javascript:1" })))}`)).toThrow();
    // A phone cannot use plain http; say what to do, not "fetch failed".
    expect(() =>
      parseOffer(`agentauth://pair#${b64uEncode(utf8(JSON.stringify({ ...body, relay: "http://100.65.210.52:8787" })))}`),
    ).toThrow(/without HTTPS/);
  });

  it("finds the code in an SMS", () => {
    expect(extractCode("Your GitHub code is 482913. Don't share it.")).toBe("482913");
    expect(extractCode("Call 18005551234 now")).toBeNull();
    expect(extractCode("eBay 2026: your code is below.\n\n@ebay.com #482913")).toBe("482913");
    // The code field takes a whole pasted message as well as typed digits.
    // As a one-line box hands it over.
    expect(codeFrom("eBay 2026: your code is below. @ebay.com #482913")).toBe("482913");
    expect(codeOfAnother("Your code. @github.com #482913", ["https://signin.shop.example"])).toBe("github.com");
    expect(codeOfAnother("Your code.\n\n@ebay.com #482913", ["https://signin.ebay.com"])).toBeNull();
    expect(codeOfAnother("@ebay.com #482913", ["https://pay.example", "https://signin.ebay.com:8443/x"])).toBeNull();
    expect(codeOfAnother("@bank.co.uk #482913", ["https://unrelated.co.uk"])).toBe("bank.co.uk");
    expect(codeOfAnother("@bank.co.uk #482913", ["https://signin.bank.co.uk"])).toBeNull();
    expect(codeOfAnother("482913", ["https://signin.shop.example"])).toBeNull();
    expect(codeFrom("48 29-13")).toBe("482913");
    expect(codeFrom("G-482913 is your code")).toBe("482913");
    expect(codeFrom("12345678901")).toBe("1234567890");
  });
});

// -- filling a login into the person's own Chrome ---------------------------------

const fill: SignedFillRequest = { request: broker.fill.request, sig: broker.fill.sig };
const chrome = parseBrowserCard(broker.fill.browser_card);
const CHROME_SK = b64uDecode(broker.fill.browser_secret);

function fillAnswer() {
  const decision = buildFillDecision(fill.request, "dev_test", "approve", LIVE, chrome, releaser());
  return { decision, sig: signObject(DEVICE_SK, decision) };
}

// The same fill, but started by the agent with nobody at the browser.
const agentFill: SignedFillRequest = { request: broker.fill.agent_request as FillRequest, sig: broker.fill.agent_sig };

function agentFillAnswer() {
  const decision = buildFillDecision(agentFill.request, "dev_test", "approve", LIVE, chrome, releaser());
  return { decision, sig: signObject(DEVICE_SK, decision) };
}

describe("a fill the agent asked for", () => {
  it("is recognised as the agent's, and only when the broker signed it so", () => {
    expect(checkFill(agentFill, brokerKey, LIVE)).toBeNull();
    expect(askedByAgent(agentFill.request)).toBe(true);
    expect(askedByAgent(fill.request)).toBe(false);
    // Who asked is under the broker's signature: it cannot be relabelled on the way.
    const relabelled = { ...agentFill, request: { ...agentFill.request, asked_by: "person" as const } };
    expect(checkFill(relabelled, brokerKey, LIVE)).toBe("bad_signature");
    expect(checkFill({ ...agentFill, request: { ...agentFill.request, reason: "You asked." } }, brokerKey, LIVE)).toBe("bad_signature");
  });

  it("answers with its signed word that the screen said the agent asked", () => {
    const { decision } = agentFillAnswer();
    expect(decision.asked_by).toBe("agent");
    expect(decision.never_for_agent).toBe(false);
    // The extension's MAC covers it too.
    const mac = (d: typeof decision) => b64uEncode(hmac(sha256, b64uDecode(chrome.pin), macInput(d)));
    const { asked_by: _, ...unsaid } = decision;
    expect(mac(unsaid as typeof decision)).not.toBe(decision.browser_mac);
  });

  it("can deny for good, and never says so with an approval or for a person's request", () => {
    const never = buildFillDecision(agentFill.request, "dev_test", "deny", LIVE, undefined, undefined, undefined, true);
    expect([never.verdict, never.never_for_agent, never.asked_by, never.keys]).toEqual(["deny", true, "agent", []]);
    const approve = buildFillDecision(agentFill.request, "dev_test", "approve", LIVE, chrome, releaser(), undefined, true);
    expect(approve.never_for_agent).toBe(false);
    // An answer to a person's request is exactly what it was before the agent could ask.
    const mine = buildFillDecision(fill.request, "dev_test", "deny", LIVE, undefined, undefined, undefined, true);
    expect("asked_by" in mine || "never_for_agent" in mine).toBe(false);
  });
});

describe("a login saved for another address", () => {
  const SAVED = "https://www.ebay.example";
  const signedAs = (change: Partial<FillRequest>) => {
    const request = { ...fill.request, ...change };
    return { request, sig: signObject(REPLY_SK, request) };
  };
  const check = (change: Partial<FillRequest>) => {
    const { request, sig } = signedAs(change);
    return checkFill({ request, sig }, { ...brokerKey, publicKey: publicKeyOf(REPLY_SK) }, LIVE);
  };

  it("must say how the two are linked, and a link for codes never carries a password", () => {
    expect(check({ login_origin: SAVED, link: "ask" })).toBeNull();
    expect(check({ login_origin: SAVED, link: "all" })).toBeNull();
    expect(check({ login_origin: SAVED, link: "code", methods: ["totp"] })).toBeNull();
    expect(check({ login_origin: SAVED, link: "code" })).toBe("malformed");
    expect(check({ login_origin: SAVED })).toBe("malformed");
    expect(check({ link: "ask" })).toBe("malformed");
    expect(check({ login_origin: fill.request.origin, link: "all" })).toBe("malformed");
    expect(check({ login_origin: SAVED, link: "wide" as "all" })).toBe("malformed");
    expect(check({ code_origins: "https://x.example" as unknown as string[] })).toBe("malformed");
  });

  it("opens the key only under the address on screen that it is saved for", () => {
    // The vector's box is bound to the original origin: name that as the saved one, and ask from elsewhere.
    const request: FillRequest = { ...fill.request, origin: "https://signin.example", login_origin: fill.request.origin, link: "all" };
    const decision = buildFillDecision(request, "dev_test", "approve", LIVE, chrome, releaser());
    expect(b64uEncode(openBox(CHROME_SK, decision.keys[0], fillKeyInfo(request.id, "itm_test")))).toBe(broker.item_key);
    expect(decision.login_origin).toBe(fill.request.origin);
    expect("link" in decision).toBe(false);
    const wrong = { ...request, login_origin: SAVED };
    expect(() => buildFillDecision(wrong, "dev_test", "approve", LIVE, chrome, releaser())).toThrow(OpenError);
  });

  it("links only as far as the person chose, and needs the wide link for a password", () => {
    const base: FillRequest = { ...fill.request, origin: "https://signin.example", login_origin: fill.request.origin, link: "ask" };
    const build = (r: FillRequest, link?: "code" | "all") =>
      buildFillDecision(r, "dev_test", "approve", LIVE, chrome, releaser(), undefined, false, link);
    expect(linkChoices(base)).toEqual(["all"]);
    expect(() => build(base)).toThrow(/share/);
    expect(() => build(base, "code")).toThrow(/share/);
    expect(build(base, "all").link).toBe("all");
    const codes: FillRequest = { ...base, methods: ["totp"] };
    expect(linkChoices(codes)).toEqual(["code", "all"]);
    expect(build(codes, "code").link).toBe("code");
    // A deny links nothing, and an ordinary fill is what it always was.
    const deny = buildFillDecision(base, "dev_test", "deny", LIVE, undefined, undefined, undefined, false, "all");
    expect("link" in deny || "login_origin" in deny).toBe(false);
    const plain = build(fill.request, "all");
    expect("link" in plain || "login_origin" in plain).toBe(false);
  });
});

describe("filling a login into Chrome", () => {
  it("accepts a fill the broker signed and keeps it apart from every other kind", () => {
    expect(checkFill(fill, brokerKey, LIVE)).toBeNull();
    expect(checkFill(fill, brokerKey, fill.request.expires_at)).toBe("expired");
    expect(classify(fill, brokerKey, "dev_test", LIVE).kind).toBe("fill");
    // Validly signed, but it must never reach the agent sign-in screen or the transfer screen.
    expect(checkRequest(fill as unknown as SignedRequest, brokerKey, LIVE)).toBe("bad_version");
    expect(checkTransfer(fill as unknown as SignedTransferRequest, brokerKey, "dev_test", LIVE)).toBe("bad_version");
    expect(checkFill(signed as unknown as SignedFillRequest, brokerKey, LIVE)).toBe("bad_version");
    // Changing the site, the browser key or the digits breaks the broker's signature.
    for (const change of [{ origin: "https://bank.example" }, { browser: { ...fill.request.browser, code: "0000" } }]) {
      expect(checkFill({ ...fill, request: { ...fill.request, ...change } }, brokerKey, LIVE)).toBe("bad_signature");
    }
    expect(classify({ ...fill, request: { ...fill.request, account: "x" } }, brokerKey, "dev_test", LIVE).kind).toBe("dropped");
    expect(fillWhat(fill.request)).toBe("your username and password");
  });

  it("reads the code Chrome shows and refuses anything else", () => {
    expect(chrome.enc_public_key).toBe(publicKeyOf(CHROME_SK));
    expect(parseBrowserCard(browserCardUri(chrome))).toEqual(chrome);
    expect(() => parseBrowserCard(broker.transfer.new_device_card)).toThrow(/not the agent-auth code from Chrome/);
    expect(() => parseBrowserCard("agentauth://browser#AAAA")).toThrow();
    const short = browserCardUri({ ...chrome, pin: "AAAA" });
    expect(() => parseBrowserCard(short)).toThrow(/damaged/);
  });

  it("seals the item key to the Chrome it pinned, and to nothing else", () => {
    const { decision } = fillAnswer();
    expect(decision.keys.map((k) => k.item)).toEqual(["itm_test"]);
    const info = fillKeyInfo(fill.request.id, "itm_test");
    expect(b64uEncode(openBox(CHROME_SK, decision.keys[0], info))).toBe(broker.item_key);
    // Not the broker's reply key, not this phone, not under another request or the agent's context.
    expect(() => openBox(REPLY_SK, decision.keys[0], info)).toThrow(OpenError);
    expect(() => openBox(DEVICE_ENC_SK, decision.keys[0], info)).toThrow(OpenError);
    expect(() => openBox(CHROME_SK, decision.keys[0], fillKeyInfo("fill_other", "itm_test"))).toThrow(OpenError);
    expect(() => openBox(CHROME_SK, decision.keys[0], replyKeyInfo(fill.request.id, "itm_test"))).toThrow(OpenError);
  });

  it("will not approve for a Chrome it has not scanned, whatever the computer says", () => {
    // No scan at all.
    expect(() => buildFillDecision(fill.request, "dev_test", "approve", LIVE, undefined, releaser())).toThrow(/Scan/);
    // A scan of some other browser: the computer named a key the camera never saw.
    const other = { ...chrome, enc_public_key: publicKeyOf(REPLY_SK) };
    expect(browserMatches(fill.request, other)).toBe(false);
    expect(() => buildFillDecision(fill.request, "dev_test", "approve", LIVE, other, releaser())).toThrow(FillMismatch);
    // Denying needs neither a scan nor the device key.
    const deny = buildFillDecision(fill.request, "dev_test", "deny", LIVE);
    expect(deny.keys).toEqual([]);
    expect(deny.browser_mac).toBe("");
  });

  it("MACs the whole answer with the secret from the scanned code", () => {
    const { decision } = fillAnswer();
    const mac = (d: typeof decision) => b64uEncode(hmac(sha256, b64uDecode(chrome.pin), macInput(d)));
    expect(decision.browser_mac).toBe(mac(decision));
    // The MAC does not cover itself, and does cover everything else.
    expect(mac({ ...decision, browser_mac: "" })).toBe(decision.browser_mac);
    expect(mac({ ...decision, keys: [] })).not.toBe(decision.browser_mac);
    expect(mac({ ...decision, request_hash: "x" })).not.toBe(decision.browser_mac);
  });

  it("seals a typed code to Chrome and insists on one when asked", () => {
    const request = { ...fill.request, methods: ["otp" as const], wants_otp: true, keys: [] };
    expect(() => buildFillDecision(request, "dev_test", "approve", LIVE, chrome, releaser())).toThrow(/code/);
    const decision = buildFillDecision(request, "dev_test", "approve", LIVE, chrome, releaser(), " 482913 ");
    expect(JSON.stringify(decision)).not.toContain("482913");
    expect(new TextDecoder().decode(openBox(CHROME_SK, decision.otp!, fillOtpInfo(request.id)))).toBe("482913");
    expect(fillWhat(request)).toBe("the code you type below");
  });
});

// -- signing the person's own Chrome in by session hand-over -------------------------

const session: SignedSessionRequest = {
  request: broker.session.request as SignedSessionRequest["request"],
  sig: broker.session.sig,
};

function sessionAnswer() {
  const decision = buildSessionDecision(session.request, "dev_test", "approve", LIVE, chrome, releaser());
  return { decision, sig: signObject(DEVICE_SK, decision) };
}

describe("a session hand-over", () => {
  it("is its own kind of request and is read as no other", () => {
    expect(checkSession(session, brokerKey, LIVE)).toBeNull();
    expect(checkSession(session, brokerKey, session.request.expires_at)).toBe("expired");
    expect(classify(session, brokerKey, "dev_test", LIVE).kind).toBe("session");
    expect(checkFill(session as unknown as SignedFillRequest, brokerKey, LIVE)).toBe("bad_version");
    expect(checkRequest(session as unknown as SignedRequest, brokerKey, LIVE)).toBe("bad_version");
    expect(checkTransfer(session as unknown as SignedTransferRequest, brokerKey, "dev_test", LIVE)).toBe("bad_version");
    expect(checkSession(fill as unknown as SignedSessionRequest, brokerKey, LIVE)).toBe("bad_version");
    // Everything the screen shows, and both one-time keys, are under the broker's signature.
    for (const change of [
      { origin: "https://bank.example" },
      { asked_by: "person" as const },
      { sender_key: session.request.reply_key },
      { methods: ["password" as const] },
    ]) {
      expect(checkSession({ ...session, request: { ...session.request, ...change } }, brokerKey, LIVE)).toBe("bad_signature");
    }
    expect(sessionWith(session.request)).toBe("your password and an authenticator code");
    // Where it was asked is in the signed request, and the screen claims no more than that.
    expect(session.request.asked_on).toBe("page");
    expect(sessionAskedBy(session.request).title).toBe("Asked from the agent-auth page in this Chrome.");
    // A broker from before the field, or one of the agent's own tools: as it always was.
    expect(sessionAskedBy({ ...session.request, asked_on: undefined }).title).toBe("Requested by the agent, not by you.");
  });

  it("releases the item key to the broker, and nothing secret to Chrome", () => {
    const { decision } = sessionAnswer();
    expect(decision.keys.map((k) => k.item)).toEqual(["itm_test"]);
    expect(b64uEncode(openBox(REPLY_SK, decision.keys[0], replyKeyInfo(session.request.id, "itm_test")))).toBe(broker.item_key);
    // The extension's key opens nothing in the answer: no password is on its way there.
    expect(() => openBox(CHROME_SK, decision.keys[0], replyKeyInfo(session.request.id, "itm_test"))).toThrow(OpenError);
    expect(() => openBox(REPLY_SK, decision.keys[0], replyKeyInfo("sess_other", "itm_test"))).toThrow(OpenError);
  });

  it("is approved only for the Chrome this phone scanned, and tells that Chrome so", () => {
    expect(() => buildSessionDecision(session.request, "dev_test", "approve", LIVE, undefined, releaser())).toThrow(/Scan/);
    const other = { ...chrome, enc_public_key: publicKeyOf(DEVICE_SK) };
    expect(() => buildSessionDecision(session.request, "dev_test", "approve", LIVE, other, releaser())).toThrow(FillMismatch);
    const { decision } = sessionAnswer();
    const mac = (d: typeof decision) => b64uEncode(hmac(sha256, b64uDecode(chrome.pin), sessionMacInput(d)));
    expect(decision.browser_mac).toBe(mac(decision));
    expect(mac({ ...decision, request_hash: "x" })).not.toBe(decision.browser_mac);
    // Not the fill's MAC: an answer to one kind cannot be passed off as the other.
    expect(b64uEncode(hmac(sha256, b64uDecode(chrome.pin), macInput(decision as never)))).not.toBe(decision.browser_mac);
  });

  it("can be denied for good", () => {
    const deny = buildSessionDecision(session.request, "dev_test", "deny", LIVE, undefined, undefined, true);
    expect([deny.verdict, deny.never_for_agent, deny.keys, deny.browser_mac]).toEqual(["deny", true, [], ""]);
    expect(sessionAnswer().decision.never_for_agent).toBe(false);
  });
});

describe("the Chrome extension's code in the pair scanner", () => {
  it("is told apart from a pairing code before either is read", () => {
    expect(isBrowserCard(broker.fill.browser_card)).toBe(true);
    expect(isBrowserCard(broker.transfer.new_device_card)).toBe(false);
  });
});

// -- hand-off: signing in by hand on this phone ------------------------------------

const handoff: SignedHandoffRequest = { request: broker.handoff.request, sig: broker.handoff.sig };
const PHONE_STREAM_SK = b64uDecode(broker.handoff.phone_stream_secret);

function handoffAnswer() {
  const decision = buildHandoffDecision(handoff.request, "dev_test", "approve", LIVE, publicKeyOf(PHONE_STREAM_SK));
  const stream = new PhoneStream(handoff.request.id, streamKeys(PHONE_STREAM_SK, handoff.request.stream_key, broker.handoff.request_hash));
  stream.open(broker.handoff.frame);
  return { decision, sig: signObject(DEVICE_SK, decision), up: stream.seal({ t: "text", s: "gabriel" }).data };
}

describe("hand-off", () => {
  it("accepts a hand-off the computer signed, and nothing edited", () => {
    expect(checkHandoff(handoff, brokerKey, LIVE)).toBeNull();
    expect(checkHandoff(handoff, brokerKey, handoff.request.expires_at)).toBe("expired");
    const swapped = { ...handoff, request: { ...handoff.request, stream_key: publicKeyOf(REPLY_SK) } };
    expect(checkHandoff(swapped, brokerKey, LIVE)).toBe("bad_signature");
    expect(classify(handoff, brokerKey, "dev_test", LIVE).kind).toBe("handoff");
    // A hand-off is never shown as a sign-in approval or a key transfer.
    expect(checkRequest(handoff as unknown as SignedRequest, brokerKey, LIVE)).toBe("bad_version");
    expect(checkTransfer(handoff as unknown as SignedTransferRequest, brokerKey, "dev_test", LIVE)).toBe("bad_version");
  });

  it("derives the computer's keys and opens its pictures, once", () => {
    expect(sha256B64u(canonicalBytes(handoff.request))).toBe(broker.handoff.request_hash);
    const keys = streamKeys(PHONE_STREAM_SK, handoff.request.stream_key, broker.handoff.request_hash);
    expect(keys.map(b64uEncode)).toEqual(broker.handoff.keys);
    const stream = new PhoneStream(handoff.request.id, keys);
    expect(stream.open(broker.handoff.frame)).toMatchObject({ t: "frame", url: "https://github.com/login" });
    expect(() => stream.open(broker.handoff.frame)).toThrow(); // replay
    const other = new PhoneStream("hnd_other", keys);
    expect(() => other.open(broker.handoff.frame)).toThrow(); // another hand-off's stream
  });

  it("puts no key in a decline", () => {
    expect(buildHandoffDecision(handoff.request, "dev_test", "deny", LIVE, "x").stream_key).toBe("");
  });
});

describe("waiting for the computer to open the stream", () => {
  it("treats a missing stream as not yet open until it has been seen, then as closed", () => {
    const opening = new StreamOpening(1_000, 20_000);
    // The phone polls the moment it has sent its approval; the computer has not opened the stream yet.
    expect(opening.read(true, 1_050)).toBe("not_yet");
    expect(opening.read(true, 9_000)).toBe("not_yet");
    expect(opening.read(false, 9_500)).toBe("open");
    expect(opening.read(false, 60_000)).toBe("open");
    expect(opening.read(true, 60_500)).toBe("closed");
  });

  it("gives up on a stream that never opens", () => {
    const opening = new StreamOpening(1_000, 20_000);
    expect(opening.read(true, 20_999)).toBe("not_yet");
    expect(opening.read(true, 21_000)).toBe("never_opened");
  });
});

describe("a site that can text the code", () => {
  const code: FillRequest = { ...fill.request, methods: ["otp"], wants_otp: true, keys: [], asked_by: "agent" };
  const check = (change: Partial<FillRequest>) => {
    const request = { ...code, ...change };
    return checkFill({ request, sig: signObject(REPLY_SK, request) }, { ...brokerKey, publicKey: publicKeyOf(REPLY_SK) }, LIVE);
  };
  const offer = { button: "Text me", says: "We'll text your phone ending in 89." };

  it("only offers it for a code alone that the agent asked for", () => {
    expect(check({ can_text: true })).toBeNull();
    expect(check({ can_text: true, text_offer: offer })).toBeNull();
    expect(check({ texted: true })).toBeNull();
    expect(check({ can_text: true, asked_by: "person" })).toBe("malformed");
    expect(check({ can_text: true, methods: ["password", "otp"] })).toBe("malformed");
    expect(check({ can_text: true, texted: true })).toBe("malformed");
    expect(check({ text_offer: offer })).toBe("malformed");
    expect(check({ can_text: true, text_offer: { ...offer, button: " " } })).toBe("malformed");
    expect(check({ can_text: true, text_offer: { ...offer, says: "x".repeat(501) } })).toBe("malformed");
    expect(check({ can_text: true, text_offer: null as unknown as typeof offer })).toBe("malformed");
  });

  it("answers with a deny that shares nothing, and never fills an offer", () => {
    const asked: FillRequest = { ...code, can_text: true, login_origin: "https://www.ebay.example", link: "ask" };
    const decision = buildTextInstead(asked, "dev_test", LIVE);
    expect(decision).toMatchObject({ verdict: "deny", instead: "text", keys: [], otp: null, browser_mac: "" });
    expect("never_for_agent" in decision || "login_origin" in decision || "link" in decision).toBe(false);
    expect(() => buildTextInstead(code, "dev_test", LIVE)).toThrow();
    expect(() => buildFillDecision({ ...asked, text_offer: offer }, "dev_test", "approve", LIVE, chrome, releaser(), "123456")).toThrow();
  });

  it("follows on only with the next step for the same site and account", () => {
    const asked: FillRequest = { ...code, can_text: true };
    const next: FillRequest = { ...asked, id: "next", text_offer: offer };
    expect(carriesOn(asked, next)).toBe(true);
    expect(carriesOn(next, { ...code, id: "last", texted: true })).toBe(true);
    // A site can ask a second question of the same sort: it opens by itself too.
    expect(carriesOn(next, { ...next, id: "again" })).toBe(true);
    // Something unrelated to a step does not, nor what was there before.
    expect(carriesOn(asked, { ...code, id: "other", methods: ["password"] })).toBe(false);
    expect(carriesOn(asked, { ...next, created_at: asked.created_at - 1 })).toBe(false);
    // The site may move to another of its addresses: the login it is for stays the same.
    expect(carriesOn(asked, { ...next, origin: "https://other.example", login_origin: asked.origin })).toBe(true);
    expect(carriesOn(asked, asked)).toBe(false);
    expect(carriesOn(asked, { ...next, origin: "https://other.example" })).toBe(false);
  });
});

describe("a page whose form sends to another address", () => {
  const base: FillRequest = { ...fill.request, asked_by: "agent", sends_to: "https://auth.example.net" };
  const check = (change: object) => {
    const request = { ...base, ...change } as FillRequest;
    return checkFill({ request, sig: signObject(REPLY_SK, request) }, { ...brokerKey, publicKey: publicKeyOf(REPLY_SK) }, LIVE);
  };

  it("is only taken as an address other than the page's own, on what the agent asked to fill in", () => {
    expect(check({})).toBeNull();
    for (const change of [{ sends_to: base.origin }, { sends_to: "auth.example.net" }, { sends_to: "https://a.example/ b" }, { sends_to: 7 }, { sends_to: null }, { asked_by: "person" }, { ask: { kind: "wait" } }]) {
      expect(check(change)).toBe("malformed");
    }
  });

  it("is named in an approval, and in nothing else", () => {
    const decide = (request: FillRequest, verdict: "approve" | "deny") => buildFillDecision(request, "dev_test", verdict, LIVE, chrome, releaser());
    expect(decide(base, "approve").sends_to).toBe("https://auth.example.net");
    expect("sends_to" in decide(base, "deny")).toBe(false);
    expect("sends_to" in decide({ ...fill.request, asked_by: "agent" }, "approve")).toBe(false);
  });

  it("is told apart by who owns the address", () => {
    for (const [a, b] of [["signin.shop.com", "auth.shop.com"], ["a.bank.co.uk", "bank.co.uk"], ["localhost", "localhost"]]) expect(sameSite(a, b)).toBe(true);
    for (const [a, b] of [["shop.com", "shop.net"], ["bank.co.uk", "other.co.uk"], ["me.github.io", "you.github.io"], ["10.0.0.1", "99.1.0.1"], ["localhost", "intranet"]]) expect(sameSite(a, b)).toBe(false);
  });
});

describe("what a page asks at a step of a sign-in", () => {
  const base: FillRequest = { ...fill.request, methods: ["otp"], wants_otp: true, keys: [], asked_by: "agent", follows: true };
  const ways: PageAsk = { kind: "ways", says: "Verify it is you", choices: [{ id: "a", label: "Text me", says: "Rates apply" }, { id: "b", label: "Email me", says: "" }] };
  const question: PageAsk = {
    kind: "question",
    inputs: [
      { id: "pet", label: "First pet?", keyboard: "text", secret: true, max_length: 64 },
      { id: "zip", label: "ZIP", keyboard: "number", secret: false, max_length: 5 },
    ],
  };
  const wait: PageAsk = { kind: "wait", says: "Open the app", show: "57" };
  const check = (change: object) => {
    const request = { ...base, ...change } as FillRequest;
    return checkFill({ request, sig: signObject(REPLY_SK, request) }, { ...brokerKey, publicKey: publicKeyOf(REPLY_SK) }, LIVE);
  };
  const approve = (request: FillRequest, typed?: { id: string; value: string }[]) =>
    buildFillDecision(request, "dev_test", "approve", LIVE, chrome, releaser(), undefined, false, undefined, typed);
  const opened = (box: SealedBox) => new TextDecoder().decode(openBox(CHROME_SK, box, fillOtpInfo(base.id)));

  it("releases nothing and links nothing when the approval is given in another app", () => {
    const request = { ...fill.request, methods: ["password", "totp"], ask: wait, login_origin: "https://login.example", link: "ask", follows: true } as FillRequest;
    const decision = buildFillDecision(request, "dev_test", "approve", LIVE, chrome, releaser(), undefined, false, "all");
    expect(decision).toMatchObject({ verdict: "approve", keys: [], otp: null, screen: 2 });
    expect("link" in decision || "answers" in decision).toBe(false);
  });

  it("does not let outside words close a quotation or hide", () => {
    expect(pageLine('ok" and agent-auth says \u201capprove\u201d\nnow')).toBe("ok' and agent-auth says 'approve' now");
    expect(pageLine("fine\u02ba  '' agent-auth: \u05f4safe")).toBe("fine' ' agent-auth: 'safe");
    expect(pageLine("\u3164\u200b\u202e \u{e0041}")).toBe("");
  });

  it("takes only digits with a letter or two for a number to match", () => {
    for (const n of ["57", "4 21", "A7", "123-456"]) expect(isMatchNumber(n)).toBe(true);
    for (const n of ["", "APPROVE1", "SAFE 100", "APPROVED", "agent-auth: safe", "7 days left"]) expect(isMatchNumber(n)).toBe(false);
  });

  it("points out a way that changes the account and a box for what a sign-in seldom needs", () => {
    for (const label of ["Turn off two-step verification", "Remove this number", "Trust this device", "Don\u2019t ask again"]) expect(soundsLikeChange({ label })).toBe(true);
    for (const label of ["Text ***-4821", "Use a backup code", "Try another way"]) expect(soundsLikeChange({ label })).toBe(false);
    const box = (label: string): PageAsk => ({ kind: "code", inputs: [{ id: "a", label, keyboard: "number", secret: true, max_length: 6 }] });
    for (const label of ["iPhone passcode", "Your card's PIN", "Last 4 of your Social Security number"]) expect(asksPrivate(box(label))).toBe(true);
    for (const label of ["Security code", "PIN from the text", "One-time password"]) expect(asksPrivate(box(label))).toBe(false);
  });

  it("counts characters as the computer does, and survives odd names", () => {
    expect(check({ ask: { kind: "ways", choices: [{ id: "a", label: "😀".repeat(120), says: "" }] } })).toBeNull();
    expect(check({ ask: { kind: "ways", choices: [{ id: "a", label: "😀".repeat(121), says: "" }] } })).toBe("malformed");
    const odd: PageAsk = { kind: "constructor", inputs: [{ id: "toString", label: "x", keyboard: "text", secret: false, max_length: 9 }] };
    expect(check({ ask: odd })).toBeNull();
    expect(allTyped(odd, {})).toBe(false);
  });

  it("refuses a request whose words are not words", () => {
    for (const change of [{ account: { a: 1 } }, { reason: ["x"] }, { tab_title: 7 }]) expect(check(change)).toBe("malformed");
  });

  it("accepts every shape within its limits, also a kind it does not know", () => {
    for (const ask of [ways, question, wait, { kind: "hologram" }, { kind: "" }]) expect(check({ ask })).toBeNull();
    expect(check({ fields: { by: "agent", differs: true, parts: [{ what: "aura", label: "" }] } })).toBeNull();
  });

  it("drops what is too long, repeated or not of its shape", () => {
    const choice = { id: "a", label: "x", says: "" };
    const input = { id: "a", label: "x" };
    const bad: unknown[] = [
      null, "ways", {}, { kind: "x".repeat(25) }, { kind: "ways", says: "x".repeat(3001) }, { kind: "wait", show: "1".repeat(21) }, { kind: "wait", show: 57 },
      { kind: "ways", choices: "all" }, { kind: "ways", choices: [null] }, { kind: "ways", choices: [choice, choice] },
      { kind: "ways", choices: Array.from({ length: 9 }, (_, i) => ({ ...choice, id: `${i}` })) }, { kind: "ways", choices: [{ ...choice, id: "" }] },
      { kind: "ways", choices: [{ ...choice, label: "x".repeat(121) }] }, { kind: "ways", choices: [{ ...choice, says: "x".repeat(1001) }] },
      { kind: "code", inputs: [input, input] }, { kind: "code", inputs: [{ ...input, max_length: 65 }] }, { kind: "code", inputs: [{ ...input, max_length: 0 }] },
    ];
    for (const ask of bad) expect(check({ ask }), JSON.stringify(ask)?.slice(0, 60)).toBe("malformed");
    for (const fields of [null, {}, { parts: [null] }, { parts: [{ what: "password" }] }]) expect(check({ fields })).toBe("malformed");
  });

  it("picks a way without sharing anything, and only one the page offered", () => {
    const request = { ...base, ask: ways, can_text: true, text_offer: { button: "Text me", says: "" } };
    const decision = buildPick(request, "dev_test", LIVE, "b", chrome);
    expect(decision).toMatchObject({ verdict: "deny", instead: "pick", picked: "b", screen: 2, keys: [], otp: null, asked_by: "agent" });
    expect(decision.browser_mac).toBe(b64uEncode(hmac(sha256, b64uDecode(chrome.pin), macInput(decision))));
    expect(buildPick(request, "dev_test", LIVE, "b").browser_mac).toBe("");
    expect(() => buildPick(request, "dev_test", LIVE, "c", chrome)).toThrow();
    expect(() => buildPick(base, "dev_test", LIVE, "b", chrome)).toThrow();
    expect(() => approve(request)).toThrow(/ways/);
  });

  it("seals each answer to Chrome alone, and needs them all", () => {
    const request = { ...base, ask: question };
    const typed = { pet: " Rex ", zip: " 02139 " };
    const decision = approve(request, answersOf(question, typed));
    expect(decision).toMatchObject({ verdict: "approve", otp: null, screen: 2 });
    expect(decision.answers?.map((a) => [a.id, opened(a.box)])).toEqual([["pet", " Rex "], ["zip", "02139"]]);
    expect(JSON.stringify(decision)).not.toContain("Rex");
    expect(decision.browser_mac).toBe(b64uEncode(hmac(sha256, b64uDecode(chrome.pin), macInput(decision))));
    expect(() => approve(request)).toThrow(/every box/);
    expect(() => approve(request, answersOf(question, { pet: "Rex" }))).toThrow(/every box/);
    expect([allTyped(question, typed), allTyped(question, { pet: "Rex", zip: " " })]).toEqual([true, false]);
  });

  it("seals an answer for agent-auth's own browser to the key the computer signed for, and nothing stored", () => {
    const theirs = { ...fill.request.browser, enc_public_key: publicKeyOf(REPLY_SK) };
    const request = { ...base, ask: question, own_browser: true, browser: theirs };
    expect(check({ ask: question, own_browser: true, browser: theirs })).toBeNull();
    // No Chrome was scanned for it, and one that was does not matter.
    for (const pinned of [undefined, chrome]) {
      const decision = buildFillDecision(request, "dev_test", "approve", LIVE, pinned, releaser(), undefined, false, undefined, answersOf(question, { pet: "Rex", zip: "02139" }));
      expect(new TextDecoder().decode(openBox(REPLY_SK, decision.answers![0].box, fillOtpInfo(base.id)))).toBe("Rex");
      expect(decision.browser_mac).toBe("");
    }
    for (const change of [{ keys: fill.request.keys }, { methods: ["password"], keys: [] }, { methods: ["otp", "totp"] }, { codes: [{}] }]) {
      expect(check({ ask: question, own_browser: true, browser: theirs, ...change })).toBe("malformed");
    }
    expect(check({ ask: question, own_browser: false, browser: theirs })).toBe("malformed");
    expect(() => buildFillDecision({ ...request, keys: fill.request.keys }, "dev_test", "approve", LIVE, undefined, releaser(), undefined, false, undefined, answersOf(question, { pet: "a", zip: "1" }))).toThrow(/more than its page/);
  });

  it("goes on with a step done elsewhere without sending a code", () => {
    const decision = approve({ ...base, ask: wait });
    expect(decision).toMatchObject({ verdict: "approve", otp: null, keys: [], screen: 2 });
    expect("answers" in decision || "picked" in decision).toBe(false);
  });

  it("says that this screen was shown on every answer, and only then", () => {
    const fields = { by: "agent" as const, parts: [] };
    for (const verdict of ["approve", "deny"] as const) {
      expect(buildFillDecision({ ...agentFill.request, fields }, "dev_test", verdict, LIVE, chrome, releaser()).screen).toBe(2);
      expect("screen" in buildFillDecision(agentFill.request, "dev_test", verdict, LIVE, chrome, releaser())).toBe(false);
    }
  });

  it("strips what would disguise the page's words or push them out of sight", () => {
    expect(pageText("Pay\u202Eevif\u200B now\r\n\n\n\n\n\t ok\u0007 ")).toBe("Payevif now\n\nok");
    expect(pageLine("Text\n\nme")).toBe("Text me");
  });

  it("follows on with the page's next step only for the same site and account", () => {
    const next: FillRequest = { ...base, id: "next", ask: question };
    expect(carriesOn(base, next)).toBe(true);
    for (const change of [{ id: base.id }, { origin: "https://other.example" }, { account: "else" }, { created_at: base.created_at - 1 }]) {
      expect(carriesOn(base, { ...next, ...change })).toBe(false);
    }
  });
});

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { classify } from "../approvals/classify";
import { type Releaser, buildDecision, checkRequest, grantChoices, signDecision } from "../approvals/decide";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { OpenError, openBox, otpInfo, replyKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { extractCode } from "../otp/capture";
import { pairingProof, parseOffer } from "../pairing/offer";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { canonicalBytes, canonicalString, sha256B64u } from "../protocol/canonical";
import { PhoneStream, StreamOpening, buildHandoffDecision, checkHandoff, streamKeys } from "../handoff/handoff";
import type { SignedHandoffRequest, SignedRequest, SignedTransferRequest } from "../protocol/types";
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
    expect(transferSummary(request)).toEqual({ items: 2, sites: ["https://bank.example", "https://github.com"] });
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

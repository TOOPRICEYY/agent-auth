// The extension's checks on an answer from the phone, run under Node against the
// shared vectors: a request the Python broker signed, the answer the phone app
// (TypeScript) built for it, and this code opening it.
//
//   node --test tests/extension/

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  AnswerError,
  b64uDecode,
  b64uEncode,
  browserCardUri,
  canonicalBytes,
  canonicalString,
  cookieToSet,
  fillKeyInfo,
  fillOtpInfo,
  itemInfo,
  macInput,
  newAsk,
  openAnswer,
  openSession,
  sessionMacInput,
  sha256B64u,
  totpCode,
  waitForNextCode,
} from "../../src/agent_auth/chrome_extension/lib.js";

const VECTORS = new URL("../../protocol/testvectors/", import.meta.url);
const broker = JSON.parse(readFileSync(new URL("broker-v1.json", VECTORS), "utf8"));
const device = JSON.parse(readFileSync(new URL("device-v1.json", VECTORS), "utf8"));
const subtle = globalThis.crypto.subtle;

const card = JSON.parse(new TextDecoder().decode(b64uDecode(broker.fill.browser_card.split("#")[1])));
const publicPoint = b64uDecode(card.enc_public_key);

/** The extension's keys as keys.js would hand them over: a private key that cannot be read back out. */
async function keys(pin = b64uDecode(card.pin)) {
  const jwk = {
    kty: "EC",
    crv: "P-256",
    d: broker.fill.browser_secret,
    x: b64uEncode(publicPoint.slice(1, 33)),
    y: b64uEncode(publicPoint.slice(33)),
  };
  const privateKey = await subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const macKey = await subtle.importKey("raw", pin, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return { privateKey, publicPoint, macKey };
}

const request = broker.fill.request;
const answer = () => structuredClone({ request, decision: device.fill.decision, items: broker.fill.items });
const asked = () => ({
  origin: request.origin,
  account: request.account,
  methods: ["password"],
  nonce: request.browser.nonce,
  code: request.browser.code,
});
const LIVE = request.created_at + 10;
const refused = (promise, pattern) => assert.rejects(promise, (e) => e instanceof AnswerError && pattern.test(e.message));

test("canonical bytes and hash match the broker's", async () => {
  assert.equal(canonicalString(broker.request), broker.canonical);
  assert.equal(await sha256B64u(canonicalBytes(broker.request)), broker.request_hash);
  assert.throws(() => canonicalString({ a: 1.5 }));
  assert.throws(() => canonicalString({ a: undefined }));
});

test("opens what the phone approved: Python broker, TypeScript phone, this extension", async () => {
  const opened = await openAnswer(answer(), asked(), await keys(), LIVE);
  assert.deepEqual(opened, { login: broker.fill.login });
});

test("the private key that does this cannot be read out", async () => {
  const { privateKey } = await keys();
  assert.equal(privateKey.extractable, false);
  await assert.rejects(subtle.exportKey("jwk", privateKey));
});

test("refuses an answer the paired phone did not write", async () => {
  // A phone (or anything else) that never scanned this browser's code: valid boxes, wrong MAC secret.
  await refused(openAnswer(answer(), asked(), await keys(new Uint8Array(32)), LIVE), /not written by your phone/);
  for (const change of [
    (a) => (a.decision.browser_mac = ""),
    (a) => (a.decision.browser_mac = "not base64url!"),
    (a) => (a.decision.decided_at += 1),
    (a) => (a.decision.device_id = "dev_other"),
    (a) => (a.decision.keys[0].ct = a.decision.keys[0].ct.replace(/.$/, (c) => (c === "A" ? "B" : "A"))),
    (a) => a.decision.keys.push({ item: "itm_extra", epk: a.decision.keys[0].epk, ct: "AAAA" }),
  ]) {
    const a = answer();
    change(a);
    await refused(openAnswer(a, asked(), await keys(), LIVE), /not written by your phone/);
  }
});

test("refuses an answer to a question it did not ask", async () => {
  const k = await keys();
  // The site comes from Chrome's record of the tab. An approval for one site is nothing on another.
  await refused(openAnswer(answer(), { ...asked(), origin: "https://github.com.evil.example" }, k, LIVE), /another site/);
  await refused(openAnswer(answer(), { ...asked(), origin: "http://github.com" }, k, LIVE), /another site/);
  await refused(openAnswer(answer(), { ...asked(), account: "personal" }, k, LIVE), /another site or account/);
  await refused(openAnswer(answer(), { ...asked(), methods: ["totp"] }, k, LIVE), /something else/);
  // An old approved answer played back for a new question: the nonce and digits differ.
  await refused(openAnswer(answer(), { ...asked(), ...newAsk() }, k, LIVE), /another question/);
  await refused(openAnswer(answer(), { ...asked(), code: "0000" }, k, LIVE), /another question/);
  await refused(openAnswer(answer(), asked(), k, request.expires_at + 30), /too late/);
});

test("refuses a request or decision that was changed on the way", async () => {
  const k = await keys();
  for (const [change, pattern] of [
    [(a) => (a.request.origin = "https://bank.example"), /another site/],
    [(a) => (a.request.browser.enc_public_key = broker.broker_public_key), /another browser/],
    // Same question on the face of it, different contents: the hash the phone signed over catches it.
    [(a) => (a.request.keys = []), /does not match the request/],
    [(a) => (a.request.expires_at += 1000), /does not match the request/],
    [(a) => (a.request.kind = "key_transfer"), /not a fill request/],
    [(a) => (a.decision.verdict = "deny"), /not an approval/],
    [(a) => (a.decision.kind = "handoff"), /not an approval/],
    [(a) => (a.decision.request_id = "fill_other"), /different request/],
    [(a) => delete a.decision, /malformed/],
    [(a) => (a.items[0].item = "itm_other"), /key is missing/],
    [(a) => (a.items[0].ct = a.items[0].ct.slice(0, -2) + "AA"), /did not open/],
  ]) {
    const a = answer();
    change(a);
    await refused(openAnswer(a, asked(), k, LIVE), pattern);
  }
  await refused(openAnswer(null, asked(), k, LIVE), /malformed/);
});

// -- a phone and a vault written here, to reach the paths the fixed vector does not ------------

async function seal(recipientPoint, plaintext, info) {
  const pair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const epk = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const theirs = await subtle.importKey("raw", recipientPoint, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: theirs }, pair.privateKey, 256);
  const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const salt = new Uint8Array([...epk, ...recipientPoint]);
  const key = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: info }, key, plaintext));
  return { epk: b64uEncode(epk), ct: b64uEncode(new Uint8Array([...nonce, ...body])) };
}

/** A whole approved answer for `stored` items ({ id: secret object }) and an optional typed code. */
async function approved({ methods, stored = {}, otp, labels = {} }) {
  const ask = newAsk();
  const req = {
    ...request,
    id: `fill_${ask.nonce}`,
    methods,
    wants_otp: methods.includes("otp"),
    browser: { enc_public_key: card.enc_public_key, ...ask },
    keys: [],
  };
  const items = [];
  const released = [];
  for (const [id, secret] of Object.entries(stored)) {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const itemKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const aad = itemInfo(req.origin, req.account, id);
    const body = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, itemKey, new TextEncoder().encode(JSON.stringify(secret))));
    items.push({ item: id, kind: labels[id] ?? "password", ct: b64uEncode(new Uint8Array([...nonce, ...body])) });
    released.push({ item: id, ...(await seal(publicPoint, raw, fillKeyInfo(req.id, id))) });
  }
  const decision = {
    v: 1,
    kind: "browser_fill",
    request_id: req.id,
    request_hash: await sha256B64u(canonicalBytes(req)),
    verdict: "approve",
    device_id: "dev_test",
    decided_at: LIVE,
    keys: released,
    otp: otp === undefined ? null : await seal(publicPoint, new TextEncoder().encode(otp), fillOtpInfo(req.id)),
  };
  const macKey = await subtle.importKey("raw", b64uDecode(card.pin), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  decision.browser_mac = b64uEncode(new Uint8Array(await subtle.sign("HMAC", macKey, macInput(decision))));
  return { answer: { request: req, decision, items }, asked: { origin: req.origin, account: req.account, methods, ...ask } };
}

const LOGIN = { username: "gabriel", password: "pw" };
const SEED = { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" };

test("opens a password and an authenticator seed approved together, and a code typed on the phone", async () => {
  const both = await approved({ methods: ["password", "totp"], stored: { itm_a: LOGIN, itm_b: SEED } });
  assert.deepEqual(await openAnswer(both.answer, both.asked, await keys(), LIVE), { login: LOGIN, totp: SEED });
  const typed = await approved({ methods: ["otp"], otp: "482913" });
  assert.deepEqual(await openAnswer(typed.answer, typed.asked, await keys(), LIVE), { otp: "482913" });
  const junk = await approved({ methods: ["otp"], otp: "<script>" });
  await refused(openAnswer(junk.answer, junk.asked, await keys(), LIVE), /malformed/);
});

test("a stored item is what is inside it, not what the computer labels it", async () => {
  // Asked for a code; handed a password item labelled as the authenticator seed.
  const swapped = await approved({ methods: ["totp"], stored: { itm_a: LOGIN }, labels: { itm_a: "totp" } });
  await refused(openAnswer(swapped.answer, swapped.asked, await keys(), LIVE), /not what was asked for/);
  // Approved, but an item the fill needs was left out by the computer.
  const short = await approved({ methods: ["password", "totp"], stored: { itm_a: LOGIN } });
  await refused(openAnswer(short.answer, short.asked, await keys(), LIVE), /no authenticator seed/);
  const none = await approved({ methods: ["otp"] });
  await refused(openAnswer(none.answer, none.asked, await keys(), LIVE), /no code came back/);
});

test("an item stored for one account does not open as another's", async () => {
  // The item's ciphertext is bound to site, account and item id.
  const made = await approved({ methods: ["password"], stored: { itm_a: LOGIN } });
  made.answer.items[0].item = "itm_a";
  const k = await keys();
  assert.deepEqual(await openAnswer(made.answer, made.asked, k, LIVE), { login: LOGIN });
  // Same key box, but the ciphertext of an item sealed under another account's context.
  const other = await approved({ methods: ["password"], stored: { itm_a: { username: "x", password: "other" } } });
  made.answer.items[0].ct = other.answer.items[0].ct;
  await refused(openAnswer(made.answer, made.asked, k, LIVE), /did not open/);
});

test("authenticator codes match RFC 6238", async () => {
  // Appendix B vectors: seed "12345678901234567890" (and the longer ones for SHA-256/512), 8 digits.
  const seed = (text, algorithm) => ({ secret: base32(text), digits: 8, period: 30, algorithm });
  const sha1 = seed("12345678901234567890", "SHA1");
  assert.equal(await totpCode(sha1, 59), "94287082");
  assert.equal(await totpCode(sha1, 1111111109), "07081804");
  assert.equal(await totpCode(sha1, 20000000000), "65353130");
  assert.equal(await totpCode(seed("12345678901234567890123456789012", "SHA256"), 59), "46119246");
  assert.equal(await totpCode(seed("1234567890123456789012345678901234567890123456789012345678901234", "SHA512"), 59), "90693936");
  // The common case: six digits, lower-case seed with spaces as sites print it.
  assert.equal(await totpCode({ secret: "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", digits: 6, period: 30, algorithm: "SHA1" }, 59), "287082");
  await assert.rejects(totpCode({ ...sha1, algorithm: "MD5" }, 59));
});

test("each question gets fresh digits and a fresh nonce", () => {
  const asks = Array.from({ length: 200 }, newAsk);
  assert.ok(asks.every((a) => /^\d{4}$/.test(a.code) && b64uDecode(a.nonce).length === 16));
  assert.equal(new Set(asks.map((a) => a.nonce)).size, 200);
  assert.ok(new Set(asks.map((a) => a.code)).size > 150);
});

test("the code shown for the phone is the one the phone app parses", () => {
  const uri = browserCardUri({ name: card.name, encPublicKey: card.enc_public_key, pin: b64uDecode(card.pin) });
  assert.equal(uri, broker.fill.browser_card);
});

function base32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of new TextEncoder().encode(text)) bits += c.toString(2).padStart(8, "0");
  let out = "";
  for (let i = 0; i < bits.length; i += 5) out += alphabet[parseInt(bits.slice(i, i + 5).padEnd(5, "0"), 2)];
  return out;
}

// -- a session handed over by the broker -------------------------------------------------

const sessionRequest = broker.session.request;
const sessionAnswer = () =>
  structuredClone({ request: sessionRequest, decision: device.session.decision, session: broker.session.box });
const sessionAsked = () => ({ origin: sessionRequest.origin, nonce: sessionRequest.browser.nonce, code: sessionRequest.browser.code });

test("opens a session the broker sealed, under the phone's approval of that very request", async () => {
  const opened = await openSession(sessionAnswer(), sessionAsked(), await keys(), LIVE);
  assert.deepEqual(opened, { origin: broker.session.body.origin, landed: broker.session.body.landed, cookies: broker.session.body.cookies, storage: [] });
});

test("refuses a session sealed by anyone but the request's own sender key", async () => {
  // A box anyone could make: sealed to this extension's public key from a throwaway key.
  const k = await keys();
  const forged = sessionAnswer();
  forged.session = { epk: broker.request.reply_key, ct: forged.session.ct };
  await refused(openSession(forged, sessionAsked(), k, LIVE), /did not come from the request/);
  // The right sender key named, but a box it did not make.
  const swapped = sessionAnswer();
  swapped.session.ct = b64uEncode(new Uint8Array(b64uDecode(swapped.session.ct)).map((b, i) => (i === 20 ? b ^ 1 : b)));
  await refused(openSession(swapped, sessionAsked(), k, LIVE), /could not be opened/);
});

test("refuses a hand-over the paired phone did not approve, or approved for something else", async () => {
  const k = await keys();
  await refused(openSession(sessionAnswer(), sessionAsked(), await keys(new Uint8Array(32)), LIVE), /not written by your phone/);
  // Request changed on the way: another sender key, another site, the agent's mark removed.
  for (const change of [{ sender_key: broker.request.reply_key }, { asked_by: "person" }, { account: "x" }]) {
    const a = sessionAnswer();
    Object.assign(a.request, change);
    await refused(openSession(a, sessionAsked(), k, LIVE), /does not match|did not come from/);
  }
  const elsewhere = sessionAnswer();
  await refused(openSession(elsewhere, { ...sessionAsked(), origin: "https://bank.example" }, k, LIVE), /another site/);
  await refused(openSession(sessionAnswer(), { ...sessionAsked(), code: "0000" }, k, LIVE), /another question/);
  // A fill's answer is not a session's, and the reverse: different kinds and different MAC purposes.
  const crossed = sessionAnswer();
  crossed.decision = structuredClone(device.fill.decision);
  await refused(openSession(crossed, sessionAsked(), k, LIVE), /not an approval/);
  await refused(openAnswer({ request: sessionRequest, decision: device.session.decision, items: [] }, asked(), k, LIVE), /not a fill/);
  const remac = sessionAnswer();
  const pin = await subtle.importKey("raw", b64uDecode(card.pin), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  remac.decision.browser_mac = b64uEncode(new Uint8Array(await subtle.sign("HMAC", pin, macInput(remac.decision))));
  await refused(openSession(remac, sessionAsked(), k, LIVE), /not written by your phone/);
  remac.decision.browser_mac = b64uEncode(new Uint8Array(await subtle.sign("HMAC", pin, sessionMacInput(remac.decision))));
  assert.ok(await openSession(remac, sessionAsked(), k, LIVE));
  await refused(openSession(sessionAnswer(), sessionAsked(), k, sessionRequest.expires_at + 240), /too late/);
});

test("sets only cookies a browser would send to the approved site", () => {
  const site = "https://app.example.com";
  const base = { name: "sid", value: "v", path: "/", secure: true, httpOnly: true, sameSite: "Lax", expires: -1 };
  assert.deepEqual(cookieToSet({ ...base, domain: "app.example.com" }, site), {
    url: "https://app.example.com/", name: "sid", value: "v", path: "/", secure: true, httpOnly: true, sameSite: "lax",
  });
  // A parent domain's cookie is sent there too, so it may be set; as a shared one, with its domain.
  const parent = cookieToSet({ ...base, domain: ".example.com", expires: 1900000000, sameSite: "None" }, site);
  assert.equal(parent.domain, "example.com");
  assert.equal(parent.url, "https://app.example.com/"); // the host the user granted, not the parent
  assert.equal(parent.expirationDate, 1900000000);
  assert.equal(parent.sameSite, "no_restriction");
  // Anything for another site, a sibling, or a look-alike is not this one's to set.
  for (const domain of ["bank.example", "other.example.com", "evilexample.com", "example.com.evil", "", ".com.example"]) {
    assert.equal(cookieToSet({ ...base, domain }, site), null, domain);
  }
  assert.equal(cookieToSet({ ...base, domain: "app.example.com", name: "" }, site), null);
  assert.equal(cookieToSet({ ...base, domain: "app.example.com", value: 5 }, site), null);
  assert.equal(cookieToSet({ ...base, domain: "app.example.com", path: "x" }, site), null);
  assert.equal(cookieToSet({ ...base, domain: "app.example.com", name: "__Host-sid", secure: false }, site), null);
  // SameSite=None without Secure is not something Chrome will keep: left to its default instead.
  assert.equal(cookieToSet({ ...base, domain: "app.example.com", sameSite: "None", secure: false }, site).sameSite, undefined);
  // localhost on a port, as in the end-to-end test.
  assert.equal(cookieToSet({ ...base, domain: "localhost", secure: false }, "http://localhost:4321").url, "http://localhost:4321/");
});

test("a code about to run out is not typed; the next one is waited for", () => {
  const codes = [{ until: 30_000, code: "1" }, { until: 60_000, code: "2" }];
  assert.equal(waitForNextCode(codes, 10_000), 0);
  assert.equal(waitForNextCode(codes, 24_000), 6_100); // the page may take seconds to send it
  assert.equal(waitForNextCode(codes, 29_000), 1_100);
  assert.equal(waitForNextCode(codes, 30_100), 0); // the next one, fresh
  assert.equal(waitForNextCode(undefined, 5), 0); // nothing of the kind
});

test("a password in what is brought over is found in the forms sites keep it in", async () => {
  const { carries } = await import("../../src/agent_auth/chrome_extension/lib.js");
  const secret = "correct-horse?9";
  const b64 = (s) => Buffer.from(s).toString("base64");
  const url = (s) => b64(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  for (const user of ["a", "ab", "abc"]) {
    for (const text of [`${user}:${secret}`, encodeURIComponent(`x=${secret}`), b64(`${user}:${secret}`), encodeURIComponent(b64(`${user}:${secret}`)), url(`${user}:${secret}zz`), JSON.stringify({ secret })]) {
      assert.equal(carries(["other", text], [secret]), true, text);
    }
  }
  assert.equal(carries(["a session", b64("user:another-one"), "%zz"], [secret]), false);
  assert.equal(carries(["abc"], ["abc"]), false); // too short to tell from anything else
});

test("reloads only between two versions the updater wrote", async () => {
  const { needsReload } = await import("../../src/agent_auth/chrome_extension/lib.js");
  assert.equal(needsReload("0.1.0 (a)", "0.1.0 (b)"), true);
  assert.equal(needsReload("0.1.0 (a)", "0.1.0 (a)"), false);
  assert.equal(needsReload("", "0.1.0 (b)"), false); // a copy of one's own
  assert.equal(needsReload("0.1.0 (a)", ""), false); // nothing is kept up to date here
  assert.equal(needsReload("0.1.0 (a)", undefined), false); // a broker from before this
});

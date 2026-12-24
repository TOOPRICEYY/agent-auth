// The extension's protocol code: canonical JSON, sealed boxes and the checks on
// an answer from the phone. No Chrome APIs here, only WebCrypto, so the same
// file runs under Node for the tests in tests/extension/.
//
// Twin of agent_auth/sealed.py and agent_auth/approvals/fill.py, which explain
// the design. The rule this file enforces: nothing is filled unless the phone
// that scanned this extension's code wrote the answer, for the exact question
// this extension asked.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

export function b64uEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  const s = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/** Restricted JCS (RFC 8785), as in approvals/canonical.py: sorted keys, integers only. */
export function canonicalString(value) {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(value)) throw new Error("only safe integers may be signed");
      return String(value);
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalString).join(",")}]`;
      const entries = Object.entries(value);
      for (const [key, v] of entries) {
        if (!/^[\x20-\x7e]*$/.test(key)) throw new Error("signed object keys must be ASCII");
        if (v === undefined) throw new Error("undefined in a signed object");
      }
      entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalString(v)}`).join(",")}}`;
    }
    default:
      throw new Error(`cannot sign a ${typeof value}`);
  }
}

export const canonicalBytes = (value) => enc.encode(canonicalString(value));

export async function sha256B64u(bytes) {
  return b64uEncode(new Uint8Array(await subtle.digest("SHA-256", bytes)));
}

// -- contexts ---------------------------------------------------------------

export const fillKeyInfo = (requestId, item) =>
  canonicalBytes({ purpose: "agent-auth/fill-key/v1", request_id: requestId, item });
export const fillOtpInfo = (requestId) => canonicalBytes({ purpose: "agent-auth/fill-otp/v1", request_id: requestId });
export const itemInfo = (origin, account, item) =>
  canonicalBytes({ purpose: "agent-auth/vault-item/v1", origin, account, item });
export const macInput = (decision) => {
  const { browser_mac: _, ...body } = decision;
  return canonicalBytes({ purpose: "agent-auth/fill-mac/v1", decision: body });
};

export const sessionInfo = (requestId, origin) =>
  canonicalBytes({ purpose: "agent-auth/session/v1", request_id: requestId, origin });
export const sessionMacInput = (decision) => {
  const { browser_mac: _, ...body } = decision;
  return canonicalBytes({ purpose: "agent-auth/session-mac/v1", decision: body });
};

// -- sealed boxes -------------------------------------------------------------

export class OpenError extends Error {
  constructor() {
    super("sealed box did not open");
  }
}

/**
 * Open a box sealed to this extension.
 *
 *   shared = ECDH(private, epk)                       32-byte x coordinate
 *   key    = HKDF-SHA256(shared, salt = epk || recipient, info, 32)
 *   box    = nonce(12) || AES-256-GCM(key, nonce, plaintext, aad = info)
 *
 * `privateKey` is a non-extractable CryptoKey: it can derive, never be read.
 */
export async function openBox(privateKey, recipientPoint, box, info) {
  try {
    const epk = b64uDecode(box.epk);
    const raw = b64uDecode(box.ct);
    const theirs = await subtle.importKey("raw", epk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await subtle.deriveBits({ name: "ECDH", public: theirs }, privateKey, 256);
    const salt = new Uint8Array(epk.length + recipientPoint.length);
    salt.set(epk);
    salt.set(recipientPoint, epk.length);
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const key = await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const plain = await subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: info }, key, raw.slice(12));
    return new Uint8Array(plain);
  } catch {
    throw new OpenError();
  }
}

// -- the code the phone scans -----------------------------------------------------

const CARD_PREFIX = "agentauth://browser#";

export function browserCardUri({ name, encPublicKey, pin }) {
  const body = { v: 1, name, enc_public_key: encPublicKey, pin: b64uEncode(pin) };
  return CARD_PREFIX + b64uEncode(enc.encode(JSON.stringify(body)));
}

// -- asking -----------------------------------------------------------------------

/** A fresh question: 16 random bytes, and four digits for the person to compare with the phone. */
export function newAsk() {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(16));
  // Rejection sampling, so every code from 0000 to 9999 is equally likely.
  const pick = new Uint16Array(1);
  do globalThis.crypto.getRandomValues(pick);
  while (pick[0] >= 60000);
  return { nonce: b64uEncode(nonce), code: String(pick[0] % 10000).padStart(4, "0") };
}

// -- checking the answer --------------------------------------------------------------

export class AnswerError extends Error {}

const sameSet = (a, b) => a.length === b.length && [...a].sort().join() === [...b].sort().join();

/**
 * Verify what came back and open it. Returns { login?, totp?, otp?, codeOrigins? }.
 *
 * `asked` is what this extension put in its question: origin (from Chrome's
 * own record of the tab, not from the page), account, methods, nonce, code.
 * `keys` is { privateKey, publicPoint, macKey }: this extension's key pair
 * and the HMAC key shared with the phone when it scanned the code.
 *
 * Everything between the phone and here (the relay, the daemon, the native
 * host, whatever else runs as you) is treated as hostile: it can refuse to
 * deliver, but it cannot make this function return a secret the phone did
 * not release for this question.
 */
export async function openAnswer(answer, asked, keys, nowS) {
  const { request, decision } = answer ?? {};
  if (typeof request !== "object" || request === null || typeof decision !== "object" || decision === null) {
    throw new AnswerError("malformed answer");
  }
  const browser = request.browser ?? {};
  if (request.v !== 1 || request.kind !== "browser_fill") throw new AnswerError("not a fill request");
  if (request.origin !== asked.origin || request.account !== asked.account) throw new AnswerError("answer is for another site or account");
  if (!Array.isArray(request.methods) || !sameSet(request.methods, asked.methods)) throw new AnswerError("answer is for something else");
  if (browser.enc_public_key !== b64uEncode(keys.publicPoint)) throw new AnswerError("answer is for another browser");
  if (browser.nonce !== asked.nonce || browser.code !== asked.code) throw new AnswerError("answer is for another question");
  if (!(nowS < request.expires_at + 30)) throw new AnswerError("answer arrived too late");

  if (decision.v !== 1 || decision.kind !== "browser_fill" || decision.verdict !== "approve") throw new AnswerError("not an approval");
  if (decision.request_id !== request.id) throw new AnswerError("answer is for a different request");
  if (decision.request_hash !== (await sha256B64u(canonicalBytes(request)))) throw new AnswerError("answer does not match the request");
  let macOk = false;
  try {
    macOk = await subtle.verify("HMAC", keys.macKey, b64uDecode(decision.browser_mac), macInput(decision));
  } catch {
    macOk = false;
  }
  // The MAC is the proof that the phone which scanned this extension's code
  // wrote the decision. Without it, anyone could seal a password of their
  // choosing to this extension's public key.
  if (!macOk) throw new AnswerError("the answer was not written by your phone");

  // Where a code from this approval may go besides the approved site: addresses the owner linked, named in
  // the request the phone signed for.
  const out = {};
  if (Array.isArray(request.code_origins)) out.codeOrigins = request.code_origins.filter((o) => typeof o === "string");
  const released = new Map((decision.keys ?? []).map((k) => [k.item, k]));
  for (const item of answer.items ?? []) {
    const box = released.get(item.item);
    if (!box) throw new AnswerError("a key is missing");
    let secret;
    try {
      const rawKey = await openBox(keys.privateKey, keys.publicPoint, box, fillKeyInfo(request.id, item.item));
      const itemKey = await subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
      rawKey.fill(0);
      const ct = b64uDecode(item.ct);
      const plain = await subtle.decrypt(
        // Bound to the site, account and item, so a stored item cannot be
        // passed off as belonging to another account.
        { name: "AES-GCM", iv: ct.slice(0, 12), additionalData: itemInfo(request.login_origin ?? request.origin, request.account, item.item) },
        itemKey,
        ct.slice(12),
      );
      secret = JSON.parse(dec.decode(plain));
    } catch {
      throw new AnswerError("a stored item did not open");
    }
    // The label on an item comes from the computer; what it is comes from what was inside.
    if (typeof secret.password === "string" && asked.methods.includes("password")) {
      out.login = { username: String(secret.username ?? ""), password: secret.password };
    } else if (typeof secret.secret === "string" && asked.methods.includes("totp")) {
      out.totp = {
        secret: secret.secret,
        digits: secret.digits ?? 6,
        period: secret.period ?? 30,
        algorithm: secret.algorithm ?? "SHA1",
      };
    } else {
      throw new AnswerError("a stored item was not what was asked for");
    }
  }
  if (asked.methods.includes("password") && !out.login) throw new AnswerError("no password came back");
  if (asked.methods.includes("totp") && !out.totp) throw new AnswerError("no authenticator seed came back");
  // What the page asked for in its own words: one answer for each of its boxes. With no boxes there is nothing to open.
  if (request.ask) {
    const ids = request.ask.inputs.map((i) => i.id);
    if (!sameSet(ids, asked.inputs ?? [])) throw new AnswerError("answer is for other boxes");
    if (!ids.length) return out;
    if (decision.answers) {
      if (!sameSet(decision.answers.map((a) => a.id), ids)) throw new AnswerError("an answer is missing");
      out.answers = {};
      for (const { id, box } of decision.answers) out.answers[id] = dec.decode(await openBox(keys.privateKey, keys.publicPoint, box, fillOtpInfo(request.id)));
      return out;
    }
  } else if (asked.inputs) throw new AnswerError("answer is for something else");
  if (asked.methods.includes("otp")) {
    if (!decision.otp) throw new AnswerError("no code came back");
    const code = dec.decode(await openBox(keys.privateKey, keys.publicPoint, decision.otp, fillOtpInfo(request.id)));
    if (!/^\d{4,10}$/.test(code)) throw new AnswerError("the code is malformed");
    out.otp = code;
  }
  return out;
}

// -- authenticator codes (RFC 6238) --------------------------------------------------------

function base32Decode(text) {
  const clean = text.replace(/[\s=-]/g, "").toUpperCase();
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const out = [];
  let bits = 0;
  let value = 0;
  for (const c of clean) {
    const i = alphabet.indexOf(c);
    if (i < 0) throw new Error("bad base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

// A page with a box per digit is given 4 s to send the code on by itself before its button is pressed
// (AUTO_MS in page.js), and the code must still be good then.
const LAST_MOMENT_MS = 7_000;

/**
 * How long to wait before typing an authenticator code: 0, or until the next
 * one starts if the current one would run out on its way to the site.
 */
export function waitForNextCode(codes, now) {
  const left = (codes?.find((c) => now < c.until)?.until ?? Infinity) - now;
  return left < LAST_MOMENT_MS ? left + 100 : 0;
}

export async function totpCode(seed, atS) {
  const hash = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }[String(seed.algorithm).toUpperCase().replace("-", "")];
  if (!hash) throw new Error("unsupported authenticator algorithm");
  const key = await subtle.importKey("raw", base32Decode(seed.secret), { name: "HMAC", hash }, false, ["sign"]);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(atS / seed.period)));
  const mac = new Uint8Array(await subtle.sign("HMAC", key, counter.buffer));
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(binary % 10 ** seed.digits).padStart(seed.digits, "0");
}

// -- a session handed over by the broker ---------------------------------------------
//
// The other way to sign this browser in: the broker signs in inside its own
// browser and sends the session. No password comes here at all. See
// agent_auth/approvals/handover.py for the whole design.

/**
 * Verify a hand-over and open it. Returns { origin, landed, cookies, storage }:
 * `storage` is [key, value] pairs for the site's localStorage, where some
 * sites keep the session.
 *
 * Two different parties are checked. The phone: its MAC over the decision,
 * which names the request by hash, so the request is the one the phone saw.
 * The broker: the session box must have been sealed *from* the one-time key
 * that request names (`sender_key`). Anyone can seal a box to this
 * extension's public key; only whoever made the approved request holds that
 * key. Without the second check, something else on this computer could wait
 * for a real approval and swap in a session for an account of its own.
 */
export async function openSession(answer, asked, keys, nowS) {
  const { request, decision, session } = answer ?? {};
  const isObject = (v) => typeof v === "object" && v !== null;
  if (!isObject(request) || !isObject(decision) || !isObject(session)) throw new AnswerError("malformed answer");
  const browser = request.browser ?? {};
  if (request.v !== 1 || request.kind !== "browser_session") throw new AnswerError("not a session request");
  if (request.origin !== asked.origin) throw new AnswerError("answer is for another site");
  if (browser.enc_public_key !== b64uEncode(keys.publicPoint)) throw new AnswerError("answer is for another browser");
  if (browser.nonce !== asked.nonce || browser.code !== asked.code) throw new AnswerError("answer is for another question");
  // Longer than a fill's: the broker signs in after the approval and before this arrives.
  if (!(nowS < request.expires_at + 240)) throw new AnswerError("answer arrived too late");

  if (decision.v !== 1 || decision.kind !== "browser_session" || decision.verdict !== "approve") throw new AnswerError("not an approval");
  if (decision.request_id !== request.id) throw new AnswerError("answer is for a different request");
  if (decision.request_hash !== (await sha256B64u(canonicalBytes(request)))) throw new AnswerError("answer does not match the request");
  let macOk = false;
  try {
    macOk = await subtle.verify("HMAC", keys.macKey, b64uDecode(decision.browser_mac), sessionMacInput(decision));
  } catch {
    macOk = false;
  }
  if (!macOk) throw new AnswerError("the answer was not written by your phone");

  if (typeof request.sender_key !== "string" || session.epk !== request.sender_key) {
    throw new AnswerError("the session did not come from the request your phone approved");
  }
  let body;
  try {
    const plain = await openBox(keys.privateKey, keys.publicPoint, session, sessionInfo(request.id, request.origin));
    body = JSON.parse(dec.decode(plain));
  } catch {
    throw new AnswerError("the session could not be opened");
  }
  if (body?.v !== 1 || body.origin !== request.origin || !Array.isArray(body.cookies)) throw new AnswerError("the session is malformed");
  const storage = Array.isArray(body.storage) ? body.storage.filter((p) => Array.isArray(p) && p.length === 2 && p.every((x) => typeof x === "string")) : [];
  return { origin: body.origin, landed: typeof body.landed === "string" ? body.landed : "", cookies: body.cookies, storage };
}

/**
 * Turn one cookie from the broker's browser into the argument for
 * chrome.cookies.set, or null if it is not this site's to have.
 *
 * The broker is asked for the approved origin's cookies only, and this checks
 * it again here: a cookie is set only if its domain is the approved host or a
 * parent of it, which is the set a browser would send there. Chrome itself
 * refuses a domain that is a public suffix (".com").
 */
export function cookieToSet(cookie, origin) {
  if (typeof cookie !== "object" || cookie === null) return null;
  const { name, value, path } = cookie;
  if (typeof name !== "string" || name === "" || typeof value !== "string") return null;
  const site = new URL(origin);
  const host = site.hostname;
  const raw = typeof cookie.domain === "string" ? cookie.domain.toLowerCase() : "";
  const domain = raw.replace(/^\./, "");
  if (domain !== host && !host.endsWith(`.${domain}`)) return null;
  if (domain === "" || (typeof path === "string" && !path.startsWith("/"))) return null;
  const secure = cookie.secure === true;
  if (!secure && site.protocol === "https:" && name.startsWith("__")) return null; // __Host-/__Secure- must be secure
  const out = {
    // Always the approved host: Chrome sets a cookie only for a URL the extension may reach, and the user
    // may have granted this host alone. A parent-domain cookie keeps its parent domain through `domain`.
    url: `${secure ? "https:" : site.protocol}//${secure && site.protocol !== "https:" ? host : site.host}${path || "/"}`,
    name,
    value,
    path: path || "/",
    secure,
    httpOnly: cookie.httpOnly === true,
  };
  // A leading dot is how the broker's browser marks a cookie that subdomains share; without it, this host only.
  if (raw.startsWith(".")) out.domain = domain;
  const sameSite = { Strict: "strict", Lax: "lax", None: "no_restriction" }[cookie.sameSite];
  if (sameSite && (sameSite !== "no_restriction" || secure)) out.sameSite = sameSite;
  if (typeof cookie.expires === "number" && cookie.expires > 0) out.expirationDate = cookie.expires;
  return out;
}

/**
 * Whether any of these texts holds one of the secrets: as it is, written for an address or for JSON, or in base64,
 * alone or with something before it (as "name:password" is). Not a proof against a site that hides it on purpose.
 */
export function carries(texts, secrets) {
  const plain = (text) => {
    let out = String(text);
    for (let i = 0; i < 2; i++) {
      try {
        out = decodeURIComponent(out.replaceAll("+", "%20"));
      } catch {
        break;
      }
    }
    return out;
  };
  const marks = secrets.filter((s) => s.length >= 4).flatMap((secret) => {
    const bytes = new TextEncoder().encode(secret);
    const shifted = [0, 1, 2].map((before) => {
      const whole = btoa(String.fromCharCode(...new Uint8Array(before), ...bytes)).replace(/=+$/, "");
      // Only the characters made of the secret's own bits: those at either end depend on what stands beside it.
      return whole.slice(Math.ceil((before * 8) / 6), Math.floor(((before + bytes.length) * 8) / 6));
    });
    return [secret, JSON.stringify(secret).slice(1, -1), encodeURIComponent(secret), ...shifted];
  });
  return texts.some((text) => {
    const forms = [String(text), plain(text)];
    return [...forms, ...forms.map((f) => f.replaceAll("-", "+").replaceAll("_", "/"))].some((f) => marks.some((m) => f.includes(m)));
  });
}

/** A cookie of the private window's, as chrome.cookies.getAll gives it, for the ordinary ones: the same, elsewhere. */
export function cookieToCopy(cookie) {
  const { name, value, path, secure, httpOnly, sameSite } = cookie;
  const host = cookie.domain.replace(/^\./, "");
  const out = { url: `http${secure ? "s" : ""}://${host}${path}`, name, value, path, secure, httpOnly, sameSite };
  if (!cookie.hostOnly) out.domain = host;
  if (!cookie.session && cookie.expirationDate) out.expirationDate = cookie.expirationDate;
  return out;
}

/** Said wherever a sign-in needs the private window (private_window.js) and Chrome has not been told to allow it. */
export const INCOGNITO_OFF =
  "“Allow in Incognito” is off for the agent-auth extension, and only the user can turn it on, once, on this computer: chrome://extensions, Details under agent-auth. " +
  "It must stay off for the extension an AI agent drives this Chrome with (Claude), or the agent could read the password there.";

/**
 * Whether the extension's files on this computer are of another version than
 * the running ones. Both are what the updater wrote; "" is a copy that nobody
 * keeps up to date, and says nothing.
 */
export const needsReload = (running, onDisk) =>
  typeof running === "string" && typeof onDisk === "string" && running !== "" && onDisk !== "" && running !== onDisk;

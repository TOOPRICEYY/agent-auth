import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { Releaser } from "../approvals/decide";
import { phoneCode } from "../approvals/phoneCode";
import { verifyObject } from "../crypto/p256";
import { fillKeyInfo, fillOtpInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import type { ApprovalRequest, FillDecision, FillRequest, LinkScope, ReleasedKey, SignedFillRequest, Verdict } from "../protocol/types";
import { askMakesSense, newScreen, ownCodeFits, waitsElsewhere } from "./ask";

/**
 * Filling a login into the person's own Chrome. Twin of
 * agent_auth/approvals/fill.py, which explains the design.
 *
 * The rule this file enforces: item keys are sealed only to a Chrome
 * extension this phone pinned by scanning its code. What the computer says
 * the extension's key is counts for nothing until the camera has seen it.
 */

/** What the extension's options page shows as a QR code. */
export interface BrowserCard {
  name: string;
  enc_public_key: string;
  /** Shared secret for the MAC that lets the extension tell this phone wrote the answer. */
  pin: string;
}

const PREFIX = "agentauth://browser#";

export function browserCardUri(card: BrowserCard): string {
  const body = { v: 1, name: card.name, enc_public_key: card.enc_public_key, pin: card.pin };
  return PREFIX + b64uEncode(utf8(JSON.stringify(body)));
}

/** Whether a scanned code is the Chrome extension's, before trying to read it. */
export function isBrowserCard(uri: string): boolean {
  return uri.startsWith(PREFIX);
}

export function parseBrowserCard(uri: string): BrowserCard {
  if (!uri.startsWith(PREFIX)) throw new Error("That is not the agent-auth code from Chrome's extension.");
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(b64uDecode(uri.slice(PREFIX.length)))) as Record<string, unknown>;
  } catch {
    throw new Error("The code could not be read. Try again.");
  }
  if (body.v !== 1) throw new Error("That code is from a newer version. Update the app.");
  const { name, enc_public_key, pin } = body;
  if (typeof name !== "string" || typeof enc_public_key !== "string" || typeof pin !== "string") {
    throw new Error("The code is incomplete.");
  }
  if (b64uDecode(enc_public_key).length !== 65 || b64uDecode(pin).length !== 32) throw new Error("The code is damaged.");
  return { name: name.slice(0, 64), enc_public_key, pin };
}

export type FillProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version" | "malformed";

const FILLABLE = new Set(["password", "totp", "otp"]);

export function checkFill(
  signed: SignedFillRequest,
  broker: { id: string; publicKey: string },
  nowS: number,
): FillProblem | null {
  const request = signed.request;
  if (request.v !== 1 || request.kind !== "browser_fill") return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  if (!/^\d{4}$/.test(request.browser.code) || request.methods.length === 0) return "malformed";
  if (request.methods.some((m) => !FILLABLE.has(m))) return "malformed";
  if (!wordsMakeSense(request)) return "malformed";
  if (!sendsMakesSense(request) || !linkMakesSense(request) || !textMakesSense(request) || !askMakesSense(request) || !ownBrowserMakesSense(request)) return "malformed";
  return null;
}

/** Whatever the screens and the list draw as text is text: anything else would take the whole screen down. */
export const wordsMakeSense = (request: { origin: unknown; account: unknown; reason?: unknown; tab_title?: unknown }): boolean =>
  [request.origin, request.account, request.reason ?? "", request.tab_title ?? ""].every((v) => typeof v === "string");

/**
 * A login saved for one address, asked for by a page on another. The computer
 * may only ask for that by naming both and saying how they are linked, and a
 * link for codes never carries a password.
 */
function linkMakesSense(request: FillRequest): boolean {
  const { login_origin, link, code_origins = [] } = request;
  if (!Array.isArray(code_origins) || code_origins.some((o) => typeof o !== "string")) return false;
  if (login_origin === undefined) return link === undefined;
  if (typeof login_origin !== "string" || !login_origin || login_origin === request.origin) return false;
  if (link === "code") return !request.methods.includes("password");
  return link === "ask" || link === "all";
}

/**
 * A page in agent-auth's own browser. The key to seal to is then one the
 * computer made for this question and signed for, which is all a phone can
 * know of it. That will do for what is typed for one page, as it does for a
 * texted code, and for nothing that is stored.
 */
function ownBrowserMakesSense(request: FillRequest): boolean {
  if (request.own_browser === undefined) return true;
  return (
    request.own_browser === true && request.ask !== undefined && request.keys.length === 0 && !request.codes?.length &&
    request.methods.length === 1 && request.methods[0] === "otp"
  );
}

/** Another address the page's form sends to: only for what the agent asked to have filled in. */
function sendsMakesSense({ sends_to, origin, ask, asked_by }: FillRequest): boolean {
  if (sends_to === undefined) return true;
  return typeof sends_to === "string" && /^https?:\/\/[^\s/]{1,260}$/.test(sends_to) && sends_to !== origin && ask === undefined && asked_by === "agent";
}

/** Texting a code: only for a code alone that the agent asked for, and either still to be asked of the site or done. */
function textMakesSense(request: FillRequest): boolean {
  const { can_text, text_offer, texted } = request;
  if (can_text === undefined && text_offer === undefined && texted === undefined) return true;
  if (!askedByAgent(request) || request.methods.length !== 1 || request.methods[0] !== "otp") return false;
  if (texted !== undefined) return texted === true && can_text === undefined && text_offer === undefined;
  if (can_text !== true) return false;
  if (text_offer === undefined) return true;
  const { button, says } = text_offer ?? {};
  return typeof button === "string" && button.trim() !== "" && button.length <= 80 && typeof says === "string" && says.length <= 500;
}

/** Whether `next` is for the texted code that `asked` led to, where the computer signs in in its own browser: that is asked for by an ordinary request. */
export const asksForTextedCode = (asked: FillRequest, next: ApprovalRequest): boolean =>
  next.wants_otp &&
  next.broker_id === asked.broker_id &&
  next.origin === asked.origin &&
  next.account === asked.account &&
  next.created_at >= asked.created_at;

/** How far an approval may link the two addresses. A password in the request needs the wider link. */
export function linkChoices(request: FillRequest): LinkScope[] {
  if (request.link !== "ask") return [];
  return request.methods.includes("password") ? ["all"] : ["code", "all"];
}

/** True when nobody at the browser asked: the agent did. Anything but "agent" is a person. */
export const askedByAgent = (request: FillRequest): boolean => request.asked_by === "agent";

/** For the screen: what will be put into Chrome, in words. */
export function fillWhat(request: FillRequest, fromThisPhone = false): string {
  const parts: string[] = [];
  if (request.methods.includes("password")) parts.push("your username and password");
  if (request.methods.includes("totp")) parts.push("an authenticator code");
  if (request.methods.includes("otp")) parts.push(fromThisPhone ? "one authenticator code from this phone" : "the code you type below");
  return parts.join(" and ");
}

export class FillMismatch extends Error {
  constructor() {
    super("The Chrome you scanned is not the one asking. Nothing was shared. Deny this request.");
  }
}

export const browserMatches = (request: FillRequest, card: BrowserCard): boolean =>
  card.enc_public_key === request.browser.enc_public_key;

/** What `browser_mac` covers: the whole decision except the MAC itself. */
export function macInput(decision: Omit<FillDecision, "browser_mac"> | FillDecision): Uint8Array {
  const { browser_mac: _, ...body } = decision as FillDecision;
  return canonicalBytes({ purpose: "agent-auth/fill-mac/v1", decision: body });
}

/** What every answer to a fill request holds, before its MAC. */
const answerTo = (request: FillRequest, deviceId: string, verdict: Verdict, nowS: number) => ({
  v: 1 as const,
  kind: "browser_fill" as const,
  request_id: request.id,
  request_hash: sha256B64u(canonicalBytes(request)),
  verdict,
  device_id: deviceId,
  decided_at: nowS,
  ...(newScreen(request) ? { screen: 2 as const } : {}),
});

function withMac(body: Omit<FillDecision, "browser_mac">, pinned: BrowserCard | undefined): FillDecision {
  return { ...body, browser_mac: pinned ? b64uEncode(hmac(sha256, b64uDecode(pinned.pin), macInput(body))) : "" };
}

/** "Text me instead": nothing is shared, so it is a deny that says what to do next. */
export function buildTextInstead(request: FillRequest, deviceId: string, nowS: number): FillDecision {
  if (!request.can_text) throw new Error("This site did not offer to text a code.");
  return withMac({ ...answerTo(request, deviceId, "deny", nowS), keys: [], otp: null, asked_by: "agent", instead: "text" }, undefined);
}

/** One of the ways the page offers. Nothing is shared: Chrome presses it, and what the page shows next is a new request. */
export function buildPick(request: FillRequest, deviceId: string, nowS: number, picked: string, pinned?: BrowserCard): FillDecision {
  if (!request.ask?.choices?.some((c) => c.id === picked)) throw new Error("The page did not offer that.");
  return withMac(
    { ...answerTo(request, deviceId, "deny", nowS), keys: [], otp: null, ...(askedByAgent(request) ? { asked_by: "agent" as const } : {}), instead: "pick", picked },
    pinned,
  );
}

export function buildFillDecision(
  request: FillRequest,
  deviceId: string,
  verdict: Verdict,
  nowS: number,
  /** The extension, as pinned by this phone's camera. Required to approve. */
  pinned?: BrowserCard,
  releaser?: Releaser,
  /** Typed by the owner. Left out, a phone that holds the login's seed works the code out. */
  otp?: string,
  /** With a deny of an agent's request: tell the broker the agent may not ask on this site again. */
  neverForAgent = false,
  /** With an approval of a request to link two addresses: how far. */
  link?: LinkScope,
  /** Typed into the boxes in `ask`. Left out, there are none or this phone works out the code. */
  typed?: { id: string; value: string }[],
): FillDecision {
  const approve = verdict === "approve";
  if (approve && request.text_offer && !request.ask) throw new Error("There is nothing to fill in yet.");
  const keys: ReleasedKey[] = [];
  let sealedOtp = null;
  let answers: FillDecision["answers"];
  if (approve) {
    if (!releaser || (!pinned && !request.own_browser)) throw new Error("Scan the code in Chrome's agent-auth extension first.");
    if (request.own_browser && !ownBrowserMakesSense(request)) throw new Error("This request asks for more than its page may have. Deny it.");
    if (!request.own_browser && pinned && !browserMatches(request, pinned)) throw new FillMismatch();
    const recipient = request.own_browser || !pinned ? request.browser.enc_public_key : pinned.enc_public_key;
    // Done in another app: this only says "go on", so no key goes along and no addresses get linked.
    const elsewhere = waitsElsewhere(request);
    const choices = elsewhere ? [] : linkChoices(request);
    if (choices.length > 0 && (!link || !choices.includes(link))) throw new Error("Choose what the two addresses share first.");
    const inputs = request.ask?.inputs ?? [];
    const own = ownCodeFits(request, deviceId);
    if (request.ask && inputs.length === 0 && request.ask.choices?.length) throw new Error("Choose one of the ways first.");
    if (inputs.length > 0 && !(own && !typed) && !inputs.every((i) => typed?.some((t) => t.id === i.id && t.value !== ""))) {
      throw new Error("Fill in every box first.");
    }
    const wantsCode = request.wants_otp && (!request.ask || (own && !typed));
    const code = wantsCode ? otp?.trim() || (own ? phoneCode(request, deviceId, releaser, nowS) : "") : "";
    if (wantsCode && !code) throw new Error("Type the code first.");
    for (const k of elsewhere ? [] : request.keys.filter((k) => k.device_id === deviceId)) {
      // Opened under the site and account on screen, as for any sign-in, so
      // a request that shows one site cannot carry another site's key. When
      // the login is saved for another address, that one is on screen too.
      const key = releaser.open({ epk: k.epk, ct: k.ct }, vaultKeyInfo(request.login_origin ?? request.origin, request.account, k.item));
      try {
        // Sealed to the pinned key, not the one in the request. They are equal
        // (checked above); using the pin makes that structural.
        keys.push({ item: k.item, ...seal(recipient, key, fillKeyInfo(request.id, k.item), releaser.random) });
      } finally {
        key.fill(0);
      }
    }
    const sealed = (value: string) => seal(recipient, utf8(value), fillOtpInfo(request.id), releaser.random);
    if (code) sealedOtp = sealed(code);
    if (typed && inputs.length > 0) {
      answers = inputs.map((i) => ({ id: i.id, box: sealed(typed.find((t) => t.id === i.id)!.value) }));
    }
  }
  return withMac(
    {
      ...answerTo(request, deviceId, verdict, nowS),
      keys,
      otp: sealedOtp,
      // Only for a request the agent started, so answers to everything else
      // are byte for byte what they were before the agent could ask.
      ...(askedByAgent(request) ? { asked_by: "agent" as const, never_for_agent: !approve && neverForAgent } : {}),
      ...(approve && request.login_origin !== undefined ? { login_origin: request.login_origin } : {}),
      ...(approve && request.sends_to !== undefined ? { sends_to: request.sends_to } : {}),
      ...(approve && request.link === "ask" && !waitsElsewhere(request) ? { link } : {}),
      ...(answers ? { answers } : {}),
    },
    request.own_browser ? undefined : pinned,
  );
}

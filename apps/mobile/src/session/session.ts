import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { Releaser } from "../approvals/decide";
import { verifyObject } from "../crypto/p256";
import { replyKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { type BrowserCard, FillMismatch, wordsMakeSense } from "../fill/fill";
import { b64uDecode, b64uEncode } from "../protocol/base64url";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import type { ReleasedKey, SessionDecision, SessionRequest, SignedSessionRequest, Verdict } from "../protocol/types";

/**
 * Signing the person's own Chrome in by session hand-over. Twin of
 * agent_auth/approvals/handover.py, which explains the design.
 *
 * One approval does two things, and this file keeps them apart:
 *
 *   - the item keys go to the broker, sealed to the request's reply key, as
 *     for any sign-in in the broker's own browser. Nothing secret is sealed
 *     to Chrome here: no password goes to that browser at all.
 *   - the extension gets this phone's word (a MAC under the secret it scanned)
 *     that the request, and so the sender key inside it, is one this phone
 *     approved for the Chrome it pinned.
 */

export type SessionProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version" | "malformed";

const SIGN_IN_WITH = new Set(["password", "totp", "passkey"]);

export function checkSession(
  signed: SignedSessionRequest,
  broker: { id: string; publicKey: string },
  nowS: number,
): SessionProblem | null {
  const request = signed.request;
  if (request.v !== 1 || request.kind !== "browser_session") return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  if (!wordsMakeSense(request)) return "malformed";
  if (!/^\d{4}$/.test(request.browser.code) || request.methods.length === 0) return "malformed";
  if (request.methods.some((m) => !SIGN_IN_WITH.has(m))) return "malformed";
  if (b64uDecode(request.reply_key).length !== 65 || b64uDecode(request.sender_key).length !== 65) return "malformed";
  return null;
}

/** For the screen: what the computer will use to sign in, in words. */
export function sessionWith(request: SessionRequest): string {
  const names: Record<string, string> = { password: "your password", totp: "an authenticator code", passkey: "your passkey" };
  const parts = request.methods.map((m) => names[m]).filter(Boolean);
  return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : (parts[0] ?? "");
}

/**
 * For the screen: how the request came about. From agent-auth's page nobody can
 * know who pressed the button, so it says that and not "the agent asked".
 */
export function sessionAskedBy(request: SessionRequest): { title: string; body: string } {
  const after = "It will be able to do there whatever you could.";
  return request.asked_on === "page"
    ? {
        title: "Asked from the agent-auth page in this Chrome.",
        body: `An agent using that Chrome, or someone sitting at it, pressed the button. Approve only if you want it signed in to this site, as this account, now. ${after.replace("It", "An agent there")}`,
      }
    : {
        title: "Requested by the agent, not by you.",
        body: `Nobody clicked in Chrome. Approve only if you want the agent signed in to this site, as this account, now. ${after}`,
      };
}

/** What `browser_mac` covers: the whole decision except the MAC itself. */
export function sessionMacInput(decision: Omit<SessionDecision, "browser_mac"> | SessionDecision): Uint8Array {
  const { browser_mac: _, ...body } = decision as SessionDecision;
  return canonicalBytes({ purpose: "agent-auth/session-mac/v1", decision: body });
}

export function buildSessionDecision(
  request: SessionRequest,
  deviceId: string,
  verdict: Verdict,
  nowS: number,
  /** The extension, as pinned by this phone's camera. Required to approve. */
  pinned?: BrowserCard,
  releaser?: Releaser,
  /** With a deny: the agent may not ask on this site again. */
  neverForAgent = false,
): SessionDecision {
  const approve = verdict === "approve";
  const keys: ReleasedKey[] = [];
  if (approve) {
    if (!pinned || !releaser) throw new Error("Scan the code in Chrome's agent-auth extension first.");
    // The session will be sealed to the key in the request. Approve only if
    // that is the Chrome this camera has seen; otherwise the session of your
    // account would go to whatever on the computer named a key of its own.
    if (pinned.enc_public_key !== request.browser.enc_public_key) throw new FillMismatch();
    for (const k of request.keys.filter((k) => k.device_id === deviceId)) {
      const key = releaser.open({ epk: k.epk, ct: k.ct }, vaultKeyInfo(request.origin, request.account, k.item));
      try {
        keys.push({ item: k.item, ...seal(request.reply_key, key, replyKeyInfo(request.id, k.item), releaser.random) });
      } finally {
        key.fill(0);
      }
    }
  }
  const body: Omit<SessionDecision, "browser_mac"> = {
    v: 1,
    kind: "browser_session",
    request_id: request.id,
    request_hash: sha256B64u(canonicalBytes(request)),
    verdict,
    device_id: deviceId,
    decided_at: nowS,
    keys,
    never_for_agent: !approve && neverForAgent && request.asked_by === "agent",
  };
  const mac = pinned ? b64uEncode(hmac(sha256, b64uDecode(pinned.pin), sessionMacInput(body))) : "";
  return { ...body, browser_mac: mac };
}

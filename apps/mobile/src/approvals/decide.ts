import { wordsMakeSense } from "../fill/fill";
import { verifyObject } from "../crypto/p256";
import { type Random, type SealedBox, openBox, otpInfo, replyKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import { utf8 } from "../protocol/base64url";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import { hasPhoneCode, phoneCode } from "./phoneCode";
import type {
  ApprovalRequest,
  Decision,
  GrantScope,
  ReleasedKey,
  SignedDecision,
  SignedRequest,
  Verdict,
  WebAuthnResult,
} from "../protocol/types";

/** Why a request is refused before the user ever sees it. */
export type RequestProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version" | "malformed";

/**
 * Check a request came from the paired computer and is still live.
 *
 * The relay is not trusted, so this runs on every request before anything is
 * rendered. A request that fails is dropped, not shown with a warning: showing
 * it would let whoever forged it put words on the approval screen.
 */
export function checkRequest(
  signed: SignedRequest,
  broker: { id: string; publicKey: string },
  nowS: number,
): RequestProblem | null {
  const request = signed.request;
  // A sign-in request has no `kind`. Anything that does is another message
  // type and must not be shown on the sign-in screen, however validly signed.
  if (request.v !== 1 || "kind" in request) return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  if (!wordsMakeSense(request)) return "malformed";
  return null;
}

export interface Choice {
  verdict: Verdict;
  scope?: GrantScope;
  ttlS?: number;
  /** Typed by the owner. Left out, a phone that holds the login's seed works the code out. */
  otp?: string;
}

/** What approving needs from the unlocked device key. Absent for a deny. */
export interface Releaser {
  /** Open a box sealed to this phone's encryption key. */
  open(box: SealedBox, info: Uint8Array): Uint8Array;
  random: Random;
}

/**
 * Move each vault key this phone holds from "sealed to me" to "sealed to this
 * one request".
 *
 * The context for opening is built from the origin and account in the request,
 * which are the ones on screen. A broker that shows one site while attaching
 * another site's key gets nothing: the box was sealed under the other site's
 * context and does not open here.
 */
export function releaseKeys(request: ApprovalRequest, deviceId: string, releaser: Releaser): ReleasedKey[] {
  if (!request.reply_key) throw new Error("This request cannot receive keys. Update agent-auth on the computer.");
  return request.keys
    .filter((k) => k.device_id === deviceId)
    .map((k) => {
      const key = releaser.open({ epk: k.epk, ct: k.ct }, vaultKeyInfo(request.origin, request.account, k.item));
      try {
        return { item: k.item, ...seal(request.reply_key, key, replyKeyInfo(request.id, k.item), releaser.random) };
      } finally {
        key.fill(0);
      }
    });
}

/**
 * True when the login needs saved secrets and this phone cannot unlock all of
 * them: it was paired after they were saved, or it is not confirmed yet.
 */
export function lacksKeys(request: Pick<ApprovalRequest, "keys">, deviceId: string): boolean {
  const mine = new Set(request.keys.filter((k) => k.device_id === deviceId).map((k) => k.item));
  return request.keys.some((k) => !mine.has(k.item));
}

export function buildDecision(
  request: ApprovalRequest,
  deviceId: string,
  choice: Choice,
  nowS: number,
  releaser?: Releaser,
  webauthn?: WebAuthnResult,
): Decision {
  const approve = choice.verdict === "approve";
  if (approve && request.webauthn && !webauthn) throw new Error("approving this request needs the passkey result");
  const timed = approve && choice.scope === "timed";
  const computes = approve && !choice.otp && hasPhoneCode(request, deviceId);
  const needsSealing = approve && (request.keys.some((k) => k.device_id === deviceId) || !!choice.otp || computes);
  if (needsSealing && !releaser) throw new Error("approving this request needs the device key");
  const otp = computes && releaser ? phoneCode(request, deviceId, releaser, nowS) : choice.otp;
  const decision: Decision = {
    v: 1,
    request_id: request.id,
    // Binds the approval to these exact contents: the origin, account and
    // methods the user just read, not merely a request id.
    request_hash: sha256B64u(canonicalBytes(request)),
    verdict: choice.verdict,
    scope: timed ? "timed" : "once",
    ttl_s: timed ? Math.min(choice.ttlS ?? 0, request.max_ttl_s) : 0,
    device_id: deviceId,
    decided_at: nowS,
    keys: approve && releaser ? releaseKeys(request, deviceId, releaser) : [],
    // Sealed so the relay, which carries this decision, cannot read the code.
    otp:
      approve && otp && releaser
        ? seal(request.reply_key, utf8(otp), otpInfo(request.id), releaser.random)
        : null,
  };
  // Only present when there is one: older brokers sign and hash without it.
  if (approve && request.webauthn && webauthn) decision.webauthn = webauthn;
  return decision;
}

export async function signDecision(
  decision: Decision,
  sign: (obj: unknown) => Promise<string>,
): Promise<SignedDecision> {
  return { decision, sig: await sign(decision) };
}

/** Grant lengths to offer, longest last, never beyond what policy allows. */
export function grantChoices(maxTtlS: number): { label: string; ttlS: number }[] {
  return [
    { label: "15 minutes", ttlS: 900 },
    { label: "1 hour", ttlS: 3600 },
    { label: "8 hours", ttlS: 28800 },
  ].filter((c) => c.ttlS <= maxTtlS);
}

import { verifyObject } from "../crypto/p256";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import type { ApprovalRequest, Decision, GrantScope, SignedDecision, SignedRequest, Verdict } from "../protocol/types";

/** Why a request is refused before the user ever sees it. */
export type RequestProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version";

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
  if (request.v !== 1) return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  return null;
}

export interface Choice {
  verdict: Verdict;
  scope?: GrantScope;
  ttlS?: number;
  otp?: string;
}

export function buildDecision(request: ApprovalRequest, deviceId: string, choice: Choice, nowS: number): Decision {
  const timed = choice.verdict === "approve" && choice.scope === "timed";
  return {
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
    otp: choice.verdict === "approve" && choice.otp ? choice.otp : null,
  };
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

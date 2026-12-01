import { checkFill } from "../fill/fill";
import type { SignedFillRequest, SignedHandoffRequest, SignedRequest, SignedSessionRequest, SignedTransferRequest } from "../protocol/types";
import { checkSession } from "../session/session";
import { checkHandoff } from "../handoff/handoff";
import { checkTransfer } from "../transfer/transfer";

import { checkRequest } from "./decide";

export type Classified =
  | { kind: "approval"; signed: SignedRequest }
  | { kind: "transfer"; signed: SignedTransferRequest }
  | { kind: "fill"; signed: SignedFillRequest }
  | { kind: "session"; signed: SignedSessionRequest }
  | { kind: "handoff"; signed: SignedHandoffRequest }
  /** Expired, or meant for another phone. Nothing to show, nothing wrong. */
  | { kind: "ignore" }
  /** Failed verification. Counted, never displayed. */
  | { kind: "dropped" };

/**
 * Decide what one envelope from the relay is. The relay is untrusted, so the
 * envelope is `unknown` until a signature check has passed, and a failed
 * check never reveals any of its contents to the screens.
 */
export function classify(
  envelope: unknown,
  broker: { id: string; publicKey: string },
  deviceId: string,
  nowS: number,
): Classified {
  const request = (envelope as { request?: Record<string, unknown> } | null)?.request;
  if (typeof request !== "object" || request === null) return { kind: "dropped" };
  try {
    if (request.kind === "browser_fill") {
      const signed = envelope as SignedFillRequest;
      const problem = checkFill(signed, broker, nowS);
      if (problem === null) return { kind: "fill", signed };
      return problem === "expired" ? { kind: "ignore" } : { kind: "dropped" };
    }
    if (request.kind === "browser_session") {
      const signed = envelope as SignedSessionRequest;
      const problem = checkSession(signed, broker, nowS);
      if (problem === null) return { kind: "session", signed };
      return problem === "expired" ? { kind: "ignore" } : { kind: "dropped" };
    }
    if (request.kind === "handoff") {
      const signed = envelope as SignedHandoffRequest;
      const problem = checkHandoff(signed, broker, nowS);
      if (problem === null) return { kind: "handoff", signed };
      return problem === "expired" ? { kind: "ignore" } : { kind: "dropped" };
    }
    if ("kind" in request) {
      const signed = envelope as SignedTransferRequest;
      const problem = checkTransfer(signed, broker, deviceId, nowS);
      if (problem === null) return { kind: "transfer", signed };
      return problem === "expired" || problem === "not_for_me" ? { kind: "ignore" } : { kind: "dropped" };
    }
    const signed = envelope as SignedRequest;
    const problem = checkRequest(signed, broker, nowS);
    if (problem === null) return { kind: "approval", signed };
    return problem === "expired" ? { kind: "ignore" } : { kind: "dropped" };
  } catch {
    return { kind: "dropped" }; // e.g. contents that cannot be canonicalised
  }
}

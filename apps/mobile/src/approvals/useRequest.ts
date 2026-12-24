import { router } from "expo-router";
import { useCallback, useEffect, useRef, useState } from "react";
import { AppState } from "react-native";

import type { ApprovalRequest, FillRequest, HandoffRequest, SessionRequest, TransferRequest } from "@/protocol/types";
import { RelayRefused, RelayUnreachable, RelayUnsure } from "@/relay/client";
import { type Pairing, computerLabel, loadPairings } from "@/storage/pairingStore";

import { isCancelled } from "@/crypto/cancelled";
import { findRequest, forgetRequest, relayFor } from "./inbox";
import { HOLD_MS, noteOpened, openedByItself } from "./opening";
import { type RequestKind, routeFor } from "./routes";

/** Why a request can no longer be answered here. */
export type Gone = "expired" | "answered" | "missing" | "unsure";

interface Requests {
  approval: ApprovalRequest;
  transfer: TransferRequest;
  fill: FillRequest;
  session: SessionRequest;
  handoff: HandoffRequest;
}
type RequestOf<K extends RequestKind> = Requests[K];

export type RequestState<K extends RequestKind> =
  | { kind: "loading" }
  /** No relay that could hold this request answered. Not the same as expired. */
  | { kind: "unreachable"; computers: string[] }
  | { kind: "gone"; why: Gone }
  | { kind: "ready"; pairing: Pairing; request: RequestOf<K> };

/** Back to the list, without stacking a second copy of it on top. */
export function goHome(): void {
  if (router.canDismiss()) router.dismissTo("/");
  else router.replace("/");
}

/** What to tell the person when sending an answer failed. Never a status code. */
export function sendErrorText(e: unknown, pairing?: Pairing): string {
  if (isCancelled(e)) return "Cancelled. Nothing was sent.";
  if (e instanceof RelayUnreachable) {
    const who = pairing ? computerLabel(pairing) : "your computer";
    const outcome = e.mayHaveArrived ? "Your answer may not have arrived." : "Your answer was not sent.";
    return `${outcome} This phone could not reach ${who}. Check its connection (and Tailscale, if you use it), then try again.`;
  }
  if (e instanceof RelayRefused) {
    if (e.status === 401 || e.status === 403) return "This computer no longer accepts this phone. Pair again.";
    return "The relay would not take the answer. Try again in a moment.";
  }
  return e instanceof Error && e.message ? e.message : "Could not send your answer.";
}

const RECHECK_MS = 4000;
const CONFIRM_GONE_MS = 2500;
const REACH_AGAIN_MS = 5000;

/**
 * Everything the five request screens share: finding the request, the expiry
 * clock, noticing that it was answered somewhere else, and sending the answer
 * once.
 *
 * `follow` is for the screen a push lands on: a push carries only an id, so
 * the request may belong to another screen, and this moves there.
 */
export function useRequest<K extends RequestKind>(kind: K, id: string, follow = false) {
  const [state, setState] = useState<RequestState<K>>({ kind: "loading" });
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  // Opened without a tap: its buttons wait until it has been seen (opening.ts).
  const [held, setHeld] = useState(() => openedByItself(id));
  // A ref, not state: two taps in the same frame both see state as it was.
  const sending = useRef(false);
  // Set once an answer went out, so the checks below stop judging the request.
  const settled = useRef(false);
  const quiet = useRef(false);

  useEffect(() => {
    let alive = true;
    // Looking again by itself keeps what is on screen; the button shows that it did something.
    if (!quiet.current) setState({ kind: "loading" });
    quiet.current = false;
    (async () => {
      const lookup = await findRequest(id, await loadPairings());
      if (!alive) return;
      if (!lookup.found) {
        if (lookup.unreachable.length > 0) setState({ kind: "unreachable", computers: lookup.unreachable.map(computerLabel) });
        else setState({ kind: "gone", why: "missing" });
        return;
      }
      if (lookup.found.kind !== kind) {
        if (follow) router.replace({ pathname: routeFor(lookup.found.kind), params: { id } });
        else setState({ kind: "gone", why: "missing" });
        return;
      }
      setState({ kind: "ready", pairing: lookup.found.pairing, request: lookup.found.signed.request as unknown as RequestOf<K> });
    })().catch(() => alive && setState({ kind: "gone", why: "missing" }));
    return () => {
      alive = false;
    };
  }, [id, kind, follow, attempt]);

  // Tailscale often wakes a few seconds after the app does. Keep looking, so
  // the request comes up by itself while there is still time to answer it.
  const unreachable = state.kind === "unreachable" ? state : null;
  useEffect(() => {
    if (!unreachable) return;
    const again = () => {
      quiet.current = true;
      setAttempt((n) => n + 1);
    };
    const timer = setTimeout(again, REACH_AGAIN_MS);
    const sub = AppState.addEventListener("change", (s) => {
      if (s === "active") again();
    });
    return () => {
      clearTimeout(timer);
      sub.remove();
    };
  }, [unreachable]);

  const ready = state.kind === "ready" ? state : null;
  const shown = ready !== null;
  useEffect(() => noteOpened(id), [id]);
  useEffect(() => {
    if (!held || !shown) return;
    const timer = setTimeout(() => setHeld(false), HOLD_MS);
    return () => clearTimeout(timer);
  }, [held, shown]);
  const expiresAt = ready?.request.expires_at;
  const pairing = ready?.pairing;

  // The clock. While an answer is being sent the send decides the outcome, not the clock.
  useEffect(() => {
    if (expiresAt === undefined) return;
    const tick = () => {
      const left = expiresAt - Math.floor(Date.now() / 1000);
      setSecondsLeft(Math.max(0, left));
      if (left <= 0 && !sending.current && !settled.current) {
        forgetRequest(id);
        setState({ kind: "gone", why: "expired" });
      }
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [expiresAt, id]);

  // Answered on another device, or withdrawn: say so before Face ID is spent on it.
  useEffect(() => {
    if (!pairing) return;
    let alive = true;
    // Two in a row: a relay that has just restarted lists nothing until the computer puts the request back.
    let missing = 0;
    const check = async () => {
      if (sending.current || settled.current) return;
      try {
        const ids = await relayFor(pairing).pendingIds();
        missing = ids.includes(id) ? 0 : missing + 1;
        if (alive && !sending.current && !settled.current && missing >= 2) {
          forgetRequest(id);
          setState({ kind: "gone", why: "answered" });
        }
      } catch {
        // Unreachable right now: the send will say so if it still is.
      }
    };
    let again: ReturnType<typeof setTimeout> | undefined;
    const timer = setInterval(() => {
      void check().then(() => {
        if (alive && missing === 1) again = setTimeout(() => void check(), CONFIRM_GONE_MS);
      });
    }, RECHECK_MS);
    const sub = AppState.addEventListener("change", (s) => {
      if (s === "active") void check();
    });
    return () => {
      alive = false;
      clearInterval(timer);
      clearTimeout(again);
      sub.remove();
    };
  }, [pairing, id]);

  /**
   * Run `work` (unlock, sign, send). Only one runs at a time. Returns true if
   * it finished; the caller then shows its own "sent" screen.
   */
  const send = useCallback(
    async (work: () => Promise<void>): Promise<boolean> => {
      if (sending.current) return false;
      sending.current = true;
      setBusy(true);
      setError(null);
      try {
        await work();
        settled.current = true;
        forgetRequest(id);
        return true;
      } catch (e) {
        const refused = e instanceof RelayRefused ? e.status : 0;
        const live = expiresAt !== undefined && expiresAt > Math.floor(Date.now() / 1000);
        if (e instanceof RelayUnsure) {
          forgetRequest(id);
          setState({ kind: "gone", why: "unsure" });
        } else if (refused === 404 && live) {
          // Withdrawn, or the relay restarted and the computer is about to put
          // it back. The checks above settle which; until then it can be tried again.
          setError("Your answer was not taken: the relay does not have this request right now. If it is still open it will be back in a few seconds: try again then.");
        } else if (refused === 409 || refused === 404 || refused === 410) {
          forgetRequest(id);
          setState({ kind: "gone", why: refused === 409 ? "answered" : "expired" });
        } else {
          setError(sendErrorText(e, pairing));
        }
        return false;
      } finally {
        sending.current = false;
        setBusy(false);
      }
    },
    [id, pairing, expiresAt],
  );

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  /** Stop watching the request: the screen has moved on to something of its own (a live hand-off). */
  const settle = useCallback(() => {
    settled.current = true;
    forgetRequest(id);
  }, [id]);

  return { state, setState, secondsLeft, busy, held, error, setError, send, retry, settle };
}

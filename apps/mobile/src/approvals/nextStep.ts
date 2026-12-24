import { type SignIn, carriesOn } from "../fill/ask";
import type { FillRequest } from "../protocol/types";

import type { Found } from "./inbox";

/** What the three kinds of sign-in request share. Only a fill in Chrome and a hand-over have a `kind`. */
export type AnsweredSignIn = SignIn & { kind?: string };

/**
 * Whether `found` is what the sign-in that `asked` was part of wants next, so
 * that it can be opened without a tap. Opening shows it, and no more: every
 * step is still read and answered by itself.
 */
export function nextStepOf(asked: AnsweredSignIn, found: Found): boolean {
  const next = found.signed.request;
  if (next.id === asked.id || next.broker_id !== asked.broker_id || next.created_at < asked.created_at) return false;
  switch (found.kind) {
    case "fill": {
      const fill = found.signed.request;
      if (carriesOn(asked, fill)) return true;
      // The site turned agent-auth's own browser away, and Chrome's private window is to go on: the password is asked for anew.
      return asked.kind === "browser_session" && fill.asked_by === "agent" && sameLogin(asked, fill);
    }
    case "approval":
      // A code, where the computer signs in in its own browser.
      return found.signed.request.wants_otp && sameLogin(asked, found.signed.request);
    default:
      return false;
  }
}

const sameLogin = (a: SignIn, b: Pick<FillRequest, "origin" | "account">): boolean => a.origin === b.origin && a.account === b.account;

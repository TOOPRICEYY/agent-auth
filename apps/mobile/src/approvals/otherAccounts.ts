import { remembered } from "@/admin/hooks";
import type { AccountList, Status } from "@/admin/types";

import type { Found } from "./inbox";

/** What the three kinds of sign-in request have in common here. */
export interface Asked {
  id: string;
  origin: string;
  account: string;
  created_at: number;
  login_origin?: string;
  follows?: boolean;
  kind?: string;
  asked_by?: string;
}

/**
 * The other logins saved for this address, from what the computer last told
 * this phone. Null when it has not said, or only part of it.
 */
export function rememberedOthers(brokerId: string, asked: Asked): string[] | null {
  const whole = remembered<AccountList>(brokerId, "vault.list").find(
    ({ args, answer }) => !args.query && (answer.total === undefined || answer.accounts.length >= answer.total),
  );
  if (!whole) return null;
  const origin = asked.login_origin ?? asked.origin;
  return whole.answer.accounts.filter((a) => a.origin === origin && a.label !== asked.account).map((a) => a.label);
}

/** Whether to offer it at all: not for a code that follows a password, nor a fill the person started, and not where the computer is known to lack it. */
export function offered(brokerId: string, asked: Asked): boolean {
  if (asked.follows || (asked.kind === "browser_fill" && asked.asked_by !== "agent")) return false;
  const status = remembered<Status>(brokerId, "status.get")[0];
  if (status && !status.answer.ops.includes("requests.switch_account")) return false;
  return rememberedOthers(brokerId, asked)?.length !== 0;
}

/** Whether `found` is the request that took the place of `asked` once it was switched to `label`. */
export function asksAgain(asked: Asked, label: string, found: Found): boolean {
  if (found.kind !== "approval" && found.kind !== "fill" && found.kind !== "session") return false;
  const next = found.signed.request;
  return next.id !== asked.id && next.origin === asked.origin && next.account === label && next.created_at >= asked.created_at;
}

import { RelayRefused, RelayUnreachable, RelayUnsure } from "@/relay/client";
import type { Verdict } from "@/protocol/types";

/**
 * What became of each signed answer.
 *
 * Face ID succeeding feels like the end of it, but the answer has still to
 * reach the relay, and with Tailscale asleep that can take half a minute and
 * then fail. By then the person may have left the request, or the app. So the
 * outcome is kept here, outside any screen: the request's screen, the list,
 * and a notification all say it until it is settled.
 */
export interface Answer {
  id: string;
  /** What was answered, as the person knows it: a site, or a device's name. */
  subject: string;
  computer: string;
  /** "text": have the site text a code. "pick": press one of the ways the page offers. */
  verdict: Verdict | "text" | "pick";
  expiresAt: number;
  /** "unsent": the relay did not take it. "unsure": it may have, and its word never came back. */
  state: "sending" | "unsent" | "unsure";
}

/** Tells the person when the app cannot: it keeps working while the app is suspended. */
export interface Alarm {
  arm(answer: Answer): Promise<void>;
  /** `told`: the person is looking at the app, or there is nothing left to say. */
  disarm(answer: Answer): Promise<void>;
}

const answers = new Map<string, Answer>();
const listeners = new Set<() => void>();
let snapshot: Answer[] = [];

function changed(): void {
  snapshot = [...answers.values()];
  for (const listener of listeners) listener();
}

export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Every answer that is on its way or did not make it. The same array until something changes. */
export const outbox = (): Answer[] => snapshot;

export function dismissAnswer(id: string): void {
  if (answers.delete(id)) changed();
}

/** Whether a failed send left the relay without the answer, or only this phone without its word. */
function stateAfter(e: unknown): Answer["state"] {
  if (e instanceof RelayUnsure) return "unsure";
  if (e instanceof RelayUnreachable) return e.mayHaveArrived ? "unsure" : "unsent";
  return e instanceof RelayRefused && e.status >= 500 ? "unsure" : "unsent";
}

/** Send one signed answer and record how it went. Rejects as `send` does. */
export async function deliver(
  about: Omit<Answer, "state">,
  send: () => Promise<void>,
  alarm: Alarm,
  watching: () => boolean,
): Promise<void> {
  const answer: Answer = { ...about, state: "sending" };
  answers.set(answer.id, answer);
  changed();
  // Set before sending: once the app is suspended there is no later. Not
  // waited for, so a slow notification service does not hold up the answer.
  const armed = alarm.arm(answer).catch(() => undefined);
  const disarm = () => void armed.then(() => alarm.disarm(answer)).catch(() => undefined);
  try {
    await send();
    answers.delete(answer.id);
    changed();
    disarm();
  } catch (e) {
    answers.set(answer.id, { ...answer, state: stateAfter(e) });
    changed();
    // Someone looking at the app reads it there; anyone else gets the notification.
    if (watching()) disarm();
    throw e;
  }
}

/** One sentence for an answer that did not make it. */
export function outcomeText(answer: Answer, nowS: number): string {
  const what = { approve: "approval of", deny: "denial of", text: "request for a text from", pick: "choice for" }[answer.verdict];
  const open = answer.expiresAt > nowS;
  if (answer.state === "unsure") {
    return (
      `Your ${what} ${answer.subject} may not have reached ${answer.computer}: the connection dropped before it was confirmed.` +
      (open ? " Open it to send it again." : " Check there whether it went through.")
    );
  }
  return (
    `Your ${what} ${answer.subject} did not reach ${answer.computer}.` +
    (open ? " Open it to try again." : answer.verdict === "approve" ? " Nothing was approved from this phone." : " The request has since run out.")
  );
}

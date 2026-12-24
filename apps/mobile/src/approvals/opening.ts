import { router } from "expo-router";

import { type RequestKind, routeFor } from "./routes";

/**
 * Requests that open without a tap: the next step of a sign-in, and the only
 * one waiting when the list is on screen. Nobody chose to look at them at that
 * moment, so their buttons wait a little (useRequest), and each opens by
 * itself once: after going back it stays closed.
 */
const seen = new Set<string>();
const byItself = new Set<string>();
const asNext = new Set<string>();

/** A finger on its way down to the screen before must not land on the next one's Approve. */
export const HOLD_MS = 700;

export const wasOpened = (id: string): boolean => seen.has(id);
export const openedByItself = (id: string): boolean => byItself.has(id);
/** It follows an approval given a moment ago, and was not just the only thing waiting. */
export const openedAsNext = (id: string): boolean => asNext.has(id);
export function noteOpened(id: string): void {
  seen.add(id);
}

export function openByItself(kind: RequestKind, id: string, how: "push" | "replace"): void {
  seen.add(id);
  byItself.add(id);
  if (how === "replace") asNext.add(id); // over the screen that waits for it; the list stays underneath
  router[how]({ pathname: routeFor(kind), params: { id } });
}

// Screens in front that show every new request themselves. A banner over them would only be in the way.
let watching = 0;
export const isWatching = (): boolean => watching > 0;
export function watchHere(): () => void {
  watching += 1;
  return () => {
    watching -= 1;
  };
}

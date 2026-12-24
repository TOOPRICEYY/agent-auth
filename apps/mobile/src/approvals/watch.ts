import * as Notifications from "expo-notifications";
import { AppState } from "react-native";

import type { Pairing } from "@/storage/pairingStore";

import { changedAt } from "./inbox";

// How long the relay may hold the question until something changes. It allows 30 at most.
const HOLD_S = 25;

/**
 * Calls `changed` as soon as a computer's relay lists something else than this
 * phone last saw there: at once with a relay that holds the question open, at
 * the next look with an older one, which is asked every `everyMs`. A push says
 * it too, and is sometimes first.
 */
export function watchComputer(pairing: Pairing, changed: () => Promise<unknown>, everyMs: number): () => void {
  let alive = true;
  let wake = () => {};
  const pause = (ms: number) =>
    new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, ms);
      wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  const look = () => changed().catch(() => undefined);
  void (async () => {
    while (alive) {
      const asked = Date.now();
      const differs = AppState.currentState === "active" && (await changedAt(pairing, HOLD_S).catch(() => false));
      if (!alive) return;
      if (differs) await look();
      // Straight on after a question that was held. One answered at once is an older relay's, or one that cannot be reached.
      if (alive && Date.now() - asked < 1000) await pause(differs ? 1000 : everyMs);
    }
  })();
  // A question held since before the app was left may never be answered.
  const app = AppState.addEventListener("change", (s) => {
    if (s === "active") void look();
  });
  const push = Notifications.addNotificationReceivedListener(() => void look());
  return () => {
    alive = false;
    wake();
    app.remove();
    push.remove();
  };
}

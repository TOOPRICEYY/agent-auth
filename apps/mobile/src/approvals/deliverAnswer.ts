import * as Notifications from "expo-notifications";
import { useSyncExternalStore } from "react";
import { AppState } from "react-native";

import type { Verdict } from "@/protocol/types";
import type { RelayClient } from "@/relay/client";
import { type Pairing, computerLabel } from "@/storage/pairingStore";

import { answering, relayFor } from "./inbox";
import { type Alarm, type Answer, deliver, outbox, subscribe } from "./outbox";

// Longer than a send that is merely slow, and well inside the time a request stays open.
const ALARM_S = 15;

const alarmId = (answer: Answer) => `unsent-${answer.id}`;

/**
 * A local notification, scheduled before the answer is sent and withdrawn once
 * it arrived. iOS shows it even if this app was suspended half way through.
 * Like every notification here it names no site and offers no way to answer.
 */
const alarm: Alarm = {
  async arm(answer) {
    await Notifications.scheduleNotificationAsync({
      identifier: alarmId(answer),
      content: {
        title: "Your answer may not have arrived",
        body: "Open agent-auth to check, and to send it again.",
        sound: true,
        data: { request_id: answer.id, unsent: true },
      },
      trigger: { type: Notifications.SchedulableTriggerInputTypes.TIME_INTERVAL, seconds: ALARM_S, channelId: "approvals" },
    });
  },
  async disarm(answer) {
    await Notifications.cancelScheduledNotificationAsync(alarmId(answer));
    await Notifications.dismissNotificationAsync(alarmId(answer));
  },
};

/** Send a signed answer to the computer that asked. Every request screen answers through here. */
export function deliverAnswer(
  pairing: Pairing,
  request: { id: string; expires_at: number },
  subject: string,
  verdict: Verdict,
  signed: Parameters<RelayClient["decide"]>[1],
): Promise<void> {
  answering(request.id);
  return deliver(
    { id: request.id, subject, computer: computerLabel(pairing), verdict, expiresAt: request.expires_at },
    () => relayFor(pairing).decide(request.id, signed, request.expires_at),
    alarm,
    () => AppState.currentState === "active",
  );
}

/** Answers on their way or that did not make it, kept current. */
export const useOutbox = (): Answer[] => useSyncExternalStore(subscribe, outbox, outbox);

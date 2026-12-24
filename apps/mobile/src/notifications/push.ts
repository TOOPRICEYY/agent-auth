import * as Application from "expo-application";
import Constants from "expo-constants";
import * as Device from "expo-device";
import * as Notifications from "expo-notifications";
import { Platform } from "react-native";

import { isWatching } from "@/approvals/opening";
import { RelayUnreachable } from "@/relay/client";

/**
 * Push here is a doorbell. The payload carries a request id and nothing else;
 * the app fetches the signed request from the relay and verifies it before
 * showing anything.
 *
 * There are deliberately no Approve / Deny buttons on the notification itself.
 * A lock-screen Approve would mean approving without reading where the login
 * is going, which is the one habit this app exists to prevent.
 */

Notifications.setNotificationHandler({
  // Only asked while the app is in front, where the app itself says that an
  // answer did not arrive. iOS shows it without asking when it is not.
  handleNotification: async (notification) => {
    const show = notification.request.content.data?.unsent !== true;
    // The list brings up whatever comes, from every computer: a sound is enough there. A screen that waits for one
    // sign-in does not, and what it leaves out would go unseen.
    const banner = show && !isWatching();
    return { shouldShowBanner: banner, shouldShowList: banner, shouldPlaySound: show, shouldSetBadge: false };
  },
});

/** Where the relay should ring this phone. Tried in order; the first the relay accepts is kept. */
export interface PushTarget {
  provider: "apns" | "apns-sandbox" | "expo";
  target: string;
}

/**
 * On iPhone the first choice is Apple's own device token, which the relay
 * sends to directly (RELAY_PUSH=apns): no Expo account and nobody else in
 * between. A development build's token only works with Apple's sandbox, a
 * TestFlight or App Store build's only with production, so the app says which
 * it is. An Expo token follows as a fallback, for a relay set up that way.
 */
export async function registerForPush(): Promise<PushTarget[]> {
  if (!Device.isDevice) return []; // simulators cannot receive remote pushes

  if (Platform.OS === "android") {
    await Notifications.setNotificationChannelAsync("approvals", {
      name: "Login approvals",
      importance: Notifications.AndroidImportance.MAX,
    });
  }

  let { status } = await Notifications.getPermissionsAsync();
  if (status !== "granted") ({ status } = await Notifications.requestPermissionsAsync());
  if (status !== "granted") return [];

  const targets: PushTarget[] = [];
  if (Platform.OS === "ios") {
    try {
      const token = await Notifications.getDevicePushTokenAsync();
      const environment = await Application.getIosPushNotificationServiceEnvironmentAsync();
      if (typeof token.data === "string" && token.data) {
        targets.push({
          provider: environment === "development" ? "apns-sandbox" : "apns",
          target: token.data.toLowerCase(),
        });
      }
    } catch {
      // No token (no network yet, or the entitlement is missing); the Expo route may still work.
    }
  }
  // Expo issues a token only once app.json names an EAS project (extra.eas.projectId).
  const projectId = Constants.expoConfig?.extra?.eas?.projectId as string | undefined;
  if (projectId) {
    try {
      targets.push({ provider: "expo", target: (await Notifications.getExpoPushTokenAsync({ projectId })).data });
    } catch {
      // Expo unreachable: keep whatever else there is.
    }
  }
  return targets;
}

/**
 * Tell one relay mailbox where to ring. Returns the provider it accepted, or
 * null when it answered and took none: it will not ring this phone. Throws
 * when the relay could not be reached, which says nothing about its push.
 */
export async function setPushTarget(
  relay: { setPushTarget(provider: PushTarget["provider"], target: string): Promise<void> },
  targets: PushTarget[],
): Promise<PushTarget["provider"] | null> {
  for (const { provider, target } of targets) {
    try {
      await relay.setPushTarget(provider, target);
      return provider;
    } catch (e) {
      if (e instanceof RelayUnreachable) throw e;
      // This relay does not run that provider (or refused the token); try the next.
    }
  }
  return null;
}

/**
 * Take down notifications for requests that are answered or gone, so an old
 * one is not tapped minutes later. `askedAt` (ms) is when `open` was asked
 * for: a notification newer than that may be for a request it does not name.
 */
export async function clearAnsweredNotifications(open: Set<string>, askedAt: number): Promise<void> {
  for (const { date, request } of await Notifications.getPresentedNotificationsAsync()) {
    const { request_id: id, unsent } = request.content.data ?? {};
    // The one about an answer that did not arrive stays until that is settled.
    if (typeof id !== "string" || unsent || open.has(id)) continue;
    // iOS gives the time in seconds, Android in milliseconds.
    if ((date < 1e12 ? date * 1000 : date) >= askedAt - 5000) continue;
    await Notifications.dismissNotificationAsync(request.identifier);
  }
}

/** Request id from a tapped notification, if it was one of ours. */
export function requestIdFrom(response: Notifications.NotificationResponse): string | null {
  const id = response.notification.request.content.data?.request_id;
  return typeof id === "string" ? id : null;
}

import Constants from "expo-constants";
import * as Device from "expo-device";
import * as Notifications from "expo-notifications";
import { Platform } from "react-native";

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
  handleNotification: async () => ({
    shouldShowBanner: true,
    shouldShowList: true,
    shouldPlaySound: true,
    shouldSetBadge: false,
  }),
});

export async function registerForPush(): Promise<string | null> {
  if (!Device.isDevice) return null; // simulators cannot receive remote pushes

  if (Platform.OS === "android") {
    await Notifications.setNotificationChannelAsync("approvals", {
      name: "Login approvals",
      importance: Notifications.AndroidImportance.MAX,
    });
  }

  let { status } = await Notifications.getPermissionsAsync();
  if (status !== "granted") ({ status } = await Notifications.requestPermissionsAsync());
  if (status !== "granted") return null;

  // TODO: needs an EAS project id in app.json (extra.eas.projectId) before
  // Expo will issue a token. Until then pairing works and the inbox can be
  // refreshed by hand.
  const projectId = Constants.expoConfig?.extra?.eas?.projectId as string | undefined;
  if (!projectId) return null;
  return (await Notifications.getExpoPushTokenAsync({ projectId })).data;
}

/** Request id from a tapped notification, if it was one of ours. */
export function requestIdFrom(response: Notifications.NotificationResponse): string | null {
  const id = response.notification.request.content.data?.request_id;
  return typeof id === "string" ? id : null;
}

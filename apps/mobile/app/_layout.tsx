import { Stack, router, usePathname } from "expo-router";
import * as Notifications from "expo-notifications";
import { StatusBar } from "expo-status-bar";
import { useEffect, useRef } from "react";
import { AppState } from "react-native";

import { ImportListener } from "@/import/ImportListener";
import { requestIdFrom } from "@/notifications/push";
import { refreshPushTargets } from "@/pairing/pair";
import { useTheme } from "@/ui/theme";

export default function RootLayout() {
  const theme = useTheme();
  const path = useRef("");
  path.current = usePathname();

  useEffect(() => {
    const refresh = () => void refreshPushTargets().catch(() => undefined);
    refresh();
    const sub = AppState.addEventListener("change", (s) => {
      if (s === "active") refresh();
    });
    return () => sub.remove();
  }, []);

  useEffect(() => {
    // Tapping the push opens that request's screen. That screen finds out
    // which kind of request it is and moves on if it belongs to another.
    const opened = new Set<string>();
    const open = (response: Notifications.NotificationResponse | null) => {
      if (!response || response.actionIdentifier !== Notifications.DEFAULT_ACTION_IDENTIFIER) return;
      const id = requestIdFrom(response);
      // By notification, not by request: one request can ring twice, the
      // second time because its answer did not arrive.
      const { identifier, content } = response.notification.request;
      const once = `${identifier} ${content.data?.unsent ? response.notification.date : ""}`;
      if (!id || opened.has(once)) return;
      opened.add(once);
      if (path.current.endsWith(`/${id}`)) return; // already in front
      router.push({ pathname: "/approval/[id]", params: { id } });
    };
    // The tap that started the app arrives before this listener exists; it is kept as the "last response".
    try {
      open(Notifications.getLastNotificationResponse());
      Notifications.clearLastNotificationResponse();
    } catch {
      // Not available on this platform.
    }
    const sub = Notifications.addNotificationResponseReceivedListener(open);
    return () => sub.remove();
  }, []);

  return (
    <>
      <StatusBar style="auto" />
      <ImportListener />
      <Stack
        screenOptions={{
          headerStyle: { backgroundColor: theme.bg },
          headerTintColor: theme.text,
          contentStyle: { backgroundColor: theme.bg },
        }}
      >
        <Stack.Screen name="index" options={{ title: "agent-auth" }} />
        <Stack.Screen name="pair" options={{ title: "Pair a computer", presentation: "modal" }} />
        <Stack.Screen name="approval/[id]" options={{ title: "Request" }} />
        <Stack.Screen name="transfer/[id]" options={{ title: "Confirm a device" }} />
        <Stack.Screen name="handoff/[id]" options={{ title: "Sign in by hand" }} />
        <Stack.Screen name="fill/[id]" options={{ title: "Fill in Chrome" }} />
        <Stack.Screen name="session/[id]" options={{ title: "Sign in Chrome" }} />
        <Stack.Screen name="import" options={{ title: "Import logins" }} />
        <Stack.Screen name="codes" options={{ title: "Authenticator codes" }} />
        <Stack.Screen name="settings" options={{ title: "Settings" }} />
        <Stack.Screen name="computer/[brokerId]/index" options={{ title: "Computer" }} />
        <Stack.Screen name="computer/[brokerId]/history" options={{ title: "History" }} />
        <Stack.Screen name="computer/[brokerId]/accounts" options={{ title: "Accounts" }} />
        <Stack.Screen name="computer/[brokerId]/sites" options={{ title: "Sites" }} />
        <Stack.Screen name="computer/[brokerId]/sessions" options={{ title: "Agent sessions" }} />
        <Stack.Screen name="computer/[brokerId]/devices" options={{ title: "Devices" }} />
        <Stack.Screen name="computer/[brokerId]/security" options={{ title: "Security" }} />
        <Stack.Screen name="computer/[brokerId]/updates" options={{ title: "Updates" }} />
      </Stack>
    </>
  );
}

import { Stack, router } from "expo-router";
import * as Notifications from "expo-notifications";
import { StatusBar } from "expo-status-bar";
import { useEffect } from "react";

import { requestIdFrom } from "@/notifications/push";
import { refreshPushTargets } from "@/pairing/pair";
import { useTheme } from "@/ui/theme";

export default function RootLayout() {
  const theme = useTheme();

  useEffect(() => {
    refreshPushTargets().catch(() => undefined);
  }, []);

  useEffect(() => {
    // Tapping the push opens that request's screen.
    const sub = Notifications.addNotificationResponseReceivedListener((response) => {
      const id = requestIdFrom(response);
      if (id) router.push({ pathname: "/approval/[id]", params: { id } });
    });
    return () => sub.remove();
  }, []);

  return (
    <>
      <StatusBar style="auto" />
      <Stack
        screenOptions={{
          headerStyle: { backgroundColor: theme.bg },
          headerTintColor: theme.text,
          contentStyle: { backgroundColor: theme.bg },
        }}
      >
        <Stack.Screen name="index" options={{ title: "Approvals" }} />
        <Stack.Screen name="pair" options={{ title: "Pair a computer", presentation: "modal" }} />
        <Stack.Screen name="approval/[id]" options={{ title: "Sign-in request" }} />
        <Stack.Screen name="transfer/[id]" options={{ title: "Add a phone" }} />
        <Stack.Screen name="fill/[id]" options={{ title: "Fill in Chrome" }} />
        <Stack.Screen name="session/[id]" options={{ title: "Sign in Chrome" }} />
        <Stack.Screen name="settings" options={{ title: "Settings" }} />
        <Stack.Screen name="computer/[brokerId]/index" options={{ title: "Computer" }} />
        <Stack.Screen name="computer/[brokerId]/history" options={{ title: "History" }} />
        <Stack.Screen name="computer/[brokerId]/accounts" options={{ title: "Accounts" }} />
        <Stack.Screen name="computer/[brokerId]/sites" options={{ title: "Sites" }} />
        <Stack.Screen name="computer/[brokerId]/sessions" options={{ title: "Agent sessions" }} />
        <Stack.Screen name="computer/[brokerId]/devices" options={{ title: "Devices" }} />
        <Stack.Screen name="computer/[brokerId]/security" options={{ title: "Security" }} />
      </Stack>
    </>
  );
}

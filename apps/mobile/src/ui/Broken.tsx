import { type ErrorBoundaryProps, router } from "expo-router";
import { Text } from "react-native";

import { ActionButton, Centered, rs } from "./request";
import { useTheme } from "./theme";

/** In place of a screen that could not be drawn. Without it the whole app goes blank. */
export function ErrorBoundary({ retry }: ErrorBoundaryProps) {
  const theme = useTheme();
  return (
    <Centered>
      <Text style={[rs.title, { color: theme.text }]}>This could not be shown</Text>
      <Text style={[rs.body, { color: theme.muted }]}>
        Nothing was approved or sent. A request that stays unanswered runs out by itself.
      </Text>
      <ActionButton color={theme.accent} label="Try again" onPress={() => void retry()} />
      <ActionButton color={theme.accent} outline label="Back to requests" onPress={() => router.replace("/")} />
    </Centered>
  );
}

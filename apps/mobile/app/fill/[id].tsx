import { useLocalSearchParams } from "expo-router";

import { BrowserRequestScreen } from "@/approvals/BrowserRequestScreen";

export { ErrorBoundary } from "@/ui/Broken";

export default function Screen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  // A follow-up request replaces this one in place, and must start with an empty screen.
  return <BrowserRequestScreen key={id} mode="fill" id={id} />;
}

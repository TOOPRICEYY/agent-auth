import { useLocalSearchParams } from "expo-router";

import { BrowserRequestScreen } from "@/approvals/BrowserRequestScreen";

export { ErrorBoundary } from "@/ui/Broken";

export default function Screen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  return <BrowserRequestScreen key={id} mode="session" id={id} />;
}

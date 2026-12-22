import { useLocalSearchParams } from "expo-router";

import { BrowserRequestScreen } from "@/approvals/BrowserRequestScreen";

export default function Screen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  return <BrowserRequestScreen key={id} mode="session" id={id} />;
}

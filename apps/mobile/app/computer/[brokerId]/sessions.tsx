import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
import type { AgentSession, GrantRow } from "@/admin/types";
import { Banner, Button, Heading, LinkText, Row, duration, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

export default function Sessions() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const sessions = useRead<{ sessions: AgentSession[] }>(client, "sessions.list");
  const grants = useRead<{ grants: GrantRow[] }>(client, "grants.list");
  const [error, setError] = useState<string | null>(null);

  async function act(prompt: string, op: string, args: Record<string, unknown> = {}) {
    try {
      await client!.write(prompt, op, args);
      setError(null);
      await Promise.all([sessions.reload(), grants.reload()]);
    } catch (e) {
      setError(explain(e));
    }
  }

  const reload = () => {
    void sessions.reload();
    void grants.reload();
  };

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={sessions.loading} onRefresh={reload} />}>
      <Banner text={sessions.error ?? grants.error ?? error} />
      <Heading>Agent browser sessions</Heading>
      {sessions.data?.sessions.length === 0 ? <Text style={{ color: theme.muted }}>None.</Text> : null}
      {(sessions.data?.sessions ?? []).map((s) => (
        <Row
          key={s.name}
          title={s.name}
          detail={`${s.url || "no page yet"}${s.open ? " · open now" : ""}${s.signing_in ? " · waiting for a sign-in" : ""}`}
          right={
            <LinkText
              danger
              onPress={() =>
                Alert.alert(`Sign out “${s.name}”?`, "Closes its browser and deletes its saved sign-ins on the computer.", [
                  { text: "Cancel", style: "cancel" },
                  { text: "Sign out", style: "destructive", onPress: () => void act(`Sign out ${s.name}`, "sessions.revoke", { name: s.name }) },
                ])
              }
            >
              Sign out
            </LinkText>
          }
        />
      ))}

      <Heading>Standing approvals</Heading>
      {grants.data?.grants.length === 0 ? <Text style={{ color: theme.muted }}>None. Every sign-in asks this phone.</Text> : null}
      {(grants.data?.grants ?? []).map((g, i) => (
        <Row key={`${g.origin}-${g.account}-${i}`} title={`${g.origin} · ${g.account}`} detail={`${g.methods.join(", ")} · ${duration(g.seconds_left)} left`} />
      ))}
      {grants.data?.grants.length ? (
        <Button danger label="End all standing approvals" onPress={() => void act("End all standing approvals", "grants.revoke_all")} />
      ) : null}
    </ScrollView>
  );
}

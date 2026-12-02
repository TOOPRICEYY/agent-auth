import { useLocalSearchParams } from "expo-router";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { useComputer, useRead, useWrite } from "@/admin/hooks";
import type { AgentSession, GrantRow } from "@/admin/types";
import { Banner, Button, Heading, LinkText, Row, duration, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

export default function Sessions() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const sessions = useRead<{ sessions: AgentSession[] }>(client, "sessions.list");
  const grants = useRead<{ grants: GrantRow[] }>(client, "grants.list");
  const write = useWrite(client);

  async function act(prompt: string, op: string, args: Record<string, unknown>, done: string) {
    if (await write.run(prompt, op, args, { done })) await Promise.all([sessions.reload(), grants.reload()]);
  }

  const reload = () => {
    void sessions.reload();
    void grants.reload();
  };

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={sessions.loading && sessions.data !== undefined} onRefresh={reload} />}>
      <Banner text={sessions.error ?? grants.error ?? write.error} />
      <Banner text={write.done} tone="ok" />
      <Heading>Where the agent is signed in</Heading>
      {sessions.data?.sessions.length === 0 ? <Text style={{ color: theme.muted }}>None.</Text> : null}
      {(sessions.data?.sessions ?? []).map((s) => (
        <Row
          key={s.name}
          title={s.name}
          detail={`${s.url || "no page yet"}${s.open ? " · open now" : ""}${s.signing_in ? " · waiting for a sign-in" : ""}`}
          right={
            <LinkText
              danger
              disabled={write.busy}
              onPress={() =>
                Alert.alert(`Sign out “${s.name}”?`, "Closes its browser and deletes its saved sign-ins on the computer.", [
                  { text: "Cancel", style: "cancel" },
                  { text: "Sign out", style: "destructive", onPress: () => void act(`Sign out ${s.name}`, "sessions.revoke", { name: s.name }, `Signed out “${s.name}”.`) },
                ])
              }
            >
              Sign out
            </LinkText>
          }
        />
      ))}

      <Heading>Timed approvals</Heading>
      {grants.data?.grants.length === 0 ? <Text style={{ color: theme.muted }}>None. Every sign-in asks you.</Text> : null}
      {(grants.data?.grants ?? []).map((g, i) => (
        <Row
          key={`${g.origin}-${g.account}-${i}`}
          title={`${g.origin.replace(/^https:\/\//, "")} · ${g.account}`}
          detail={`${g.methods.join(", ")} · ${duration(g.seconds_left)} left`}
          right={
            <LinkText
              danger
              disabled={write.busy}
              onPress={() => void act(`End the approval for ${g.account} on ${g.origin}`, "grants.revoke", { origin: g.origin, account: g.account }, "Ended. The next sign-in there asks you.")}
            >
              End
            </LinkText>
          }
        />
      ))}
      {(grants.data?.grants.length ?? 0) > 1 ? (
        <Button
          danger
          label="End all timed approvals…"
          busy={write.busy}
          onPress={() =>
            Alert.alert("End all timed approvals?", "Every sign-in will ask you again.", [
              { text: "Cancel", style: "cancel" },
              { text: "End all", style: "destructive", onPress: () => void act("End all timed approvals", "grants.revoke_all", {}, "Ended. Every sign-in asks you again.") },
            ])
          }
        />
      ) : null}
    </ScrollView>
  );
}

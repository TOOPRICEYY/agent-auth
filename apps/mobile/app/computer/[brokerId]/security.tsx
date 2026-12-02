import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { OWNER_ONLY, explain, mayLoosen, useComputer, useRead, useWrite } from "@/admin/hooks";
import type { Status } from "@/admin/types";
import { Banner, Button, Heading, Row, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const CHOICES = [1, 8, 24, 72];

interface Verify {
  intact: boolean;
  good_entries: number;
  total: number;
  head: string;
}

export default function Security() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const status = useRead<Status>(client, "status.get");
  const [verify, setVerify] = useState<Verify | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const write = useWrite(client);
  const owner = mayLoosen(client) && status.data?.you_are_owner !== false;
  const lockout = status.data?.lockout;

  async function act(prompt: string, op: string, args: Record<string, unknown>, done: string) {
    if (await write.run(prompt, op, args, { done })) await status.reload();
  }

  function lock() {
    Alert.alert("Lock agent-auth on this computer?", "Every sign-in is refused and every timed approval ends. The first approver paired with this computer can unlock early.", [
      { text: "Cancel", style: "cancel" },
      ...CHOICES.map((h) => ({
        text: h < 24 ? `${h} hour${h === 1 ? "" : "s"}` : `${h / 24} day${h === 24 ? "" : "s"}`,
        style: "destructive" as const,
        onPress: () => void act(`Lock agent-auth for ${h} h`, "security.lockout", { hours: h }, "Locked. Every sign-in is refused until the lock ends."),
      })),
    ]);
  }

  async function check() {
    setChecking(true);
    try {
      setVerify(await client!.read<Verify>("audit.verify"));
      setError(null);
    } catch (e) {
      setError(explain(e));
    } finally {
      setChecking(false);
    }
  }

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={status.loading && status.data !== undefined} onRefresh={status.reload} />}>
      <Banner text={status.error ?? write.error ?? error} />
      <Banner text={write.done} tone="ok" />
      <Heading>Lock</Heading>
      {lockout?.locked ? (
        <>
          <Row title="Locked" detail={`Until ${new Date(lockout.until * 1000).toLocaleString()}`} />
          {owner ? (
            <Button label="Unlock now" busy={write.busy} onPress={() => void act("Unlock agent-auth", "security.unlock", {}, "Unlocked. Sign-ins ask as usual again.")} />
          ) : (
            <Text style={{ color: theme.muted }}>{OWNER_ONLY} It can unlock early; otherwise the lock ends by itself.</Text>
          )}
        </>
      ) : (
        <>
          <Text style={{ color: theme.muted }}>Not locked. Sign-ins ask this phone as usual.</Text>
          <Button danger filled label="Lock everything…" busy={write.busy} onPress={lock} />
        </>
      )}

      <Heading>Audit log</Heading>
      <Text style={{ color: theme.muted }}>
        Each entry holds the hash of the one before it, so an edit or a deletion breaks the chain from that point on.
      </Text>
      <Button label="Verify the chain" busy={checking} onPress={() => void check()} />
      {verify ? (
        <Banner
          tone={verify.intact ? "ok" : "warn"}
          text={
            verify.intact
              ? `Intact: all ${verify.total} entries chain correctly. Latest entry ${verify.head.slice(0, 16)}…`
              : `Broken after entry ${verify.good_entries} of ${verify.total}. Something edited or removed the log there.`
          }
        />
      ) : null}

      <Heading>Keys</Heading>
      <Text style={{ color: theme.muted }}>
        Key rotation is not built yet. Until it is: to retire this phone's keys, pair a new phone, give it the vault keys
        (Settings › Show this phone's code), then unpair this one in Devices.
      </Text>
    </ScrollView>
  );
}

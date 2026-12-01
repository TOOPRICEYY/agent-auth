import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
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
  const lockout = status.data?.lockout;

  async function act(prompt: string, op: string, args: Record<string, unknown> = {}) {
    try {
      await client!.write(prompt, op, args);
      setError(null);
      await status.reload();
    } catch (e) {
      setError(explain(e));
    }
  }

  function lock() {
    Alert.alert("Lock agent-auth on this computer?", "Every sign-in is refused and every standing approval ends. A lock can be lifted early from here.", [
      { text: "Cancel", style: "cancel" },
      ...CHOICES.map((h) => ({
        text: h < 24 ? `${h} hour${h === 1 ? "" : "s"}` : `${h / 24} day${h === 24 ? "" : "s"}`,
        style: "destructive" as const,
        onPress: () => void act(`Lock for ${h} h`, "security.lockout", { hours: h }),
      })),
    ]);
  }

  async function check() {
    try {
      setVerify(await client!.read<Verify>("audit.verify"));
      setError(null);
    } catch (e) {
      setError(explain(e));
    }
  }

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={status.loading} onRefresh={status.reload} />}>
      <Banner text={status.error ?? error} />
      <Heading>Lockout</Heading>
      {lockout?.locked ? (
        <>
          <Row title="Locked" detail={`Until ${new Date(lockout.until * 1000).toLocaleString()}`} />
          <Button label="Lift the lock now" onPress={() => void act("Lift the lock", "security.unlock")} />
        </>
      ) : (
        <>
          <Text style={{ color: theme.muted }}>Not locked. Sign-ins ask this phone as usual.</Text>
          <Button danger filled label="Lock everything…" onPress={lock} />
        </>
      )}

      <Heading>Audit log</Heading>
      <Text style={{ color: theme.muted }}>
        Each entry holds the hash of the one before it, so an edit or a deletion breaks the chain from that point on.
      </Text>
      <Button label="Verify the chain" onPress={() => void check()} />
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

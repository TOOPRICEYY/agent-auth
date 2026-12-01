import { router, useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { AdminClient } from "@/admin/client";
import { explain, useComputer, useRead } from "@/admin/hooks";
import { removePairing } from "@/storage/pairingStore";
import type { DeviceRow } from "@/admin/types";
import { Banner, Heading, LinkText, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

export default function Devices() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const list = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  const [error, setError] = useState<string | null>(null);

  async function act(prompt: string, op: string, args: Record<string, unknown>) {
    try {
      await client!.write(prompt, op, args);
      setError(null);
      if (op === "devices.unpair" && args.device_id === list.data?.devices.find((d) => d.is_you)?.device_id) {
        // This phone just removed itself: forget the computer here too.
        AdminClient.forget(brokerId);
        await removePairing(brokerId);
        router.replace("/");
        return;
      }
      await list.reload();
    } catch (e) {
      setError(explain(e));
    }
  }

  function rename(d: DeviceRow) {
    Alert.prompt("Rename", `A new name for ${d.name}`, (name) => {
      if (name?.trim()) void act(`Rename ${d.name}`, "devices.rename", { device_id: d.device_id, name: name.trim() });
    }, "plain-text", d.name);
  }

  function unpair(d: DeviceRow) {
    Alert.alert(
      `Unpair ${d.name}?`,
      d.is_you
        ? "This phone will stop being able to approve for this computer."
        : "It will stop being able to approve, and any approvals it gave end now.",
      [
        { text: "Cancel", style: "cancel" },
        { text: "Unpair", style: "destructive", onPress: () => void act(`Unpair ${d.name}`, "devices.unpair", { device_id: d.device_id }) },
      ],
    );
  }

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={list.loading} onRefresh={list.reload} />}>
      <Banner text={list.error ?? error} />
      <Heading>Approvers</Heading>
      {(list.data?.devices ?? []).map((d) => (
        <Row
          key={d.device_id}
          title={`${d.name}${d.is_you ? " (this phone)" : ""}`}
          detail={`${d.pending ? "WAITING TO BE CONFIRMED · " : ""}${d.kind === "mac" ? "Mac" : "Phone"} · paired ${ago(d.paired_at)}${d.same_computer ? " · on the same computer" : ""}${d.holds_vault_keys ? "" : " · cannot unlock saved logins"}`}
          right={
            <>
              <LinkText onPress={() => rename(d)}>Rename</LinkText>
              <LinkText danger onPress={() => unpair(d)}>
                Unpair
              </LinkText>
            </>
          }
        />
      ))}
      <Text style={{ color: theme.muted }}>
        A device waiting to be confirmed approves nothing. Confirm it by scanning its code on a phone that already
        approves (Settings › Show this phone's code on the new device); unpair it if you don't recognise it. Each change asks for Face ID and is signed by this phone; the computer checks the signature before doing it. The
        last device that can unlock saved logins cannot be unpaired.
      </Text>
      <Heading>Browsers</Heading>
      <Text style={{ color: theme.muted }}>
        Linked Chrome extensions show here once this computer's agent-auth includes them. To link one, use Settings › Link a
        browser.
      </Text>
    </ScrollView>
  );
}

import { router, useFocusEffect, useLocalSearchParams } from "expo-router";
import { useCallback, useState } from "react";
import { Alert, RefreshControl, ScrollView, Text, View } from "react-native";

import { AdminClient } from "@/admin/client";
import { forgetAnswers, mayLoosen, useComputer, useRead, useWrite } from "@/admin/hooks";
import type { DeviceRow } from "@/admin/types";
import { fetchInbox } from "@/approvals/inbox";
import { goHome } from "@/approvals/useRequest";
import { type PinnedBrowser, loadBrowsers } from "@/storage/browserStore";
import { loadPairings, removePairing } from "@/storage/pairingStore";
import { Banner, Button, Field, Heading, LinkText, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

/** The request to scan a new device's code, once it reaches this phone. Null if it has not in 8 seconds. */
async function transferFor(brokerId: string, deviceId: string): Promise<string | null> {
  const pairings = (await loadPairings()).filter((p) => p.brokerId === brokerId);
  for (let i = 0; i < 8; i++) {
    const { transfers } = await fetchInbox(pairings);
    const found = transfers.find((t) => t.signed.request.new_device.device_id === deviceId);
    if (found) return found.signed.request.id;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return null;
}

export default function Devices() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const list = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  const write = useWrite(client);
  const owner = mayLoosen(client);
  const [open, setOpen] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [waitingFor, setWaitingFor] = useState<string | null>(null);
  const [browsers, setBrowsers] = useState<PinnedBrowser[] | null>(null);
  // Read on every visit: "Link a browser…" below comes back here.
  useFocusEffect(
    useCallback(() => {
      void loadBrowsers().then(setBrowsers, () => setBrowsers([]));
    }, []),
  );

  const me = list.data?.devices.find((d) => d.is_you);

  async function rename(d: DeviceRow) {
    const next = name.trim();
    if (!next || next === d.name) return;
    if (await write.run(`Rename ${d.name} to ${next}`, "devices.rename", { device_id: d.device_id, name: next }, { done: `Renamed to ${next}.` })) {
      await list.reload();
    }
  }

  function unpair(d: DeviceRow) {
    Alert.alert(
      `Unpair ${d.name}?`,
      d.is_you
        ? "This phone will stop being able to approve for this computer."
        : "It will stop being able to approve, and any approvals it gave end now.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Unpair",
          style: "destructive",
          onPress: async () => {
            const out = await write.run(`Unpair ${d.name}`, "devices.unpair", { device_id: d.device_id }, { done: `Unpaired ${d.name}.` });
            if (!out) return;
            if (d.is_you) {
              // This phone just removed itself: forget the computer here too.
              AdminClient.forget(brokerId);
              forgetAnswers(brokerId);
              await removePairing(brokerId);
              goHome();
              return;
            }
            setOpen(null);
            await list.reload();
          },
        },
      ],
    );
  }

  /** Start confirming a device that is waiting. The request to scan its code then shows on the home screen. */
  async function confirm(d: DeviceRow) {
    const out = await write.run(`Confirm ${d.name} as an approver`, "devices.grant_keys", { device_id: d.device_id, via: me?.device_id });
    if (!out) return;
    // The computer sends the request that carries the keys a moment later. Go straight to it.
    setWaitingFor(d.name);
    const id = await transferFor(brokerId, d.device_id);
    setWaitingFor(null);
    if (id) return router.push({ pathname: "/transfer/[id]", params: { id } });
    Alert.alert(
      "Now scan its code",
      `A request to confirm ${d.name} will appear on this phone's home screen in a moment. Open it and scan the code shown on ${d.name} (Settings on a phone, “This Mac” in the Mac app).`,
      [{ text: "Go to requests", onPress: () => router.dismissTo("/") }, { text: "Stay here", style: "cancel" }],
    );
  }

  return (
    <ScrollView
      contentContainerStyle={styles.screen}
      keyboardShouldPersistTaps="handled"
      refreshControl={<RefreshControl refreshing={list.loading && list.data !== undefined} onRefresh={list.reload} />}
    >
      <Banner text={list.error ?? write.error} />
      <Banner text={write.done} tone="ok" />
      <Heading>Phones and Macs that approve</Heading>
      {list.data === undefined && !list.error ? <Text style={{ color: theme.muted }}>Asking the computer…</Text> : null}
      {(list.data?.devices ?? []).map((d) => (
        <View key={d.device_id}>
          <Row
            title={`${d.name}${d.is_you ? " (this phone)" : ""}`}
            detail={[
              d.pending ? "Waiting to be confirmed: approves nothing yet" : d.is_owner ? "First approver: may loosen rules" : "Can approve",
              d.kind === "mac" ? "Mac" : "Phone",
              `paired ${ago(d.paired_at)}`,
              d.same_computer ? "on the same computer" : "",
              d.holds_vault_keys || d.pending ? "" : "cannot unlock saved logins",
            ]
              .filter(Boolean)
              .join(" · ")}
            onPress={() => {
              setOpen(open === d.device_id ? null : d.device_id);
              setName(d.name);
            }}
          />
          {open === d.device_id ? (
            <View style={{ paddingLeft: 12, paddingBottom: 8, gap: 6 }}>
              {d.pending ? (
                owner ? (
                  <>
                    <Text style={{ color: theme.muted }}>
                      Confirm it only if it is yours and in front of you. You will scan its code with this phone.
                    </Text>
                    <Button filled label={`Confirm ${d.name}…`} busy={write.busy || waitingFor !== null} onPress={() => void confirm(d)} />
                  </>
                ) : (
                  <Text style={{ color: theme.muted }}>Only the first approver paired with this computer can confirm it.</Text>
                )
              ) : null}
              <Field value={name} onChangeText={setName} placeholder="Name" autoCapitalize="words" />
              <LinkText disabled={write.busy || !name.trim() || name.trim() === d.name} onPress={() => void rename(d)}>
                Save the new name
              </LinkText>
              {d.is_you || owner ? (
                <LinkText danger disabled={write.busy} onPress={() => unpair(d)}>
                  {d.pending ? "Remove it…" : "Unpair…"}
                </LinkText>
              ) : (
                <Text style={{ color: theme.muted }}>Only the first approver paired with this computer can remove another.</Text>
              )}
            </View>
          ) : null}
        </View>
      ))}
      <Text style={{ color: theme.muted }}>
        Each change asks for Face ID and is signed by this phone; the computer checks the signature before doing it. The
        last device that can unlock saved logins cannot be unpaired.
      </Text>

      <Heading>Browsers linked to this phone</Heading>
      {browsers?.length === 0 ? <Text style={{ color: theme.muted }}>None yet.</Text> : null}
      {(browsers ?? []).map((b) => (
        <Row key={b.enc_public_key} title={b.name} detail={`linked ${ago(b.pinnedAt)}`} />
      ))}
      <LinkText onPress={() => router.push({ pathname: "/pair", params: { mode: "browser" } })}>Link a browser…</LinkText>
    </ScrollView>
  );
}

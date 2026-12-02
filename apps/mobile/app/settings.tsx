import { Link, router, useFocusEffect } from "expo-router";
import { useCallback, useState } from "react";
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";

import { type PinnedBrowser, forgetBrowser, loadBrowsers } from "@/storage/browserStore";
import { AdminClient } from "@/admin/client";
import { explain, forgetAnswers } from "@/admin/hooks";
import { goHome } from "@/approvals/useRequest";
import type { StoredPasskey } from "@/passkeys/ceremony";
import { forgetPasskey, listPasskeys } from "@/passkeys/enclave";
import { deviceCard, destroyIdentity, loadIdentity } from "@/storage/identity";
import { type Pairing, clearPairings, computerLabel, loadPairings, removePairing } from "@/storage/pairingStore";
import { deviceCardUri } from "@/transfer/transfer";
import { QrCode } from "@/ui/QrCode";
import { useTheme } from "@/ui/theme";

export default function SettingsScreen() {
  const theme = useTheme();
  const [pairings, setPairings] = useState<Pairing[] | undefined>(undefined);
  const [browsers, setBrowsers] = useState<PinnedBrowser[]>([]);
  const [working, setWorking] = useState<string | null>(null);
  const [me, setMe] = useState<{ name: string; deviceId: string; code: string } | null>(null);
  const [showCode, setShowCode] = useState(false);
  const [passkeys, setPasskeys] = useState<StoredPasskey[]>([]);

  const load = useCallback(async () => {
    const [paired, linked, keys, identity] = await Promise.all([loadPairings(), loadBrowsers(), listPasskeys(), loadIdentity()]);
    setPairings(paired);
    setBrowsers(linked);
    setPasskeys(keys);
    setMe(
      identity
        ? { name: identity.name, deviceId: identity.deviceId, code: deviceCardUri(await deviceCard(identity)) }
        : null,
    );
  }, []);

  useFocusEffect(
    useCallback(() => {
      void load();
    }, [load]),
  );

  async function forgetHere(pairing: Pairing) {
    AdminClient.forget(pairing.brokerId);
    forgetAnswers(pairing.brokerId);
    await removePairing(pairing.brokerId);
    await load();
  }

  /** Unpair on the computer first, so it stops trusting this phone, then forget it here. */
  async function unpairBoth(pairing: Pairing) {
    const name = computerLabel(pairing);
    setWorking(pairing.brokerId);
    try {
      await new AdminClient(pairing).write(`Unpair this phone from ${name}`, "devices.unpair", { device_id: pairing.deviceId });
      await forgetHere(pairing);
    } catch (e) {
      Alert.alert(
        `${name} was not told`,
        `${explain(e)}\n\nYou can remove it from this phone anyway. It will then still list this phone as an approver until you remove it there (Devices in the Mac app, or “agent-auth devices --remove” on the computer).`,
        [
          { text: "Keep it", style: "cancel" },
          { text: "Remove from this phone only", style: "destructive", onPress: () => void forgetHere(pairing) },
        ],
      );
    } finally {
      setWorking(null);
    }
  }

  function unpair(pairing: Pairing) {
    Alert.alert(
      `Unpair ${computerLabel(pairing)}?`,
      "This phone will stop receiving its requests, and the computer will stop accepting this phone's approvals.",
      [
        { text: "Cancel", style: "cancel" },
        { text: "Unpair", style: "destructive", onPress: () => void unpairBoth(pairing) },
      ],
    );
  }

  function unlink(browser: PinnedBrowser) {
    Alert.alert(
      `Unlink “${browser.name}”?`,
      "This phone will stop releasing logins to it. To link it again, scan its code.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Unlink",
          style: "destructive",
          onPress: async () => {
            await forgetBrowser(browser.enc_public_key);
            await load();
          },
        },
      ],
    );
  }

  function forget(passkey: StoredPasskey) {
    Alert.alert(
      "Delete this passkey?",
      `The agent will no longer be able to sign in to ${passkey.rpId} with it. Also remove it from the site's own passkey list.`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: async () => {
            await forgetPasskey(passkey.credentialId);
            await load();
          },
        },
      ],
    );
  }

  async function erase() {
    for (const p of await listPasskeys()) await forgetPasskey(p.credentialId).catch(() => {});
    for (const b of await loadBrowsers()) await forgetBrowser(b.enc_public_key).catch(() => {});
    for (const p of await loadPairings()) {
      AdminClient.forget(p.brokerId);
      forgetAnswers(p.brokerId);
    }
    await clearPairings();
    await destroyIdentity();
    goHome();
  }

  function reset() {
    Alert.alert(
      "Erase this phone's keys?",
      "Saved logins that only this phone can unlock, and the agent passkeys held here, will be lost for good. If you have another phone, add it as an approver first.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Erase…",
          style: "destructive",
          onPress: () =>
            // Asked twice: nothing brings these keys back.
            Alert.alert("Erase for good?", "This cannot be undone. Your computers will keep listing this phone until you remove it there.", [
              { text: "Cancel", style: "cancel" },
              { text: "Erase everything", style: "destructive", onPress: () => void erase() },
            ]),
        },
      ],
    );
  }

  if (pairings === undefined) return <View style={styles.screen} />;

  return (
    <ScrollView contentContainerStyle={styles.screen}>
      <Text style={[styles.heading, { color: theme.muted }]}>Computers</Text>
      {pairings.length === 0 ? <Text style={{ color: theme.muted }}>None paired.</Text> : null}
      {pairings.map((p) => (
        <View key={p.brokerId} style={[styles.row, { borderColor: theme.border }]}>
          <View style={styles.grow}>
            <Link href={{ pathname: "/computer/[brokerId]", params: { brokerId: p.brokerId } }}>
              <Text style={[styles.value, { color: theme.accent }]}>{computerLabel(p)} ›</Text>
            </Link>
            <Text style={{ color: theme.muted }}>
              {p.relay.replace(/^https?:\/\//, "")} · since {new Date(p.pairedAt * 1000).toLocaleDateString()}
            </Text>
          </View>
          <Pressable accessibilityRole="button" disabled={working !== null} onPress={() => unpair(p)} hitSlop={12} style={styles.action}>
            <Text style={{ color: theme.deny }}>{working === p.brokerId ? "Unpairing…" : "Unpair"}</Text>
          </Pressable>
        </View>
      ))}
      <Link href="/pair" asChild>
        <Pressable style={StyleSheet.flatten([styles.button, { borderColor: theme.accent }])}>
          <Text style={[styles.buttonText, { color: theme.accent }]}>Pair another computer</Text>
        </Pressable>
      </Link>

      <Text style={[styles.heading, { color: theme.muted }]}>Browsers</Text>
      {browsers.length === 0 ? <Text style={{ color: theme.muted }}>None linked.</Text> : null}
      {browsers.map((b) => (
        <View key={b.enc_public_key} style={[styles.row, { borderColor: theme.border }]}>
          <View style={styles.grow}>
            <Text style={[styles.value, { color: theme.text }]}>{b.name}</Text>
            <Text style={{ color: theme.muted }}>since {new Date(b.pinnedAt * 1000).toLocaleDateString()}</Text>
          </View>
          <Pressable accessibilityRole="button" onPress={() => unlink(b)} hitSlop={12} style={styles.action}>
            <Text style={{ color: theme.deny }}>Unlink</Text>
          </Pressable>
        </View>
      ))}
      <Link href={{ pathname: "/pair", params: { mode: "browser" } }} asChild>
        <Pressable style={StyleSheet.flatten([styles.button, { borderColor: theme.accent }])}>
          <Text style={[styles.buttonText, { color: theme.accent }]}>Link a browser</Text>
        </Pressable>
      </Link>

      {passkeys.length > 0 ? (
        <>
          <Text style={[styles.heading, { color: theme.muted }]}>Agent passkeys on this phone</Text>
          {passkeys.map((p) => (
            <View key={p.credentialId} style={[styles.row, { borderColor: theme.border }]}>
              <View style={styles.grow}>
                <Text style={[styles.value, { color: theme.text }]}>{p.rpId}</Text>
                <Text style={{ color: theme.muted }}>
                  {p.account}
                  {p.userName ? ` · ${p.userName}` : ""} · made {new Date(p.createdAt * 1000).toLocaleDateString()}
                </Text>
              </View>
              <Pressable accessibilityRole="button" onPress={() => forget(p)} hitSlop={12} style={styles.action}>
                <Text style={{ color: theme.deny }}>Delete</Text>
              </Pressable>
            </View>
          ))}
          <Text style={{ color: theme.muted }}>
            Held in the Secure Enclave. They cannot be backed up or moved; erasing this phone deletes them.
          </Text>
        </>
      ) : null}

      {me ? (
        <>
          <Text style={[styles.heading, { color: theme.muted }]}>This phone</Text>
          <Text style={[styles.value, { color: theme.text }]} selectable>
            {me.name} ({me.deviceId})
          </Text>
          <Pressable onPress={() => setShowCode((v) => !v)} style={[styles.button, { borderColor: theme.accent }]}>
            <Text style={[styles.buttonText, { color: theme.accent }]}>
              {showCode ? "Hide this phone's code" : "Show this phone's code"}
            </Text>
          </Pressable>
          {showCode ? (
            <>
              <QrCode value={me.code} size={280} />
              <Text style={{ color: theme.muted }}>
                To confirm this phone as an approver, or to let it unlock logins saved before it was paired: on a
                phone that already approves, open the computer, then Devices, choose this phone and scan this code.
                It holds only public keys, so it is safe to show.
              </Text>
            </>
          ) : null}
          <Pressable onPress={reset} style={[styles.button, { borderColor: theme.deny }]}>
            <Text style={[styles.buttonText, { color: theme.deny }]}>Erase this phone's keys</Text>
          </Pressable>
        </>
      ) : null}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  screen: { padding: 20, gap: 10 },
  heading: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginTop: 12 },
  row: { flexDirection: "row", alignItems: "center", paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  grow: { flex: 1, gap: 2 },
  value: { fontSize: 16 },
  action: { minHeight: 44, justifyContent: "center" },
  button: { marginTop: 8, paddingVertical: 14, borderRadius: 12, borderWidth: 1.5, alignItems: "center" },
  buttonText: { fontSize: 16, fontWeight: "600" },
});

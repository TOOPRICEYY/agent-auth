import { Link, router, useFocusEffect } from "expo-router";
import { useCallback, useState } from "react";
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";

import { type PinnedBrowser, forgetBrowser, loadBrowsers } from "@/storage/browserStore";
import { deviceCard, destroyIdentity, loadIdentity } from "@/storage/identity";
import { type Pairing, clearPairings, loadPairings, removePairing } from "@/storage/pairingStore";
import { deviceCardUri } from "@/transfer/transfer";
import { QrCode } from "@/ui/QrCode";
import { useTheme } from "@/ui/theme";

export default function SettingsScreen() {
  const theme = useTheme();
  const [pairings, setPairings] = useState<Pairing[]>([]);
  const [browsers, setBrowsers] = useState<PinnedBrowser[]>([]);
  const [me, setMe] = useState<{ name: string; deviceId: string; code: string } | null>(null);
  const [showCode, setShowCode] = useState(false);

  const load = useCallback(async () => {
    setPairings(await loadPairings());
    setBrowsers(await loadBrowsers());
    const identity = await loadIdentity();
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

  function unpair(pairing: Pairing) {
    Alert.alert(
      "Unpair this computer?",
      "This phone will stop receiving its requests. Also run “agent-auth devices --remove” there so it stops trusting this phone.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Unpair",
          style: "destructive",
          onPress: async () => {
            await removePairing(pairing.brokerId);
            await load();
          },
        },
      ],
    );
  }

  function forget(browser: PinnedBrowser) {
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

  function reset() {
    Alert.alert(
      "Erase this phone's keys?",
      "Saved logins that only this phone can unlock will be lost for good. If you have another phone, add it as an approver first.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Erase",
          style: "destructive",
          onPress: async () => {
            await clearPairings();
            await destroyIdentity();
            router.replace("/");
          },
        },
      ],
    );
  }

  return (
    <ScrollView contentContainerStyle={styles.screen}>
      <Text style={[styles.heading, { color: theme.muted }]}>Computers</Text>
      {pairings.length === 0 ? <Text style={{ color: theme.muted }}>None paired.</Text> : null}
      {pairings.map((p) => (
        <View key={p.brokerId} style={[styles.row, { borderColor: theme.border }]}>
          <View style={styles.grow}>
            <Text style={[styles.value, { color: theme.text }]} selectable>
              {p.brokerId}
            </Text>
            <Text style={{ color: theme.muted }}>
              {p.relay} · since {new Date(p.pairedAt * 1000).toLocaleDateString()}
            </Text>
          </View>
          <Pressable onPress={() => unpair(p)} hitSlop={12}>
            <Text style={{ color: theme.deny }}>Unpair</Text>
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
          <Pressable onPress={() => forget(b)} hitSlop={12}>
            <Text style={{ color: theme.deny }}>Unlink</Text>
          </Pressable>
        </View>
      ))}
      <Link href={{ pathname: "/pair", params: { mode: "browser" } }} asChild>
        <Pressable style={StyleSheet.flatten([styles.button, { borderColor: theme.accent }])}>
          <Text style={[styles.buttonText, { color: theme.accent }]}>Link a browser</Text>
        </Pressable>
      </Link>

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
                To let this phone unlock logins saved before it was paired, scan this with a phone that already can. It
                holds only public keys, so it is safe to show.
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
  button: { marginTop: 8, paddingVertical: 14, borderRadius: 12, borderWidth: 1.5, alignItems: "center" },
  buttonText: { fontSize: 16, fontWeight: "600" },
});

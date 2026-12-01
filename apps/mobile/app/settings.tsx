import { router } from "expo-router";
import { useEffect, useState } from "react";
import { Alert, Pressable, StyleSheet, Text, View } from "react-native";

import { SoftwareDeviceKey } from "@/crypto/deviceKey";
import { type Pairing, clearPairing, loadPairing } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

export default function SettingsScreen() {
  const theme = useTheme();
  const [pairing, setPairing] = useState<Pairing | null>(null);

  useEffect(() => {
    void loadPairing().then(setPairing);
  }, []);

  function unpair() {
    Alert.alert(
      "Unpair this phone?",
      "This phone will stop receiving requests. Also run “agent-auth devices --remove” on the computer so it stops trusting this phone's key.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Unpair",
          style: "destructive",
          onPress: async () => {
            await (await SoftwareDeviceKey.load())?.destroy();
            await clearPairing();
            router.replace("/");
          },
        },
      ],
    );
  }

  const rows: [string, string][] = pairing
    ? [
        ["Computer", pairing.brokerId],
        ["This phone", `${pairing.deviceName} (${pairing.deviceId})`],
        ["Relay", pairing.relay],
        ["Paired", new Date(pairing.pairedAt * 1000).toLocaleDateString()],
      ]
    : [];

  return (
    <View style={styles.screen}>
      {rows.map(([label, value]) => (
        <View key={label} style={[styles.row, { borderColor: theme.border }]}>
          <Text style={{ color: theme.muted }}>{label}</Text>
          <Text style={[styles.value, { color: theme.text }]} selectable>
            {value}
          </Text>
        </View>
      ))}
      {pairing ? (
        <Pressable onPress={unpair} style={[styles.button, { borderColor: theme.deny }]}>
          <Text style={[styles.buttonText, { color: theme.deny }]}>Unpair</Text>
        </Pressable>
      ) : (
        <Text style={{ color: theme.muted }}>Not paired.</Text>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, padding: 20, gap: 4 },
  row: { paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth, gap: 2 },
  value: { fontSize: 16 },
  button: { marginTop: 24, paddingVertical: 14, borderRadius: 12, borderWidth: 1.5, alignItems: "center" },
  buttonText: { fontSize: 16, fontWeight: "600" },
});

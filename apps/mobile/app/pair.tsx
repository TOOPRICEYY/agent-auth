import { CameraView, useCameraPermissions } from "expo-camera";
import { Stack, router, useLocalSearchParams } from "expo-router";
import { useRef, useState } from "react";
import { ActivityIndicator, Alert, Pressable, StyleSheet, Text, View } from "react-native";

import { isBrowserCard, parseBrowserCard } from "@/fill/fill";
import { pairFromQr } from "@/pairing/pair";
import { pinBrowser } from "@/storage/browserStore";
import { useTheme } from "@/ui/theme";

export default function PairScreen() {
  const theme = useTheme();
  // One scanner for both codes: a computer's pairing code, or the code on
  // the Chrome extension's options page. Which one it was is in the code.
  const browserMode = useLocalSearchParams<{ mode?: string }>().mode === "browser";
  const [permission, requestPermission] = useCameraPermissions();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const handled = useRef(false); // the scanner fires many times per second

  async function onScan(data: string) {
    if (handled.current) return;
    handled.current = true;
    setBusy(true);
    setError(null);
    try {
      if (isBrowserCard(data)) {
        const browser = await pinBrowser(parseBrowserCard(data));
        Alert.alert(
          `Linked “${browser.name}”`,
          "Logins you approve for this browser can now be opened by it, and only by it. Nothing is sent until you approve a request.",
          [{ text: "OK", onPress: () => router.back() }],
        );
        return;
      }
      await pairFromQr(data);
      router.replace("/");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Pairing failed.");
      handled.current = false;
    } finally {
      setBusy(false);
    }
  }

  if (!permission) return <View style={styles.fill} />;

  if (!permission.granted) {
    return (
      <View style={[styles.fill, styles.centered]}>
        <Stack.Screen options={{ title: browserMode ? "Link a browser" : "Pair a computer" }} />
        <Text style={[styles.body, { color: theme.text }]}>
          The camera is used once, to scan the code on your computer.
        </Text>
        <Pressable style={[styles.button, { backgroundColor: theme.accent }]} onPress={requestPermission}>
          <Text style={styles.buttonText}>Allow camera</Text>
        </Pressable>
      </View>
    );
  }

  return (
    <View style={styles.fill}>
      <Stack.Screen options={{ title: browserMode ? "Link a browser" : "Pair a computer" }} />
      <CameraView
        style={styles.fill}
        facing="back"
        barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
        onBarcodeScanned={busy ? undefined : ({ data }) => void onScan(data)}
      />
      <View style={[styles.panel, { backgroundColor: theme.card }]}>
        {busy ? <ActivityIndicator /> : null}
        <Text style={[styles.body, { color: error ? theme.deny : theme.text }]}>
          {error ??
            (browserMode
              ? "In Chrome, open the agent-auth extension's options and point the camera at the code under “Link your phone”."
              : "Point the camera at the code shown by “agent-auth pair”, or at the code on the Chrome extension's options page.")}
        </Text>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  centered: { alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  body: { fontSize: 16, textAlign: "center" },
  button: { paddingHorizontal: 20, paddingVertical: 14, borderRadius: 12 },
  buttonText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
  panel: { padding: 20, gap: 12 },
});

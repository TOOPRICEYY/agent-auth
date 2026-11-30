import { CameraView, useCameraPermissions } from "expo-camera";
import { router } from "expo-router";
import { useRef, useState } from "react";
import { ActivityIndicator, Pressable, StyleSheet, Text, View } from "react-native";

import { pairFromQr } from "@/pairing/pair";
import { useTheme } from "@/ui/theme";

export default function PairScreen() {
  const theme = useTheme();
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
        <Text style={[styles.body, { color: theme.text }]}>
          The camera is used once, to scan the pairing code on your computer.
        </Text>
        <Pressable style={[styles.button, { backgroundColor: theme.accent }]} onPress={requestPermission}>
          <Text style={styles.buttonText}>Allow camera</Text>
        </Pressable>
      </View>
    );
  }

  return (
    <View style={styles.fill}>
      <CameraView
        style={styles.fill}
        facing="back"
        barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
        onBarcodeScanned={busy ? undefined : ({ data }) => void onScan(data)}
      />
      <View style={[styles.panel, { backgroundColor: theme.card }]}>
        {busy ? <ActivityIndicator /> : null}
        <Text style={[styles.body, { color: error ? theme.deny : theme.text }]}>
          {error ?? "Point the camera at the code shown by “agent-auth pair”."}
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

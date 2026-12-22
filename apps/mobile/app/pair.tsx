import { CameraView, useCameraPermissions } from "expo-camera";
import { Stack, router, useLocalSearchParams } from "expo-router";
import { useRef, useState } from "react";
import { ActivityIndicator, Linking, ScrollView, StyleSheet, Text, View } from "react-native";

import { goHome } from "@/approvals/useRequest";
import { isBrowserCard, parseBrowserCard } from "@/fill/fill";
import { parseOffer } from "@/pairing/offer";
import { confirmPairing, pairFromQr, setUpPush } from "@/pairing/pair";
import { RelayRefused, RelayUnreachable } from "@/relay/client";
import { pinBrowser } from "@/storage/browserStore";
import { deviceCard, ensureIdentity } from "@/storage/identity";
import { computerLabel, loadPairings } from "@/storage/pairingStore";
import { deviceCardUri } from "@/transfer/transfer";
import { QrCode } from "@/ui/QrCode";
import { Button } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

/** A failed pairing, in words the person can act on. */
function pairingProblem(e: unknown): string {
  if (e instanceof RelayUnreachable) {
    return `Can't reach the relay at ${e.host}. Check this phone's connection. If your computer uses Tailscale, this phone needs Tailscale installed and switched on too.`;
  }
  if (e instanceof RelayRefused) {
    return e.status === 401 || e.status === 403 || e.status === 404 || e.status === 410
      ? "This code is no longer valid. Run “agent-auth pair” on the computer again and scan the new code."
      : "The relay would not take the pairing. Run “agent-auth pair” on the computer again.";
  }
  if (e instanceof SyntaxError) return "That is not an agent-auth code.";
  return e instanceof Error && e.message ? e.message : "Pairing failed.";
}

type Done = { title: string; body: string; /** This phone's own code, for an approver to scan. */ code?: string };

const DEAD_CODE = "The computer did not take this code. A code works once, for five minutes, and only the newest one counts. Start pairing again there and scan the new code.";

/** What a link opened from outside would pair with, to show before anything is sent. */
function offerIn(code: string | undefined): { uri: string; host: string } | { problem: string } | null {
  if (!code) return null;
  const uri = `agentauth://pair#${code}`;
  try {
    return { uri, host: parseOffer(uri).relay.replace(/^https?:\/\//, "").replace(/\/.*$/, "") };
  } catch (e) {
    return { problem: pairingProblem(e) };
  }
}

export default function PairScreen() {
  const theme = useTheme();
  // One scanner for both codes: a computer's pairing code, or the code on
  // the Chrome extension's options page. Which one it was is in the code.
  const params = useLocalSearchParams<{ mode?: string; code?: string }>();
  const browserMode = params.mode === "browser";
  // Opened by a pairing link: the system camera reads the same code. Asked
  // about first, because a web page can open such a link too.
  const [offered, setOffered] = useState(() => (browserMode ? null : offerIn(params.code)));
  const [permission, requestPermission] = useCameraPermissions();
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState("Pairing…");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<Done | null>(null);
  const handled = useRef(false); // the scanner fires many times per second

  async function onScan(data: string) {
    if (handled.current) return;
    handled.current = true;
    setBusy(true);
    setStep("Pairing…");
    setError(null);
    try {
      if (isBrowserCard(data)) {
        const browser = await pinBrowser(parseBrowserCard(data));
        setDone({
          title: `Linked “${browser.name}”`,
          body: "Logins you approve for this browser can now be opened by it, and only by it. Nothing is sent until you approve a request.",
        });
        return;
      }
      const { pairing, replaced } = await pairFromQr(data);
      setStep("Asking the computer to confirm…");
      const standing = await confirmPairing(pairing, replaced);
      if (standing === "unknown") throw new Error(DEAD_CODE);
      const rings = await setUpPush(pairing).catch(() => false);
      const known = (await loadPairings()).find((p) => p.brokerId === pairing.brokerId) ?? pairing;
      const push = rings
        ? "Requests from it will ring this phone."
        : "Notifications are off or not set up on the relay, so its requests will only show while this app is open.";
      if (standing === "waiting") {
        setDone({
          title: "One more step",
          body:
            "This phone is paired, but cannot approve yet. On the phone or Mac that already approves for this computer: open the computer, " +
            "then Devices, choose this phone, and scan this code. It is also in Settings here.",
          code: deviceCardUri(await deviceCard(await ensureIdentity())),
        });
      } else if (standing === "approver") {
        setDone({ title: `Paired with ${computerLabel(known)}`, body: `This phone can approve its sign-ins. ${push}` });
      } else {
        setDone({
          title: "Paired",
          body: `The computer has not confirmed it yet, so check that it says it paired too. ${push} If another phone or Mac was paired with it first, this one has to be confirmed there before it can approve.`,
        });
      }
    } catch (e) {
      // The scan stays paused, so the message can be read: the camera is still
      // looking at the same code and would otherwise try it again at once.
      setError(pairingProblem(e));
    } finally {
      setBusy(false);
    }
  }

  const title = <Stack.Screen options={{ title: browserMode ? "Link a browser" : "Pair a computer" }} />;

  if (done) {
    return (
      <ScrollView contentContainerStyle={styles.centered}>
        {title}
        <Text style={[styles.heading, { color: theme.text }]}>{done.title}</Text>
        <Text style={[styles.body, { color: theme.muted }]}>{done.body}</Text>
        {done.code ? <QrCode value={done.code} size={260} /> : null}
        <View style={styles.wide}>
          <Button filled label="Done" onPress={() => (router.canGoBack() ? router.back() : goHome())} />
        </View>
      </ScrollView>
    );
  }

  if (offered) {
    const ready = "uri" in offered ? offered : null;
    return (
      <View style={[styles.fill, styles.centered]}>
        {title}
        <Text style={[styles.heading, { color: theme.text }]}>{ready ? "Pair with this computer?" : "This link cannot be used"}</Text>
        {ready ? <Text style={[styles.body, { color: theme.text }]}>{ready.host}</Text> : null}
        <Text style={[styles.body, { color: error || !ready ? theme.deny : theme.muted }]}>
          {error ?? (ready ? "Only if you just started pairing on your own computer. If a web page or a message opened this, cancel." : "problem" in offered ? offered.problem : "")}
        </Text>
        <View style={styles.wide}>
          {ready && !error ? <Button filled label="Pair" busy={busy} onPress={() => void onScan(ready.uri)} /> : null}
          <Button
            label={ready && !error ? "Cancel" : "Scan a code instead"}
            disabled={busy}
            onPress={() => {
              if (ready && !error) return router.canGoBack() ? router.back() : goHome();
              handled.current = false;
              setError(null);
              setOffered(null);
            }}
          />
        </View>
        {busy ? <Text style={[styles.body, { color: theme.muted }]}>{step}</Text> : null}
      </View>
    );
  }

  if (!permission) return <View style={styles.fill}>{title}</View>;

  if (!permission.granted) {
    const blocked = !permission.canAskAgain;
    return (
      <View style={[styles.fill, styles.centered]}>
        {title}
        <Text style={[styles.body, { color: theme.text }]}>
          {blocked
            ? "The camera is switched off for agent-auth. Turn it on in Settings to scan the code."
            : "The camera is used to scan the code on your computer, and nothing else."}
        </Text>
        <View style={styles.wide}>
          <Button filled label={blocked ? "Open Settings" : "Allow camera"} onPress={() => void (blocked ? Linking.openSettings() : requestPermission())} />
        </View>
      </View>
    );
  }

  return (
    <View style={styles.fill}>
      {title}
      <CameraView
        style={styles.fill}
        facing="back"
        barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
        onBarcodeScanned={busy || error ? undefined : ({ data }) => void onScan(data)}
      />
      <View style={[styles.panel, { backgroundColor: theme.card }]}>
        {busy ? <ActivityIndicator /> : null}
        <Text style={[styles.body, { color: error ? theme.deny : theme.text }]}>
          {error ??
            (busy
              ? step
              : browserMode
                ? "In Chrome, open the agent-auth extension's options and point the camera at the code under “Link your phone”."
                : "On your computer, run “agent-auth pair” (or start pairing in the Mac app) and point the camera at the code it shows.")}
        </Text>
        {error ? (
          <Button
            label="Scan again"
            onPress={() => {
              handled.current = false;
              setError(null);
            }}
          />
        ) : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  wide: { alignSelf: "stretch" },
  centered: { flexGrow: 1, alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  heading: { fontSize: 22, fontWeight: "600" },
  body: { fontSize: 16, textAlign: "center" },
  panel: { padding: 20, gap: 12 },
});

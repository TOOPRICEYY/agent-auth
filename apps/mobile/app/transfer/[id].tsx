import { CameraView, useCameraPermissions } from "expo-camera";
import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useRef, useState } from "react";
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";

import { fetchInbox, relayFor } from "@/approvals/inbox";
import type { TransferRequest, Verdict } from "@/protocol/types";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import {
  type DeviceCard,
  buildTransferDecision,
  cardMatches,
  parseDeviceCard,
  transferSummary,
} from "@/transfer/transfer";
import { useTheme } from "@/ui/theme";

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ready"; pairing: Pairing; request: TransferRequest }
  | { kind: "sent"; verdict: Verdict; shared: number; skipped: number };

/**
 * Add another phone as an approver.
 *
 * The order of this screen is the security of the feature: nothing can be
 * approved until this phone's camera has read the new phone's code and found
 * it to be the device the computer named. A wrong scan is a dead end, not a
 * warning with a Continue button.
 */
export default function TransferScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const [permission, requestPermission] = useCameraPermissions();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [scanning, setScanning] = useState(false);
  const [card, setCard] = useState<DeviceCard | null>(null);
  const [mismatch, setMismatch] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const handled = useRef(false);

  useEffect(() => {
    let alive = true;
    (async () => {
      const inbox = await fetchInbox(await loadPairings());
      const match = inbox.transfers.find((t) => t.signed.request.id === id);
      if (alive) setState(match ? { kind: "ready", pairing: match.pairing, request: match.signed.request } : { kind: "gone" });
    })().catch(() => alive && setState({ kind: "gone" }));
    return () => {
      alive = false;
    };
  }, [id]);

  function onScan(data: string) {
    if (handled.current || state.kind !== "ready") return;
    handled.current = true;
    setScanning(false);
    try {
      const scanned = parseDeviceCard(data);
      if (cardMatches(state.request, scanned)) setCard(scanned);
      else setMismatch(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The code could not be read.");
      handled.current = false;
    }
  }

  async function send(verdict: Verdict) {
    if (state.kind !== "ready") return;
    setBusy(true);
    setError(null);
    try {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const { request, pairing } = state;
      const now = Math.floor(Date.now() / 1000);
      const prompt = verdict === "approve" ? `Make ${request.new_device.name} an approver` : "Deny";
      const out = await identity.key.unlock(prompt, (k) => {
        const built = buildTransferDecision(request, pairing.deviceId, verdict, now, card ?? undefined, {
          open: k.open,
          random: Crypto.getRandomBytes,
        });
        return {
          ...built,
          sig: k.sign(built.decision),
          // Signed in the same unlock: one biometric covers "share the keys" and "this device is mine".
          signedEndorsement: built.endorsement ? { endorsement: built.endorsement, sig: k.sign(built.endorsement) } : undefined,
        };
      });
      await relayFor(pairing).decide(request.id, {
        decision: out.decision,
        sig: out.sig,
        ...(out.signedEndorsement ? { endorsement: out.signedEndorsement } : {}),
      });
      setState({ kind: "sent", verdict, shared: out.decision.keys.length, skipped: out.skipped });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not send your answer.");
    } finally {
      setBusy(false);
    }
  }

  if (state.kind === "loading") return <View style={styles.centered}><ActivityIndicator /></View>;
  if (state.kind === "gone") {
    return (
      <View style={styles.centered}>
        <Text style={[styles.body, { color: theme.muted }]}>This request has expired or was withdrawn.</Text>
        <Button color={theme.accent} label="Back" onPress={() => router.back()} />
      </View>
    );
  }
  if (state.kind === "sent") {
    return (
      <View style={styles.centered}>
        <Text style={[styles.title, { color: theme.text }]}>{state.verdict === "approve" ? "Shared" : "Denied"}</Text>
        {state.verdict === "approve" ? (
          <Text style={[styles.body, { color: theme.muted }]}>
            {state.shared} saved login{state.shared === 1 ? "" : "s"} can now be unlocked by the other phone.
            {state.skipped > 0 ? ` ${state.skipped} could not be opened and were left out.` : ""}
          </Text>
        ) : null}
        <Button color={theme.accent} label="Done" onPress={() => router.replace("/")} />
      </View>
    );
  }

  const { request } = state;
  const summary = transferSummary(request);

  if (scanning && permission?.granted) {
    return (
      <View style={styles.fill}>
        <CameraView
          style={styles.fill}
          facing="back"
          barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
          onBarcodeScanned={({ data }) => onScan(data)}
        />
        <View style={[styles.panel, { backgroundColor: theme.card }]}>
          <Text style={[styles.body, { color: error ? theme.deny : theme.text }]}>
            {error ?? `On ${request.new_device.name}: Settings, then show this device's code.`}
          </Text>
          <Button color={theme.accent} outline label="Cancel" onPress={() => setScanning(false)} />
        </View>
      </View>
    );
  }

  return (
    <ScrollView contentContainerStyle={styles.scroll}>
      <Text style={[styles.label, { color: theme.muted }]}>Your computer asks to add an approver</Text>
      <Text style={[styles.title, { color: theme.text }]}>{request.new_device.name}</Text>
      <Text style={[styles.small, { color: theme.muted }]}>Asked by computer {state.pairing.brokerId}</Text>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
        <Text style={[styles.body, styles.left, { color: theme.text }]}>
          It will be able to approve sign-ins, and to unlock {summary.items} saved login{summary.items === 1 ? "" : "s"} on{" "}
          {summary.sites.length} site{summary.sites.length === 1 ? "" : "s"}, the same as this phone.
        </Text>
        {summary.sites.slice(0, 8).map((site) => (
          <Text key={site} style={[styles.small, { color: theme.muted }]}>
            {site}
          </Text>
        ))}
        {summary.sites.length > 8 ? (
          <Text style={[styles.small, { color: theme.muted }]}>and {summary.sites.length - 8} more</Text>
        ) : null}
        <Text style={[styles.small, { color: theme.muted }]}>
          Only do this for a device that is yours and in front of you right now.
        </Text>
      </View>

      {mismatch ? (
        <View style={[styles.card, { backgroundColor: theme.warnBg, borderColor: theme.deny }]}>
          <Text style={[styles.body, styles.left, { color: theme.warnText }]}>
            The phone you scanned is not the one your computer asked about. Nothing was shared. This should not happen
            by accident: deny this request and check the computer.
          </Text>
        </View>
      ) : card ? (
        <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.approve }]}>
          <Text style={[styles.body, styles.left, { color: theme.text }]}>
            Scanned {card.name} ({card.kind === "mac" ? "a Mac" : "a phone"}). It matches.
          </Text>
        </View>
      ) : (
        <Button
          color={theme.accent}
          label="Scan the new device's code"
          disabled={busy}
          onPress={async () => {
            handled.current = false;
            setError(null);
            if (permission?.granted || (await requestPermission()).granted) setScanning(true);
          }}
        />
      )}

      {error ? <Text style={[styles.body, { color: theme.deny }]}>{error}</Text> : null}
      {card && !mismatch ? (
        <Button color={theme.approve} label="Make it an approver" disabled={busy} onPress={() => send("approve")} />
      ) : null}
      <Button color={theme.deny} outline label="Deny" disabled={busy} onPress={() => send("deny")} />
    </ScrollView>
  );
}

function Button(props: { color: string; label: string; onPress: () => void; outline?: boolean; disabled?: boolean }) {
  return (
    <Pressable
      disabled={props.disabled}
      onPress={props.onPress}
      style={[
        styles.button,
        props.outline ? { borderColor: props.color, borderWidth: 1.5 } : { backgroundColor: props.color },
        props.disabled ? styles.disabled : null,
      ]}
    >
      <Text style={[styles.buttonText, { color: props.outline ? props.color : "#FFFFFF" }]}>{props.label}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  scroll: { padding: 20, gap: 14 },
  centered: { flex: 1, alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  panel: { padding: 20, gap: 12 },
  title: { fontSize: 24, fontWeight: "700" },
  label: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5 },
  body: { fontSize: 16, textAlign: "center" },
  left: { textAlign: "left" },
  small: { fontSize: 13 },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 8 },
  button: { paddingVertical: 15, borderRadius: 12, alignItems: "center", alignSelf: "stretch" },
  buttonText: { fontSize: 17, fontWeight: "600" },
  disabled: { opacity: 0.4 },
});

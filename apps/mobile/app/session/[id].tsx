import { CameraView, useCameraPermissions } from "expo-camera";
import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useRef, useState } from "react";
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";

import { fetchInbox, relayFor } from "@/approvals/inbox";
import { type BrowserCard, parseBrowserCard } from "@/fill/fill";
import type { SessionRequest, Verdict } from "@/protocol/types";
import { buildSessionDecision, sessionWith } from "@/session/session";
import { findBrowser, pinBrowser } from "@/storage/browserStore";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ready"; pairing: Pairing; request: SessionRequest; pinned: BrowserCard | null }
  | { kind: "sent"; verdict: Verdict; never?: boolean };

/**
 * Sign the person's own Chrome in by session hand-over.
 *
 * Approving here lets the computer sign in to the site inside agent-auth's
 * own browser and pass the signed-in session to Chrome. No password goes to
 * Chrome. What carries the security on this screen is the same as for a fill:
 * the four digits (they are on the extension's toolbar button), and the pin
 * (only a Chrome this camera has scanned can be approved, because the session
 * is sealed to the key in the request). It is nearly always the agent asking,
 * and the screen says so first.
 */
export default function SessionScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const [permission, requestPermission] = useCameraPermissions();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [scanning, setScanning] = useState(false);
  const [mismatch, setMismatch] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(0);
  const handled = useRef(false);

  useEffect(() => {
    let alive = true;
    (async () => {
      const inbox = await fetchInbox(await loadPairings());
      const match = inbox.sessions.find((f) => f.signed.request.id === id);
      if (!match) return alive && setState({ kind: "gone" });
      const pinned = await findBrowser(match.signed.request.browser.enc_public_key);
      if (alive) setState({ kind: "ready", pairing: match.pairing, request: match.signed.request, pinned });
    })().catch(() => alive && setState({ kind: "gone" }));
    return () => {
      alive = false;
    };
  }, [id]);

  useEffect(() => {
    if (state.kind !== "ready") return;
    const tick = () => {
      const left = state.request.expires_at - Math.floor(Date.now() / 1000);
      setSecondsLeft(Math.max(0, left));
      if (left <= 0) setState({ kind: "gone" });
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [state]);

  async function onScan(data: string) {
    if (handled.current || state.kind !== "ready") return;
    handled.current = true;
    setScanning(false);
    try {
      const card = parseBrowserCard(data);
      if (card.enc_public_key !== state.request.browser.enc_public_key) {
        setMismatch(true);
        return;
      }
      setState({ ...state, pinned: await pinBrowser(card) });
    } catch (e) {
      setError(e instanceof Error ? e.message : "The code could not be read.");
      handled.current = false;
    }
  }

  async function send(verdict: Verdict, never = false) {
    if (state.kind !== "ready") return;
    setBusy(true);
    setError(null);
    try {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const { request, pairing, pinned } = state;
      const prompt = verdict === "approve" ? `Sign Chrome in to ${request.origin}` : "Deny";
      const signed = await identity.key.unlock(prompt, (k) => {
        const decision = buildSessionDecision(
          request,
          pairing.deviceId,
          verdict,
          Math.floor(Date.now() / 1000),
          pinned ?? undefined,
          { open: k.open, random: Crypto.getRandomBytes },
          never,
        );
        return { decision, sig: k.sign(decision) };
      });
      await relayFor(pairing).decide(request.id, signed);
      setState({ kind: "sent", verdict, never });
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
        <Text style={[styles.title, { color: theme.text }]}>{state.verdict === "approve" ? "Approved" : "Denied"}</Text>
        {state.verdict === "approve" ? (
          <Text style={[styles.body, { color: theme.muted }]}>
            The computer is signing in now. Chrome follows in a moment.
          </Text>
        ) : null}
        {state.never ? (
          <Text style={[styles.body, { color: theme.muted }]}>
            The agent will not be able to ask on this site again. To undo that, on the computer: agent-auth chrome agent
          </Text>
        ) : null}
        <Button color={theme.accent} label="Done" onPress={() => router.replace("/")} />
      </View>
    );
  }

  const { request, pinned } = state;

  if (scanning && permission?.granted) {
    return (
      <View style={styles.fill}>
        <CameraView
          style={styles.fill}
          facing="back"
          barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
          onBarcodeScanned={({ data }) => void onScan(data)}
        />
        <View style={[styles.panel, { backgroundColor: theme.card }]}>
          <Text style={[styles.body, { color: error ? theme.deny : theme.text }]}>
            {error ?? "In Chrome: the agent-auth extension's menu, then “Link your phone”."}
          </Text>
          <Button color={theme.accent} outline label="Cancel" onPress={() => setScanning(false)} />
        </View>
      </View>
    );
  }

  const agent = request.asked_by === "agent";

  return (
    <ScrollView contentContainerStyle={styles.scroll}>
      {agent ? (
        <View style={[styles.card, { backgroundColor: theme.warnBg, borderColor: theme.deny }]}>
          <Text style={[styles.body, styles.left, styles.bold, { color: theme.warnText }]}>
            Requested by the agent, not by you.
          </Text>
          <Text style={[styles.small, { color: theme.warnText }]}>
            Nobody clicked in Chrome. Approve only if you want the agent signed in to this site, as this account,
            now. It will be able to do there whatever you could.
          </Text>
          <Text style={[styles.label, { color: theme.warnText }]}>The agent says (unverified)</Text>
          <Text style={[styles.body, styles.left, { color: theme.warnText }]} selectable>
            {request.reason?.trim() ? `“${request.reason.trim()}”` : "It gave no reason."}
          </Text>
          {request.tab_title?.trim() ? (
            <>
              <Text style={[styles.label, { color: theme.warnText }]}>The page calls itself</Text>
              <Text style={[styles.small, { color: theme.warnText }]} numberOfLines={2}>
                {request.tab_title.trim()}
              </Text>
            </>
          ) : null}
        </View>
      ) : null}
      <Text style={[styles.label, { color: theme.muted }]}>Sign in your Chrome to</Text>
      <Text style={[styles.origin, { color: theme.text }]} selectable>
        {request.origin}
      </Text>
      <Text style={[styles.body, styles.left, { color: theme.text }]}>
        as <Text style={styles.bold}>{request.account}</Text>
      </Text>
      <Text style={[styles.small, { color: theme.muted }]}>From computer {state.pairing.brokerId}</Text>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.accent }]}>
        <Text style={[styles.label, { color: theme.muted }]}>Chrome should be showing</Text>
        <Text style={[styles.code, { color: theme.text }]}>{request.browser.code}</Text>
        <Text style={[styles.small, { color: theme.muted }]}>
          They are on the agent-auth button in Chrome's toolbar. If it shows different digits, deny.
        </Text>
      </View>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
        <Text style={[styles.label, { color: theme.muted }]}>Session hand-over</Text>
        <Text style={[styles.body, styles.left, { color: theme.text }]}>
          The computer signs in with {sessionWith(request)} inside agent-auth's own browser, then passes the
          signed-in session to Chrome. No password goes to Chrome.
        </Text>
        <Text style={[styles.small, { color: theme.muted }]}>
          The session is sealed to {pinned ? pinned.name : "the extension"} on its way, and covers this site only.
        </Text>
      </View>

      {mismatch ? (
        <View style={[styles.card, { backgroundColor: theme.warnBg, borderColor: theme.deny }]}>
          <Text style={[styles.body, styles.left, { color: theme.warnText }]}>
            The Chrome you scanned is not the one asking. Nothing was shared. This should not happen by accident:
            deny this request.
          </Text>
        </View>
      ) : !pinned ? (
        <>
          <Text style={[styles.body, styles.left, { color: theme.text }]}>
            This Chrome is not linked to this phone yet. Scan its code once to link it.
          </Text>
          <Button
            color={theme.accent}
            label="Scan Chrome's code"
            disabled={busy}
            onPress={async () => {
              handled.current = false;
              setError(null);
              if (permission?.granted || (await requestPermission()).granted) setScanning(true);
            }}
          />
        </>
      ) : null}

      {error ? <Text style={[styles.body, { color: theme.deny }]}>{error}</Text> : null}
      <Text style={[styles.small, { color: theme.muted, textAlign: "center" }]}>Expires in {secondsLeft}s</Text>

      {pinned && !mismatch ? (
        <Button color={theme.approve} label="Sign in Chrome" disabled={busy} onPress={() => send("approve")} />
      ) : null}
      <Button color={theme.deny} outline label="Deny" disabled={busy} onPress={() => send("deny")} />
      {agent ? (
        <Button
          color={theme.deny}
          outline
          label="Deny, and never let the agent ask on this site"
          disabled={busy}
          onPress={() => send("deny", true)}
        />
      ) : null}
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
  origin: { fontSize: 24, fontWeight: "700" },
  code: { fontSize: 44, fontWeight: "700", letterSpacing: 8, textAlign: "center", fontVariant: ["tabular-nums"] },
  label: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5 },
  body: { fontSize: 16, textAlign: "center" },
  left: { textAlign: "left" },
  bold: { fontWeight: "700" },
  small: { fontSize: 13 },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 8 },
  button: { paddingVertical: 15, borderRadius: 12, alignItems: "center", alignSelf: "stretch" },
  buttonText: { fontSize: 17, fontWeight: "600" },
  disabled: { opacity: 0.4 },
});

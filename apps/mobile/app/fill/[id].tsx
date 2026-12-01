import { CameraView, useCameraPermissions } from "expo-camera";
import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useRef, useState } from "react";
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";

import { fetchInbox, relayFor } from "@/approvals/inbox";
import { type BrowserCard, askedByAgent, browserMatches, buildFillDecision, fillWhat, parseBrowserCard } from "@/fill/fill";
import type { FillRequest, Verdict } from "@/protocol/types";
import { findBrowser, pinBrowser } from "@/storage/browserStore";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ready"; pairing: Pairing; request: FillRequest; pinned: BrowserCard | null }
  | { kind: "sent"; verdict: Verdict; never?: boolean };

/**
 * Fill a login into the person's own Chrome.
 *
 * Two things on this screen carry the security. The four digits: Chrome shows
 * them when you ask, and this screen shows the ones in the request, so a
 * request you did not make (from anything else on the computer) does not
 * match. And the pin: keys are sealed only to an extension this camera has
 * scanned. The first fill from a new Chrome asks for that scan; a scan that
 * does not match the request is a dead end.
 *
 * A request can also come from the agent, with nobody at the browser having
 * clicked. That is a different question ("may the agent have this typed for
 * it?") and the screen says so before anything else, in the warning colours,
 * with the agent's reason marked as the agent's own words. Deny then has a
 * second form that ends it for the site.
 */
export default function FillScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const [permission, requestPermission] = useCameraPermissions();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [scanning, setScanning] = useState(false);
  const [mismatch, setMismatch] = useState(false);
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(0);
  const handled = useRef(false);

  useEffect(() => {
    let alive = true;
    (async () => {
      const inbox = await fetchInbox(await loadPairings());
      const match = inbox.fills.find((f) => f.signed.request.id === id);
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
      if (!browserMatches(state.request, card)) {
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
      const prompt = verdict === "approve" ? `Fill ${request.origin} in Chrome` : "Deny";
      const signed = await identity.key.unlock(prompt, (k) => {
        const decision = buildFillDecision(
          request,
          pairing.deviceId,
          verdict,
          Math.floor(Date.now() / 1000),
          pinned ?? undefined,
          { open: k.open, random: Crypto.getRandomBytes },
          otp,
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
        <Text style={[styles.title, { color: theme.text }]}>{state.verdict === "approve" ? "Sent to Chrome" : "Denied"}</Text>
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

  const needsCode = request.wants_otp && !/^\d{4,10}$/.test(otp);
  const agent = askedByAgent(request);

  return (
    <ScrollView contentContainerStyle={styles.scroll}>
      {agent ? (
        <View style={[styles.card, { backgroundColor: theme.warnBg, borderColor: theme.deny }]}>
          <Text style={[styles.body, styles.left, styles.bold, { color: theme.warnText }]}>
            Requested by the agent, not by you.
          </Text>
          <Text style={[styles.small, { color: theme.warnText }]}>
            Nobody clicked in Chrome. The agent can read the page it fills, so approve only if you want it signed in
            here now.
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
      <Text style={[styles.label, { color: theme.muted }]}>{agent ? "The agent asked Chrome to fill" : "Started from the extension menu in Chrome"}</Text>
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
          {agent
            ? "They are on the agent-auth button in Chrome's toolbar. If it shows different digits, deny."
            : "If it shows different digits, or you did not just ask, deny. Something else on the computer asked."}
        </Text>
      </View>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
        <Text style={[styles.body, styles.left, { color: theme.text }]}>
          Chrome will get {fillWhat(request)} for this site, and fill it into that page only
          {agent ? ", then submit the form at once." : "."}
        </Text>
        <Text style={[styles.small, { color: theme.muted }]}>
          It is sealed to {pinned ? pinned.name : "the extension"} on its way, so the computer passing it on cannot
          read it.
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

      {request.wants_otp && pinned ? (
        <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
          <Text style={[styles.label, { color: theme.muted }]}>Code the site sent you</Text>
          <TextInput
            value={otp}
            onChangeText={(t) => setOtp(t.replace(/\D/g, ""))}
            keyboardType="number-pad"
            textContentType="oneTimeCode"
            autoComplete="sms-otp"
            maxLength={10}
            placeholder="123456"
            placeholderTextColor={theme.muted}
            style={[styles.otp, { color: theme.text, borderColor: theme.border }]}
          />
        </View>
      ) : null}

      {error ? <Text style={[styles.body, { color: theme.deny }]}>{error}</Text> : null}
      <Text style={[styles.small, { color: theme.muted, textAlign: "center" }]}>Expires in {secondsLeft}s</Text>

      {pinned && !mismatch ? (
        <Button color={theme.approve} label="Fill in Chrome" disabled={busy || needsCode} onPress={() => send("approve")} />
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
  otp: { fontSize: 28, letterSpacing: 6, borderWidth: 1, borderRadius: 10, padding: 12, textAlign: "center" },
  button: { paddingVertical: 15, borderRadius: 12, alignItems: "center", alignSelf: "stretch" },
  buttonText: { fontSize: 17, fontWeight: "600" },
  disabled: { opacity: 0.4 },
});

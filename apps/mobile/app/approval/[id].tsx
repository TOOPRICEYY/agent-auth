import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useState } from "react";
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";

import { buildDecision, grantChoices, type Choice } from "@/approvals/decide";
import { fetchInbox, relayFor } from "@/approvals/inbox";
import type { ApprovalRequest, Method } from "@/protocol/types";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { type Theme, useTheme } from "@/ui/theme";

const METHOD_TEXT: Record<Method, string> = {
  password: "type your saved password",
  totp: "enter an authenticator code",
  otp: "enter the code you were sent",
  passkey: "use the agent's passkey",
  push_2fa: "wait for you to approve the site's own prompt",
  human: "hand the window to you",
  session: "reuse a browser session you already opened",
};

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ready"; pairing: Pairing; request: ApprovalRequest }
  | { kind: "sent"; verdict: "approve" | "deny" };

export default function ApprovalScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondsLeft, setSecondsLeft] = useState(0);

  useEffect(() => {
    let alive = true;
    (async () => {
      // Re-fetched and re-verified here rather than passed in from the list,
      // so the screen can never show a request that skipped the signature check.
      const inbox = await fetchInbox(await loadPairings());
      if (!alive) return;
      // A push carries only an id, so it may be for the other kind of request.
      if (inbox.transfers.some((t) => t.signed.request.id === id)) {
        return router.replace({ pathname: "/transfer/[id]", params: { id } });
      }
      if (inbox.fills.some((f) => f.signed.request.id === id)) {
        return router.replace({ pathname: "/fill/[id]", params: { id } });
      }
      if (inbox.sessions.some((f) => f.signed.request.id === id)) {
        return router.replace({ pathname: "/session/[id]", params: { id } });
      }
      const match = inbox.requests.find((r) => r.signed.request.id === id);
      setState(match ? { kind: "ready", pairing: match.pairing, request: match.signed.request } : { kind: "gone" });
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

  async function send(choice: Choice) {
    if (state.kind !== "ready") return;
    setBusy(true);
    setError(null);
    try {
      const key = (await loadIdentity())?.key;
      if (!key) throw new Error("This phone is no longer paired.");
      const { request, pairing } = state;
      const prompt = choice.verdict === "approve" ? `Approve sign-in to ${request.origin}` : "Deny sign-in";
      // One biometric check covers both steps: releasing the vault keys this
      // login needs and signing the answer.
      const signed = await key.unlock(prompt, (k) => {
        const decision = buildDecision(request, pairing.deviceId, choice, Math.floor(Date.now() / 1000), {
          open: k.open,
          random: Crypto.getRandomBytes,
        });
        return { decision, sig: k.sign(decision) };
      });
      await relayFor(state.pairing).decide(state.request.id, signed);
      setState({ kind: "sent", verdict: choice.verdict });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not send your answer.");
    } finally {
      setBusy(false);
    }
  }

  if (state.kind === "loading") return <Centered theme={theme}><ActivityIndicator /></Centered>;
  if (state.kind === "gone") {
    return (
      <Centered theme={theme}>
        <Text style={[styles.body, { color: theme.muted }]}>This request has expired or was withdrawn.</Text>
        <Button theme={theme} color={theme.accent} label="Back" onPress={() => router.back()} />
      </Centered>
    );
  }
  if (state.kind === "sent") {
    return (
      <Centered theme={theme}>
        <Text style={[styles.title, { color: theme.text }]}>{state.verdict === "approve" ? "Approved" : "Denied"}</Text>
        {state.verdict === "deny" ? (
          <Text style={[styles.body, { color: theme.muted }]}>
            The agent cannot ask for this account again for 10 minutes.
          </Text>
        ) : null}
        <Button theme={theme} color={theme.accent} label="Done" onPress={() => router.replace("/")} />
      </Centered>
    );
  }

  const { request } = state;
  const needsCode = request.wants_otp && !/^\d{4,10}$/.test(otp);

  return (
    <ScrollView contentContainerStyle={styles.scroll}>
      <Text style={[styles.label, { color: theme.muted }]}>An agent wants to sign in to</Text>
      <Text style={[styles.origin, { color: theme.text }]} selectable>
        {request.origin}
      </Text>
      <Text style={[styles.body, styles.left, { color: theme.text }]}>
        as <Text style={styles.bold}>{request.account}</Text>
      </Text>
      <Text style={[styles.small, { color: theme.muted }]}>Asked by computer {state.pairing.brokerId}</Text>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
        <Text style={[styles.label, { color: theme.muted }]}>If you approve, it will</Text>
        {request.methods.map((m) => (
          <Text key={m} style={[styles.body, styles.left, { color: theme.text }]}>
            • {METHOD_TEXT[m] ?? m}
          </Text>
        ))}
        <Text style={[styles.small, { color: theme.muted }]}>
          The agent never sees the password, code or key. It does get the signed-in session.
        </Text>
      </View>

      <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
        <Text style={[styles.label, { color: theme.muted }]}>
          Requested by {request.agent.client} · session “{request.agent.session}”
        </Text>
        {request.reason ? (
          <>
            <Text style={[styles.body, styles.left, { color: theme.text }]}>“{request.reason}”</Text>
            <Text style={[styles.small, { color: theme.muted }]}>
              The agent wrote this. It is not verified.
            </Text>
          </>
        ) : null}
      </View>

      {request.wants_otp ? (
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

      <Button
        theme={theme}
        color={theme.approve}
        label="Approve once"
        disabled={busy || needsCode}
        onPress={() => send({ verdict: "approve", scope: "once", otp })}
      />
      {/* A code is single-use, so a timed grant makes no sense alongside one. */}
      {request.wants_otp
        ? null
        : grantChoices(request.max_ttl_s).map((c) => (
            <Button
              key={c.ttlS}
              theme={theme}
              color={theme.accent}
              outline
              label={`Approve for ${c.label}`}
              disabled={busy}
              onPress={() => send({ verdict: "approve", scope: "timed", ttlS: c.ttlS })}
            />
          ))}
      <Button theme={theme} color={theme.deny} outline label="Deny" disabled={busy} onPress={() => send({ verdict: "deny" })} />
    </ScrollView>
  );
}

function Centered({ theme, children }: { theme: Theme; children: React.ReactNode }) {
  return <View style={[styles.centered, { backgroundColor: theme.bg }]}>{children}</View>;
}

function Button(props: {
  theme: Theme;
  color: string;
  label: string;
  onPress: () => void;
  outline?: boolean;
  disabled?: boolean;
}) {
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
  scroll: { padding: 20, gap: 14 },
  centered: { flex: 1, alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  title: { fontSize: 24, fontWeight: "700" },
  label: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5 },
  origin: { fontSize: 24, fontWeight: "700" },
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

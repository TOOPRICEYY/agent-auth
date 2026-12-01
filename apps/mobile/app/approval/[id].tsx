import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useState } from "react";
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";

import { buildDecision, grantChoices, type Choice } from "@/approvals/decide";
import { fetchInbox, relayFor } from "@/approvals/inbox";
import { RelayRefused } from "@/relay/client";
import { type CeremonyPlan, type CeremonyProblem, PROBLEM_TEXT, planCeremony } from "@/passkeys/ceremony";
import { listPasskeys, perform } from "@/passkeys/enclave";
import type { ApprovalRequest, Method, WebAuthnResult } from "@/protocol/types";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { type Theme, useTheme } from "@/ui/theme";

import { available as enclaveAvailable, isCancelled } from "../../modules/enclave-passkeys";

const METHOD_TEXT: Record<Method, string> = {
  password: "type your saved password",
  totp: "enter an authenticator code",
  otp: "enter the code you were sent",
  passkey: "use the agent's passkey",
  push_2fa: "wait for you to approve the site's own prompt",
  human: "hand the window to you",
  session: "reuse a browser session you already opened",
};

/** For a passkey request in enclave mode: what this phone would do, or why it will not. */
type Ceremony = CeremonyPlan | CeremonyProblem | "no_enclave" | null;

async function planFor(request: ApprovalRequest, deviceId: string): Promise<Ceremony> {
  if (!request.webauthn) return null;
  if (request.webauthn.device_id === deviceId && !enclaveAvailable()) return "no_enclave";
  return planCeremony(request, deviceId, await listPasskeys());
}

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ready"; pairing: Pairing; request: ApprovalRequest; ceremony: Ceremony }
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
      if (inbox.handoffs.some((h) => h.signed.request.id === id)) {
        return router.replace({ pathname: "/handoff/[id]", params: { id } });
      }
      const match = inbox.requests.find((r) => r.signed.request.id === id);
      if (!match) return setState({ kind: "gone" });
      const ceremony = await planFor(match.signed.request, match.pairing.deviceId);
      if (alive) setState({ kind: "ready", pairing: match.pairing, request: match.signed.request, ceremony });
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
    let undo = async () => {};
    try {
      const key = (await loadIdentity())?.key;
      if (!key) throw new Error("This phone is no longer paired.");
      const { request, pairing } = state;
      let webauthn: WebAuthnResult | undefined;
      if (choice.verdict === "approve" && request.webauthn) {
        // Planned again from what is stored now, not from what the screen
        // computed earlier. The Enclave asks for Face ID itself.
        const plan = await planFor(request, pairing.deviceId);
        if (plan === null || typeof plan === "string") throw new Error(problemText(plan));
        ({ result: webauthn, undo } = await perform(request, plan, pairing.brokerId));
      }
      const prompt = choice.verdict === "approve" ? `Approve sign-in to ${request.origin}` : "Deny sign-in";
      // One biometric check covers both steps: releasing the vault keys this
      // login needs and signing the answer.
      const signed = await key.unlock(prompt, (k) => {
        const decision = buildDecision(
          request,
          pairing.deviceId,
          choice,
          Math.floor(Date.now() / 1000),
          { open: k.open, random: Crypto.getRandomBytes },
          webauthn,
        );
        return { decision, sig: k.sign(decision) };
      });
      const sending = undo;
      // From here a new key may already be on its way to the site. Delete it
      // only if the relay plainly refused the answer: a dropped connection
      // can come after the relay passed it on, and the site would then hold
      // a passkey whose private key no longer exists.
      undo = async () => {};
      try {
        await relayFor(state.pairing).decide(state.request.id, signed);
      } catch (e) {
        if (e instanceof RelayRefused && e.status >= 400 && e.status < 500) await sending().catch(() => {});
        throw e;
      }
      setState({ kind: "sent", verdict: choice.verdict });
    } catch (e) {
      await undo().catch(() => {});
      setError(
        isCancelled(e)
          ? "Cancelled. Nothing was signed."
          : e instanceof Error
            ? e.message
            : "Could not send your answer.",
      );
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

  const { request, ceremony } = state;
  const needsCode = request.wants_otp && !/^\d{4,10}$/.test(otp);
  // A passkey request this phone cannot carry out can only be denied.
  const blocked = ceremony !== null && typeof ceremony === "string";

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

      {request.webauthn ? (
        <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
          <Text style={[styles.label, { color: theme.muted }]}>Passkey held on this phone</Text>
          {blocked ? (
            <Text style={[styles.body, styles.left, { color: theme.deny }]}>{problemText(ceremony)}</Text>
          ) : ceremony && ceremony.op === "create" ? (
            <Text style={[styles.body, styles.left, { color: theme.text }]}>
              Create the agent&apos;s passkey for <Text style={styles.bold}>{ceremony.rpId}</Text>
              {ceremony.userName ? ` (account ${ceremony.userName})` : ""} in this iPhone&apos;s Secure Enclave. It
              can never be copied off this phone, and every sign-in with it will ask you here.
            </Text>
          ) : ceremony ? (
            <Text style={[styles.body, styles.left, { color: theme.text }]}>
              Sign in to <Text style={styles.bold}>{ceremony.rpId}</Text> with the agent&apos;s passkey from this
              iPhone&apos;s Secure Enclave. The signature works for this one sign-in only.
            </Text>
          ) : null}
        </View>
      ) : null}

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
        disabled={busy || needsCode || blocked}
        onPress={() => send({ verdict: "approve", scope: "once", otp })}
      />
      {/* A code is single-use, so a timed grant makes no sense alongside one. */}
      {request.wants_otp || request.webauthn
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

function problemText(problem: CeremonyProblem | "no_enclave" | null): string {
  if (problem === "no_enclave") return "This phone has no Secure Enclave, so it cannot hold the agent's passkey.";
  return problem ? PROBLEM_TEXT[problem] : "This passkey request cannot be carried out here.";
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

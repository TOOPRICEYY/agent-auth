import * as Crypto from "expo-crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Image,
  type LayoutChangeEvent,
  type GestureResponderEvent,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";

import { fetchInbox, relayFor } from "@/approvals/inbox";
import {
  type Frame,
  type InputEvent,
  PhoneStream,
  StreamOpening,
  buildHandoffDecision,
  shownOrigin,
  streamKeyPair,
  streamKeys,
} from "@/handoff/handoff";
import type { HandoffRequest, Verdict } from "@/protocol/types";
import { canonicalBytes, sha256B64u } from "@/protocol/canonical";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

type State =
  | { kind: "loading" }
  | { kind: "gone" }
  | { kind: "ask"; pairing: Pairing; request: HandoffRequest }
  | { kind: "live"; pairing: Pairing; request: HandoffRequest; stream: PhoneStream }
  | { kind: "ended"; why: string };

/**
 * Sign in by hand, on this phone, to a page your computer opened without a
 * window. You approve first (one biometric); then this screen shows pictures
 * of the page and sends your taps and typing back, both encrypted end to end.
 *
 * The bar above the picture shows the origin the page is at right now, from
 * the computer's browser, on every picture. Check it before typing a password.
 */
export default function HandoffScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [frame, setFrame] = useState<Frame | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const size = useRef({ width: 1, height: 1 });

  useEffect(() => {
    let alive = true;
    (async () => {
      const inbox = await fetchInbox(await loadPairings());
      const match = inbox.handoffs.find((h) => h.signed.request.id === id);
      if (alive) setState(match ? { kind: "ask", pairing: match.pairing, request: match.signed.request } : { kind: "gone" });
    })().catch(() => alive && setState({ kind: "gone" }));
    return () => {
      alive = false;
    };
  }, [id]);

  // Pictures: long-poll the newest one, open it, show it. Stops when the computer closes the stream.
  useEffect(() => {
    if (state.kind !== "live") return;
    let alive = true;
    const relay = relayFor(state.pairing);
    (async () => {
      let after = 0;
      const opening = new StreamOpening(Date.now());
      while (alive) {
        let got;
        try {
          got = await relay.streamDown(state.request.id, after);
        } catch {
          await new Promise((r) => setTimeout(r, 1000));
          continue;
        }
        const reading = opening.read(got === "ended", Date.now());
        if (reading === "not_yet") {
          await new Promise((r) => setTimeout(r, 500));
          continue;
        }
        if (reading !== "open") {
          const why = reading === "closed" ? "Your computer closed the page." : "Your computer did not start the page.";
          if (alive) setState({ kind: "ended", why });
          return;
        }
        if (got === "ended") return; // unreachable: "open" is never read from an ended poll
        if (got === null) continue;
        after = got.seq;
        try {
          const next = state.stream.open(got.data);
          if (alive) setFrame(next);
        } catch {
          // Not from your computer, or out of order: skip it.
        }
      }
    })();
    return () => {
      alive = false;
    };
  }, [state]);

  async function decide(verdict: Verdict) {
    if (state.kind !== "ask") return;
    setBusy(true);
    setError(null);
    try {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const { request, pairing } = state;
      const mine = verdict === "approve" ? streamKeyPair(Crypto.getRandomBytes) : null;
      const decision = buildHandoffDecision(request, pairing.deviceId, verdict, Math.floor(Date.now() / 1000), mine?.publicKey);
      const prompt = verdict === "approve" ? `Sign in to ${request.origin} on this phone` : "Decline";
      const sig = await identity.key.unlock(prompt, (k) => k.sign(decision));
      await relayFor(pairing).decide(request.id, { decision, sig });
      if (!mine) {
        setState({ kind: "ended", why: "Declined. Nothing was shown." });
        return;
      }
      const keys = streamKeys(mine.secret, request.stream_key, sha256B64u(canonicalBytes(request)));
      mine.secret.fill(0);
      setState({ kind: "live", pairing, request, stream: new PhoneStream(request.id, keys) });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not send your answer.");
    } finally {
      setBusy(false);
    }
  }

  async function send(event: InputEvent) {
    if (state.kind !== "live") return;
    try {
      await relayFor(state.pairing).streamUp(state.request.id, state.stream.seal(event));
      if (event.t === "done") setState({ kind: "ended", why: "Done. Tell the agent you have signed in." });
    } catch {
      setError("Could not reach your computer. Try again.");
    }
  }

  function onTap(e: GestureResponderEvent) {
    const { locationX, locationY } = e.nativeEvent;
    const x = Math.min(1, Math.max(0, locationX / size.current.width));
    const y = Math.min(1, Math.max(0, locationY / size.current.height));
    void send({ t: "tap", x, y });
  }

  if (state.kind === "loading") return <View style={styles.centered}><ActivityIndicator /></View>;
  if (state.kind === "gone" || state.kind === "ended") {
    return (
      <View style={styles.centered}>
        <Text style={[styles.body, { color: theme.muted }]}>
          {state.kind === "gone" ? "This request has expired or was withdrawn." : state.why}
        </Text>
        <Button color={theme.accent} label="Back" onPress={() => router.replace("/")} />
      </View>
    );
  }

  if (state.kind === "ask") {
    const { request } = state;
    return (
      <ScrollView contentContainerStyle={styles.scroll}>
        <Text style={[styles.label, { color: theme.muted }]}>Your computer needs you to sign in</Text>
        <Text style={[styles.title, { color: theme.text }]}>{request.origin}</Text>
        <Text style={[styles.small, { color: theme.muted }]}>
          Session “{request.session}” · asked by {request.agent.client} on computer {state.pairing.brokerId}
        </Text>
        <View style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
          <Text style={[styles.small, { color: theme.muted }]}>The agent says (its own words, not checked):</Text>
          <Text style={[styles.body, styles.left, { color: theme.text }]}>{request.reason}</Text>
        </View>
        <Text style={[styles.small, { color: theme.muted }]}>
          The page opens here, on this phone. Only this phone can see it or type into it. Check the address bar
          before you type a password.
        </Text>
        {error ? <Text style={[styles.body, { color: theme.deny }]}>{error}</Text> : null}
        <Button color={theme.approve} label="Open the page here" disabled={busy} onPress={() => decide("approve")} />
        <Button color={theme.deny} outline label="Decline" disabled={busy} onPress={() => decide("deny")} />
      </ScrollView>
    );
  }

  const origin = frame ? shownOrigin(frame.url) : state.request.origin;
  const secure = origin.startsWith("https://");
  return (
    <View style={styles.fill}>
      <View style={[styles.bar, { backgroundColor: secure ? theme.card : theme.warnBg }]}>
        <Text style={[styles.origin, { color: secure ? theme.text : theme.warnText }]} numberOfLines={1}>
          {secure ? "" : "Not secure · "}
          {origin}
        </Text>
      </View>
      <View style={styles.fill}>
        {frame ? (
          // Kept at the page's own shape, so a tap's position on the picture is its position on the page.
          <Pressable
            style={{ width: "100%", aspectRatio: frame.w > 0 && frame.h > 0 ? frame.w / frame.h : 1280 / 860 }}
            onPress={onTap}
            onLayout={(e: LayoutChangeEvent) => {
              size.current = { width: e.nativeEvent.layout.width, height: e.nativeEvent.layout.height };
            }}
          >
            <Image
              source={{ uri: `data:image/jpeg;base64,${frame.jpeg}` }}
              style={styles.fill}
              resizeMode="stretch"
              accessibilityLabel={`The page at ${origin}`}
            />
          </Pressable>
        ) : (
          <View style={styles.centered}><ActivityIndicator /></View>
        )}
      </View>
      <View style={[styles.panel, { backgroundColor: theme.card }]}>
        <View style={styles.row}>
          <TextInput
            style={[styles.input, { color: theme.text, borderColor: theme.border }]}
            value={text}
            onChangeText={setText}
            placeholder="Tap a field above, then type here"
            placeholderTextColor={theme.muted}
            autoCapitalize="none"
            autoCorrect={false}
            secureTextEntry
            textContentType="password"
            onSubmitEditing={() => {
              if (text) void send({ t: "text", s: text });
              setText("");
            }}
          />
          <Button
            color={theme.accent}
            label="Send"
            small
            onPress={() => {
              if (text) void send({ t: "text", s: text });
              setText("");
            }}
          />
        </View>
        <View style={styles.row}>
          {(["Tab", "Enter", "Backspace"] as const).map((k) => (
            <Button key={k} color={theme.accent} outline small label={k} onPress={() => send({ t: "key", k })} />
          ))}
          <Button color={theme.accent} outline small label="↑" onPress={() => send({ t: "scroll", dy: -0.5 })} />
          <Button color={theme.accent} outline small label="↓" onPress={() => send({ t: "scroll", dy: 0.5 })} />
          <Button color={theme.accent} outline small label="Back" onPress={() => send({ t: "back" })} />
        </View>
        {error ? <Text style={[styles.small, { color: theme.deny }]}>{error}</Text> : null}
        <Button color={theme.approve} label="I'm signed in" onPress={() => send({ t: "done" })} />
      </View>
    </View>
  );
}

function Button(props: {
  color: string;
  label: string;
  onPress: () => void;
  outline?: boolean;
  disabled?: boolean;
  small?: boolean;
}) {
  return (
    <Pressable
      disabled={props.disabled}
      onPress={props.onPress}
      style={[
        props.small ? styles.smallButton : styles.button,
        props.outline ? { borderColor: props.color, borderWidth: 1.5 } : { backgroundColor: props.color },
        props.disabled ? styles.disabled : null,
      ]}
    >
      <Text style={[props.small ? styles.smallText : styles.buttonText, { color: props.outline ? props.color : "#FFFFFF" }]}>
        {props.label}
      </Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  scroll: { padding: 20, gap: 14 },
  centered: { flex: 1, alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  title: { fontSize: 22, fontWeight: "700" },
  label: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5 },
  body: { fontSize: 16, textAlign: "center" },
  left: { textAlign: "left" },
  small: { fontSize: 13 },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 8 },
  bar: { paddingHorizontal: 12, paddingVertical: 8 },
  origin: { fontSize: 15, fontWeight: "600" },
  panel: { padding: 12, gap: 8 },
  row: { flexDirection: "row", gap: 6, alignItems: "center", flexWrap: "wrap" },
  input: { flex: 1, borderWidth: 1, borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, fontSize: 16 },
  button: { paddingVertical: 15, borderRadius: 12, alignItems: "center", alignSelf: "stretch" },
  buttonText: { fontSize: 17, fontWeight: "600" },
  smallButton: { paddingVertical: 8, paddingHorizontal: 10, borderRadius: 8, alignItems: "center" },
  smallText: { fontSize: 14, fontWeight: "600" },
  disabled: { opacity: 0.4 },
});

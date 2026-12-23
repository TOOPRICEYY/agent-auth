import * as Crypto from "expo-crypto";
import { useLocalSearchParams } from "expo-router";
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

import { deliverAnswer } from "@/approvals/deliverAnswer";
import { relayFor } from "@/approvals/inbox";
import { useRequest } from "@/approvals/useRequest";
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
import { type Pairing, computerLabel } from "@/storage/pairingStore";
import {
  ActionButton,
  Card,
  ErrorText,
  ExpiryLabel,
  FromComputer,
  GoneView,
  Loading,
  SendingLabel,
  SentView,
  UnreachableView,
  rs,
} from "@/ui/request";
import { useTheme } from "@/ui/theme";

interface Live {
  pairing: Pairing;
  request: HandoffRequest;
  stream: PhoneStream;
}

/**
 * Sign in by hand, on this phone, to a page your computer opened without a
 * window. You approve first (one biometric); then this screen shows pictures
 * of the page and sends your taps and typing back, both encrypted end to end.
 *
 * The bar above the picture shows the origin the page is at right now, from
 * the computer's browser, on every picture. Check it before typing a password.
 */
export { ErrorBoundary } from "@/ui/Broken";

export default function HandoffScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const { state, secondsLeft, busy, error, send: sendAnswer, retry, settle } = useRequest("handoff", id);
  const [live, setLive] = useState<Live | null>(null);
  const [ended, setEnded] = useState<{ title: string; body?: string } | null>(null);
  const [frame, setFrame] = useState<Frame | null>(null);
  const [text, setText] = useState("");
  const [streamError, setStreamError] = useState<string | null>(null);
  const size = useRef({ width: 1, height: 1 });
  // Taps and typing go out one at a time, in the order they were made: each
  // carries a counter, and the computer drops any that arrives out of order.
  const queue = useRef<Promise<void>>(Promise.resolve());

  // Pictures: long-poll the newest one, open it, show it. Stops when the computer closes the stream.
  useEffect(() => {
    if (!live) return;
    let alive = true;
    const relay = relayFor(live.pairing);
    (async () => {
      let after = 0;
      const opening = new StreamOpening(Date.now());
      while (alive) {
        let got;
        try {
          got = await relay.streamDown(live.request.id, after);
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
          if (alive) setEnded(reading === "closed" ? { title: "Page closed", body: "Your computer closed the page." } : { title: "Nothing opened", body: "Your computer did not start the page. Ask the agent to try again." });
          return;
        }
        if (got === "ended") return; // unreachable: "open" is never read from an ended poll
        if (got === null) continue;
        after = got.seq;
        try {
          const next = live.stream.open(got.data);
          if (alive) setFrame(next);
        } catch {
          // Not from your computer, or out of order: skip it.
        }
      }
    })();
    return () => {
      alive = false;
    };
  }, [live]);

  async function decide(verdict: Verdict) {
    if (state.kind !== "ready") return;
    const { request, pairing } = state;
    let opened: Live | null = null;
    const ok = await sendAnswer(async () => {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const mine = verdict === "approve" ? streamKeyPair(Crypto.getRandomBytes) : null;
      const decision = buildHandoffDecision(request, pairing.deviceId, verdict, Math.floor(Date.now() / 1000), mine?.publicKey);
      const where = `${request.origin} for ${computerLabel(pairing)}`;
      const prompt = verdict === "approve" ? `Sign in to ${where} on this phone` : `Decline signing in to ${where}`;
      const sig = await identity.key.unlock(prompt, (k) => k.sign(decision));
      await deliverAnswer(pairing, request, request.origin, verdict, { decision, sig });
      if (!mine) return;
      const keys = streamKeys(mine.secret, request.stream_key, sha256B64u(canonicalBytes(request)));
      mine.secret.fill(0);
      opened = { pairing, request, stream: new PhoneStream(request.id, keys) };
    });
    if (!ok) return;
    settle();
    if (opened) setLive(opened);
    else setEnded({ title: "Declined", body: "Nothing was shown." });
  }

  function send(event: InputEvent): void {
    if (!live) return;
    queue.current = queue.current.then(async () => {
      try {
        // Sealed here, inside the queue, so the counters leave in the order they were taken.
        await relayFor(live.pairing).streamUp(live.request.id, live.stream.seal(event));
        setStreamError(null);
        if (event.t === "done") setEnded({ title: "Done", body: "The agent can carry on from the signed-in page." });
      } catch {
        setStreamError("Could not reach your computer. Try again.");
      }
    });
  }

  function onTap(e: GestureResponderEvent) {
    const { locationX, locationY } = e.nativeEvent;
    const x = Math.min(1, Math.max(0, locationX / size.current.width));
    const y = Math.min(1, Math.max(0, locationY / size.current.height));
    send({ t: "tap", x, y });
  }

  function sendText() {
    if (text) send({ t: "text", s: text });
    setText("");
  }

  if (ended) return <SentView title={ended.title} body={ended.body} />;

  if (!live) {
    if (state.kind === "loading") return <Loading />;
    if (state.kind === "unreachable") return <UnreachableView computers={state.computers} onRetry={retry} />;
    if (state.kind === "gone") return <GoneView id={id} why={state.why} />;
    const { request } = state;
    return (
      <ScrollView contentContainerStyle={rs.scroll}>
        <Text style={[rs.label, { color: theme.muted }]}>Your computer needs you to sign in</Text>
        <Text style={[rs.origin, { color: theme.text }]}>{request.origin}</Text>
        <FromComputer pairing={state.pairing} agent={{ client: request.agent.client, session: request.session }} />
        <Card>
          <Text style={[rs.label, { color: theme.muted }]}>The agent says (unverified)</Text>
          <Text style={[rs.body, rs.left, { color: theme.text }]}>{request.reason}</Text>
        </Card>
        <Text style={[rs.small, { color: theme.muted }]}>
          The page opens here, on this phone. Only this phone can see it or type into it. Check the address bar
          before you type a password. Stay on this screen until you are signed in: leaving it ends the page.
        </Text>
        <ErrorText text={error} />
        <SendingLabel id={id} />
        <ExpiryLabel secondsLeft={secondsLeft} askedAt={request.created_at} />
        <ActionButton color={theme.approve} label="Open the page here" busy={busy} disabled={busy} onPress={() => void decide("approve")} />
        <ActionButton color={theme.deny} outline label="Decline" disabled={busy} onPress={() => void decide("deny")} />
      </ScrollView>
    );
  }

  const origin = frame ? shownOrigin(frame.url) : live.request.origin;
  const secure = origin.startsWith("https://");
  return (
    <View style={rs.fill}>
      <View style={[styles.bar, { backgroundColor: secure ? theme.card : theme.warnBg }]}>
        <Text style={[styles.origin, { color: secure ? theme.text : theme.warnText }]} numberOfLines={1}>
          {secure ? "" : "Not secure · "}
          {origin}
        </Text>
      </View>
      <View style={rs.fill}>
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
              style={rs.fill}
              resizeMode="stretch"
              accessibilityLabel={`The page at ${origin}`}
            />
          </Pressable>
        ) : (
          <View style={rs.centered}>
            <ActivityIndicator />
            <Text style={[rs.small, { color: theme.muted }]}>Waiting for your computer to open the page…</Text>
          </View>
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
            onSubmitEditing={sendText}
          />
          <ActionButton color={theme.accent} label="Send" small onPress={sendText} />
        </View>
        <View style={styles.row}>
          {(["Tab", "Enter", "Backspace"] as const).map((k) => (
            <ActionButton key={k} color={theme.accent} outline small label={k} onPress={() => send({ t: "key", k })} />
          ))}
          <ActionButton color={theme.accent} outline small label="↑" onPress={() => send({ t: "scroll", dy: -0.5 })} />
          <ActionButton color={theme.accent} outline small label="↓" onPress={() => send({ t: "scroll", dy: 0.5 })} />
          <ActionButton color={theme.accent} outline small label="Page back" onPress={() => send({ t: "back" })} />
        </View>
        {streamError ? <Text style={[rs.small, { color: theme.deny }]}>{streamError}</Text> : null}
        <ActionButton color={theme.approve} label="I'm signed in" onPress={() => send({ t: "done" })} />
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  bar: { paddingHorizontal: 12, paddingVertical: 8 },
  origin: { fontSize: 15, fontWeight: "600" },
  panel: { padding: 12, gap: 8 },
  row: { flexDirection: "row", gap: 6, alignItems: "center", flexWrap: "wrap" },
  input: { flex: 1, borderWidth: 1, borderRadius: 8, paddingHorizontal: 10, paddingVertical: 8, fontSize: 16 },
});

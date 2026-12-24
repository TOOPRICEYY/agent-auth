import { useFocusEffect } from "expo-router";
import { useCallback, useRef, useState } from "react";
import { ActivityIndicator, Text, View } from "react-native";

import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { ActionButton, Centered, SentView, rs, useAnnounce } from "@/ui/request";
import { useTheme } from "@/ui/theme";

import { type Found, fetchInbox } from "./inbox";
import { type AnsweredSignIn, nextStepOf } from "./nextStep";
import { openByItself } from "./opening";
import { goHome } from "./useRequest";
import { watchComputer } from "./watch";

const LOOK_MS = 1_000;
// Beside the question the relay holds open, and at every computer: another one may be asking.
const LOOK_ROUND_MS = 5_000;
// Long enough to read a title.
const READ_MS = 1_500;

interface Props {
  pairing: Pairing;
  isNext: (found: Found) => boolean;
  /** What was just done, when that is finished whether or not more comes. */
  title?: string;
  words: string;
  waitMs: number;
  /** What to say if nothing came. Without it this screen closes. */
  nothing?: { title: string; body: string };
}

/**
 * After an answer: wait for what the same sign-in asks next and open it.
 * Opening is all this does; it is answered like any other. It keeps looking
 * after `waitMs`, unless it closes then.
 */
export function NextRequest(props: Props) {
  const theme = useTheme();
  const { pairing, waitMs, title, words, nothing } = props;
  const isNext = useRef(props.isNext);
  isNext.current = props.isNext;
  const closes = !nothing;
  const [over, setOver] = useState(false);
  const begun = useRef(0);
  useAnnounce(over ? null : title ? `${title}. ${words}` : words);
  useFocusEffect(
    useCallback(() => {
      // Back on it after whatever was opened from here: it has nothing left to say.
      if (begun.current && closes) return goHome();
      begun.current = Date.now();
      let alive = true;
      let leaving: ReturnType<typeof setTimeout> | undefined;
      const look = async (computers = [pairing]) => {
        const inbox = await fetchInbox(computers);
        if (!alive) return;
        const found: Found[] = [
          ...inbox.requests.map((e) => ({ kind: "approval" as const, ...e })),
          ...inbox.fills.map((e) => ({ kind: "fill" as const, ...e })),
          ...inbox.sessions.map((e) => ({ kind: "session" as const, ...e })),
        ];
        const next = found.find((f) => isNext.current(f));
        if (next) return openByItself(next.kind, next.signed.request.id, "replace");
        // Something else waits for an answer, and the list shows it.
        if (closes && !leaving && found.length + inbox.transfers.length + inbox.handoffs.length > 0) {
          leaving = setTimeout(goHome, Math.max(0, begun.current + READ_MS - Date.now()));
        }
      };
      void look().catch(() => undefined);
      const unwatch = watchComputer(pairing, () => look(), LOOK_MS);
      const round = setInterval(() => {
        void look().catch(() => undefined);
        void loadPairings()
          .then((all) => look(all.filter((p) => p.brokerId !== pairing.brokerId)))
          .catch(() => undefined);
      }, LOOK_ROUND_MS);
      const end = setTimeout(() => (closes ? goHome() : setOver(true)), waitMs);
      return () => {
        alive = false;
        unwatch();
        clearInterval(round);
        clearTimeout(end);
        clearTimeout(leaving);
      };
    }, [pairing, waitMs, closes]),
  );
  if (over && nothing) return <SentView title={nothing.title} body={nothing.body} />;
  return (
    <Centered>
      {title ? <Text style={[rs.title, { color: theme.text }]}>{title}</Text> : null}
      <Text style={[rs.body, { color: title ? theme.muted : theme.text }]}>{words}</Text>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
        <ActivityIndicator />
        <Text style={[rs.small, { color: theme.muted, flexShrink: 1 }]}>If anything more is asked, it opens here by itself.</Text>
      </View>
      {title ? <ActionButton color={theme.accent} label="Done" onPress={goHome} /> : null}
    </Centered>
  );
}

// A site usually wants its code within seconds. Signing in first in agent-auth's own browser can take most of a minute.
const FOLLOW_MS = 60_000;

/** After an approval: the sign-in goes on, and what it asks next opens here. */
export function SignInGoesOn({ pairing, asked, title, words }: { pairing: Pairing; asked: AnsweredSignIn; title: string; words: string }) {
  return <NextRequest pairing={pairing} isNext={(f) => nextStepOf(asked, f)} title={title} words={words} waitMs={FOLLOW_MS} />;
}

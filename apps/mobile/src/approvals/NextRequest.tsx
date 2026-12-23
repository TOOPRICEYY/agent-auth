import { router, useFocusEffect } from "expo-router";
import { useCallback, useRef, useState } from "react";
import { Text, View } from "react-native";

import type { Pairing } from "@/storage/pairingStore";
import { Loading, SentView, rs } from "@/ui/request";
import { useTheme } from "@/ui/theme";

import { type Found, fetchInbox } from "./inbox";
import { routeFor } from "./useRequest";

const POLL_MS = 2_000;

/**
 * After an answer that makes the computer ask again: wait for that request and
 * open it. Opening is all this does; it is answered like any other. It keeps
 * looking after `waitMs`, when it says that nothing has come.
 */
export function NextRequest(props: {
  pairing: Pairing;
  isNext: (found: Found) => boolean;
  words: string;
  waitMs: number;
  nothing: { title: string; body: string };
}) {
  const theme = useTheme();
  const { pairing, waitMs } = props;
  const isNext = useRef(props.isNext);
  isNext.current = props.isNext;
  const [over, setOver] = useState(false);
  useFocusEffect(
    useCallback(() => {
      let alive = true;
      const look = async () => {
        const inbox = await fetchInbox([pairing]);
        const found: Found[] = [
          ...inbox.requests.map((e) => ({ kind: "approval" as const, ...e })),
          ...inbox.fills.map((e) => ({ kind: "fill" as const, ...e })),
          ...inbox.sessions.map((e) => ({ kind: "session" as const, ...e })),
        ];
        const next = found.find((f) => isNext.current(f));
        if (alive && next) router.replace({ pathname: routeFor(next.kind), params: { id: next.signed.request.id } });
      };
      const poll = setInterval(() => void look().catch(() => undefined), POLL_MS);
      const end = setTimeout(() => setOver(true), waitMs);
      return () => {
        alive = false;
        clearInterval(poll);
        clearTimeout(end);
      };
    }, [pairing, waitMs]),
  );
  if (over) return <SentView title={props.nothing.title} body={props.nothing.body} />;
  return (
    <View style={rs.scroll}>
      <Loading />
      <Text accessibilityRole="alert" style={[rs.body, { color: theme.text }]}>
        {props.words}
      </Text>
      <Text style={[rs.small, { color: theme.muted, textAlign: "center" }]}>The next step opens here by itself.</Text>
    </View>
  );
}

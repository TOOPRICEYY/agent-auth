import * as Notifications from "expo-notifications";
import { Link, Stack, router, useFocusEffect } from "expo-router";
import { useCallback, useEffect, useRef, useState } from "react";
import { ActivityIndicator, AppState, FlatList, Linking, Pressable, RefreshControl, StyleSheet, Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";

import { clearAnsweredNotifications } from "@/notifications/push";
import { type Found, type Inbox, emptyInbox, emptyText, fetchInbox, forgetRequest, knownInbox } from "@/approvals/inbox";
import { useOutbox } from "@/approvals/deliverAnswer";
import { dismissAnswer, outcomeText } from "@/approvals/outbox";
import { openByItself, wasOpened, watchHere } from "@/approvals/opening";
import { routeFor } from "@/approvals/routes";
import { watchComputer } from "@/approvals/watch";
import type { FillRequest } from "@/protocol/types";
import { transferSummary } from "@/transfer/transfer";
import { type Pairing, computerLabel, loadPairings } from "@/storage/pairingStore";
import { Banner, Button, ago } from "@/ui/controls";
import { clock } from "@/ui/request";
import { useTheme } from "@/ui/theme";

// While this screen is open the list keeps itself current, so a request shows
// up without a push and without pulling down.
const POLL_MS = 15_000;
// Sooner while a computer cannot be reached: the network may be back any moment.
const REACH_AGAIN_MS = 5_000;
const SIGN_INS = new Set<Found["kind"]>(["approval", "fill", "session"]);

/** The page's own words stay on the request's screen, where they are marked as such. */
function fillDetail(request: FillRequest): string {
  const { account, browser, login_origin, text_offer, ask } = request;
  const what = ask
    ? ask.kind === "wait"
      ? `Approve in the site's own app as ${account}`
      : ask.choices?.length && !ask.inputs?.length
        ? `Choose how to sign in as ${account}`
        : `The page asks something to sign in ${account}`
    : text_offer
      ? `The site offers to text ${account} a code`
      : `Fill in Chrome as ${account}${login_origin ? `, saved for ${login_origin}` : ""}`;
  return `${what} · Chrome shows ${browser.code}`;
}

/** What a request card says, by kind. */
function describe(found: Found): { title: string; detail: string; urgent: boolean } {
  switch (found.kind) {
    case "approval":
      return { title: found.signed.request.origin, detail: `Sign in as ${found.signed.request.account}`, urgent: false };
    case "fill":
      return {
        title: found.signed.request.origin,
        detail: fillDetail(found.signed.request),
        urgent: false,
      };
    case "session":
      return {
        title: found.signed.request.origin,
        detail: `Sign in your Chrome as ${found.signed.request.account} · Chrome shows ${found.signed.request.browser.code}`,
        urgent: false,
      };
    case "handoff":
      return { title: found.signed.request.origin, detail: "Sign in by hand, on this phone", urgent: true };
    case "transfer": {
      const n = transferSummary(found.signed.request).logins;
      return { title: `Confirm ${found.signed.request.new_device.name}`, detail: `A new approver · ${n} saved login${n === 1 ? "" : "s"}`, urgent: true };
    }
  }
}

const all = (inbox: Inbox): Found[] =>
  [
    ...inbox.transfers.map((e) => ({ kind: "transfer" as const, ...e })),
    ...inbox.handoffs.map((e) => ({ kind: "handoff" as const, ...e })),
    ...inbox.requests.map((e) => ({ kind: "approval" as const, ...e })),
    ...inbox.fills.map((e) => ({ kind: "fill" as const, ...e })),
    ...inbox.sessions.map((e) => ({ kind: "session" as const, ...e })),
  ].sort((a, b) => a.signed.request.expires_at - b.signed.request.expires_at);

export { ErrorBoundary } from "@/ui/Broken";

export default function InboxScreen() {
  const theme = useTheme();
  const insets = useSafeAreaInsets();
  const [pairings, setPairings] = useState<Pairing[] | undefined>(undefined);
  const [inbox, setInbox] = useState<Inbox | undefined>(undefined);
  const [pulling, setPulling] = useState(false);
  const [pushOff, setPushOff] = useState(false);
  const answers = useOutbox();
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  // Only the newest refresh may write: a slow older one must not overwrite it.
  const latest = useRef(0);
  const asking = useRef(false);
  const [front, setFront] = useState(false);
  const computers = (pairings ?? []).map((p) => p.brokerId).join();
  const cutOff = (inbox?.unreachable ?? 0) > 0;

  const refresh = useCallback(async (byHand = false) => {
    const mine = ++latest.current;
    asking.current = true;
    if (byHand) setPulling(true);
    try {
      const current = await loadPairings();
      if (mine !== latest.current) return;
      setPairings(current);
      // A request opened from a notification is known before this list ever saw it. Show it while asking.
      const known = knownInbox(current);
      if (all(known).length > 0) {
        setInbox((now) => {
          const { unreachable, unreachableComputers, dropped, withdrawn } = now ?? known;
          return { ...known, unreachable, unreachableComputers, dropped, withdrawn };
        });
      }
      const asked = Date.now();
      const next = await fetchInbox(current);
      if (mine !== latest.current) return;
      setInbox(next);
      setNow(Math.floor(Date.now() / 1000));
      // Only when every computer answered: one that did not may still hold the request a notification is about.
      if (next.unreachable === 0) {
        const open = new Set(all(next).map((f) => f.signed.request.id));
        void clearAnsweredNotifications(open, asked).catch(() => undefined);
      }
      const permission = await Notifications.getPermissionsAsync().catch(() => null);
      if (mine === latest.current && permission) setPushOff(!permission.granted);
    } catch {
      // Storage could not be read; the next refresh tries again.
    } finally {
      if (mine === latest.current) asking.current = false;
      if (byHand) setPulling(false);
    }
  }, []);

  // Fresh whenever the list is on screen: on arriving, on coming back to the
  // app, when a push lands while it is open, and every few seconds meanwhile.
  useFocusEffect(
    useCallback(() => {
      void refresh();
      const app = AppState.addEventListener("change", (s) => {
        if (s === "active") void refresh();
      });
      setFront(true);
      return () => {
        app.remove();
        setFront(false);
      };
    }, [refresh]),
  );

  // Where a computer cannot be reached, a notification may be all there is to see of its request.
  useFocusEffect(useCallback(() => (inbox && !cutOff ? watchHere() : undefined), [!inbox, cutOff])); // eslint-disable-line react-hooks/exhaustive-deps

  // A new request is here the moment its computer sends it. The slower look below stays, for what no relay says.
  useFocusEffect(
    useCallback(() => {
      const stops = (pairings ?? []).map((p) => watchComputer(p, () => refresh(), POLL_MS));
      return () => stops.forEach((stop) => stop());
    }, [computers, refresh]), // eslint-disable-line react-hooks/exhaustive-deps
  );

  useFocusEffect(
    useCallback(() => {
      const poll = setInterval(() => {
        // Not over one still waiting for its answer: that would throw its answer away.
        if (AppState.currentState === "active" && !asking.current) void refresh();
      }, cutOff ? REACH_AGAIN_MS : POLL_MS);
      return () => clearInterval(poll);
    }, [refresh, cutOff]),
  );

  // An answer that arrived after its screen was left: its card goes now, not at the next poll.
  const inFlight = answers.length;
  const before = useRef(inFlight);
  useEffect(() => {
    if (inFlight < before.current) void refresh();
    before.current = inFlight;
  }, [inFlight, refresh]);

  // The countdown on each card, and dropping cards whose time ran out.
  useEffect(() => {
    const timer = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);

  const sending = new Set(answers.filter((a) => a.state === "sending").map((a) => a.id));
  const waiting = inbox ? all(inbox).filter((f) => f.signed.request.expires_at > now && !sending.has(f.signed.request.id)) : [];

  // The only thing waiting, and a sign-in: open it. Once, so that going back to the list is possible, and not over
  // an answer that did not arrive. Two or more are for the person to choose from.
  const only = front && waiting.length === 1 && answers.length === 0 && SIGN_INS.has(waiting[0].kind) ? waiting[0] : null;
  useEffect(() => {
    if (only && AppState.currentState === "active" && !wasOpened(only.signed.request.id)) openByItself(only.kind, only.signed.request.id, "push");
  }, [only]);

  const settings = (
    <Link href="/settings" asChild>
      <Pressable accessibilityRole="button" accessibilityLabel="Settings" hitSlop={12}>
        <Text style={{ color: theme.accent, fontSize: 16 }}>Settings</Text>
      </Pressable>
    </Link>
  );

  if (pairings === undefined) {
    return (
      <View style={[styles.fill, styles.centered]}>
        <Stack.Screen options={{ headerRight: () => settings }} />
        <ActivityIndicator />
      </View>
    );
  }

  if (pairings.length === 0) {
    return (
      <View style={[styles.fill, styles.centered]}>
        <Stack.Screen options={{ headerRight: () => settings }} />
        <Text style={[styles.title, { color: theme.text }]}>No computer paired</Text>
        <Text style={[styles.body, { color: theme.muted }]}>
          Run “agent-auth pair” on your computer, then scan the code it shows.
        </Text>
        <View style={styles.wide}>
          <Button filled label="Pair a computer" onPress={() => router.push("/pair")} />
        </View>
      </View>
    );
  }

  const several = pairings.length > 1;
  // Not said of a computer that cannot be reached: that is the bigger news, and stands above.
  const silent = pairings.filter((p) => p.push === false && !inbox?.unreachableComputers.some((u) => u.brokerId === p.brokerId));

  return (
    <FlatList
      style={styles.fill}
      data={waiting}
      keyExtractor={(item) => item.signed.request.id}
      refreshControl={<RefreshControl refreshing={pulling} onRefresh={() => void refresh(true)} />}
      contentContainerStyle={[styles.list, { paddingBottom: insets.bottom + 16 }]}
      ListHeaderComponent={
        <View style={styles.gap}>
          <Stack.Screen options={{ headerRight: () => settings }} />
          {answers.map((a) =>
            a.state === "sending" ? (
              <Banner key={a.id} text={`Sending your answer about ${a.subject} to ${a.computer}…`} />
            ) : (
              <Pressable
                key={a.id}
                accessibilityRole="button"
                accessibilityHint={a.expiresAt > now ? "Opens the request" : "Dismisses this message"}
                onPress={() => {
                  if (a.expiresAt > now) router.push({ pathname: "/approval/[id]", params: { id: a.id } });
                  else dismissAnswer(a.id);
                }}
              >
                <Banner text={outcomeText(a, now) + (a.expiresAt > now ? "" : " Tap to dismiss.")} />
              </Pressable>
            ),
          )}
          {(inbox?.withdrawn ?? [])
            .filter((f) => f.signed.request.expires_at > now)
            .map((f) => (
              <Pressable
                key={f.signed.request.id}
                accessibilityRole="button"
                accessibilityHint="Dismisses this message"
                onPress={() => {
                  forgetRequest(f.signed.request.id);
                  setInbox((now) => now && { ...now, withdrawn: now.withdrawn.filter((w) => w !== f) });
                }}
              >
                <Banner text={`${computerLabel(f.pairing)} no longer needs an answer for ${describe(f).title}: the agent stopped waiting, or another device answered. Tap to dismiss.`} />
              </Pressable>
            ))}
          {inbox && inbox.unreachableComputers.length > 0 ? (
            <Banner
              text={`Can't reach ${inbox.unreachableComputers.map(computerLabel).join(" or ")}. New requests from there will not show. Check this phone's connection, and that Tailscale is on if you use it.`}
            />
          ) : null}
          {inbox && inbox.dropped > 0 ? (
            <Banner
              text={`${inbox.dropped} request${inbox.dropped === 1 ? "" : "s"} could not be verified or read, and ${inbox.dropped === 1 ? "was" : "were"} ignored.`}
            />
          ) : null}
          {!pushOff && silent.length > 0 ? (
            <Banner
              text={`Notifications are off for ${silent.map(computerLabel).join(" and ")}: its relay cannot ring this phone, so its requests only show while this app is open. On the computer, “agent-auth relay status” says why.`}
            />
          ) : null}
          {pushOff ? (
            <Pressable accessibilityRole="button" onPress={() => void Linking.openSettings()}>
              <Banner text="Notifications are off, so requests only show while this app is open. Tap to turn them on in Settings." />
            </Pressable>
          ) : null}
          <Text style={[styles.heading, { color: theme.muted }]}>Waiting for you</Text>
        </View>
      }
      ListEmptyComponent={
        inbox === undefined ? (
          <View style={styles.empty}>
            <ActivityIndicator />
            <Text style={[styles.body, { color: theme.muted }]}>
              Checking {several ? `${pairings.length} computers` : computerLabel(pairings[0])}…
            </Text>
          </View>
        ) : (
          <View style={styles.empty}>
            <Text style={[styles.body, { color: theme.muted }]}>{emptyText(inbox.unreachableComputers, pairings.length)}</Text>
          </View>
        )
      }
      renderItem={({ item }) => {
        const card = describe(item);
        const left = item.signed.request.expires_at - now;
        return (
          <Link href={{ pathname: routeFor(item.kind), params: { id: item.signed.request.id } }} asChild>
            <Pressable
              accessibilityRole="button"
              style={({ pressed }) => [
                styles.card,
                { backgroundColor: theme.card, borderColor: card.urgent ? theme.accent : theme.border },
                pressed ? styles.pressed : null,
              ]}
            >
              <View style={styles.cardTop}>
                {/* Cut at the front: who owns an address is at its end. */}
                <Text style={[styles.cardTitle, styles.grow, { color: theme.text }]} numberOfLines={1} ellipsizeMode={item.kind === "transfer" ? "tail" : "head"}>
                  {card.title}
                </Text>
                <Text style={{ color: left <= 30 ? theme.deny : theme.muted, fontVariant: ["tabular-nums"] }}>{clock(left)}</Text>
              </View>
              <Text style={{ color: theme.muted }}>{card.detail}</Text>
              <Text style={{ color: theme.muted }}>Asked {ago(item.signed.request.created_at)}</Text>
              {several ? <Text style={{ color: theme.muted }}>From {computerLabel(item.pairing)}</Text> : null}
            </Pressable>
          </Link>
        );
      }}
      ListFooterComponent={
        <View style={styles.gap}>
          <Text style={[styles.heading, { color: theme.muted }]}>{several ? "Your computers" : "Your computer"}</Text>
          {pairings.map((p) => (
            <Link key={p.brokerId} href={{ pathname: "/computer/[brokerId]", params: { brokerId: p.brokerId } }} asChild>
              <Pressable
                accessibilityRole="button"
                style={({ pressed }) => [styles.card, { backgroundColor: theme.card, borderColor: theme.border }, pressed ? styles.pressed : null]}
              >
                <Text style={[styles.cardTitle, { color: theme.text }]}>{computerLabel(p)} ›</Text>
                <Text style={{ color: theme.muted }}>Accounts, sites, devices, history, lock</Text>
              </Pressable>
            </Link>
          ))}
        </View>
      }
    />
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  grow: { flex: 1 },
  wide: { alignSelf: "stretch" },
  gap: { gap: 12 },
  centered: { alignItems: "center", justifyContent: "center", padding: 24, gap: 12 },
  list: { padding: 16, gap: 12 },
  empty: { alignItems: "center", paddingVertical: 32, gap: 12 },
  title: { fontSize: 22, fontWeight: "600" },
  body: { fontSize: 16, textAlign: "center" },
  heading: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginTop: 4 },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 4 },
  cardTop: { flexDirection: "row", alignItems: "center", gap: 12 },
  cardTitle: { fontSize: 17, fontWeight: "600" },
  pressed: { opacity: 0.6 },
});

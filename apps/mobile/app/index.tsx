import { Link, useFocusEffect } from "expo-router";
import { useCallback, useState } from "react";
import { FlatList, Pressable, RefreshControl, StyleSheet, Text, View } from "react-native";

import { type Inbox, fetchInbox } from "@/approvals/inbox";
import { type Pairing, loadPairings } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

export default function InboxScreen() {
  const theme = useTheme();
  const [pairings, setPairings] = useState<Pairing[] | undefined>(undefined);
  const [inbox, setInbox] = useState<Inbox>({ requests: [], transfers: [], fills: [], sessions: [], handoffs: [], dropped: 0, unreachable: 0 });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const current = await loadPairings();
      setPairings(current);
      const next = await fetchInbox(current);
      setInbox(next);
      setError(next.unreachable > 0 ? "Could not reach every computer's relay. Pull down to try again." : null);
    } catch {
      setError("Something went wrong. Pull down to try again.");
    } finally {
      setLoading(false);
    }
  }, []);

  useFocusEffect(
    useCallback(() => {
      void refresh();
    }, [refresh]),
  );

  if (pairings === undefined) return <View style={styles.fill} />;

  if (pairings.length === 0) {
    return (
      <View style={[styles.fill, styles.centered]}>
        <Text style={[styles.title, { color: theme.text }]}>No computer paired</Text>
        <Text style={[styles.body, { color: theme.muted }]}>
          Run “agent-auth pair” on your computer, then scan the code it shows.
        </Text>
        <Link href="/pair" asChild>
          <Pressable style={StyleSheet.flatten([styles.button, { backgroundColor: theme.accent }])}>
            <Text style={styles.buttonText}>Scan pairing code</Text>
          </Pressable>
        </Link>
      </View>
    );
  }

  return (
    <View style={styles.fill}>
      {error ? <Text style={[styles.banner, { backgroundColor: theme.warnBg, color: theme.warnText }]}>{error}</Text> : null}
      {inbox.dropped > 0 ? (
        <Text style={[styles.banner, { backgroundColor: theme.warnBg, color: theme.warnText }]}>
          {inbox.dropped} request{inbox.dropped === 1 ? "" : "s"} did not come from a paired computer and{" "}
          {inbox.dropped === 1 ? "was" : "were"} ignored.
        </Text>
      ) : null}
      {inbox.handoffs.map(({ signed }) => (
        <Link key={signed.request.id} href={{ pathname: "/handoff/[id]", params: { id: signed.request.id } }} asChild>
          <Pressable style={[styles.card, styles.transfer, { backgroundColor: theme.card, borderColor: theme.accent }]}>
            <Text style={[styles.cardTitle, { color: theme.text }]}>Sign in by hand: {signed.request.origin}</Text>
            <Text style={{ color: theme.muted }}>Your computer needs you to sign in on this phone</Text>
          </Pressable>
        </Link>
      ))}
      {inbox.transfers.map(({ signed }) => (
        <Link key={signed.request.id} href={{ pathname: "/transfer/[id]", params: { id: signed.request.id } }} asChild>
          <Pressable style={StyleSheet.flatten([styles.card, styles.transfer, { backgroundColor: theme.warnBg, borderColor: theme.border }])}>
            <Text style={[styles.cardTitle, { color: theme.warnText }]}>Add another phone as an approver</Text>
            <Text style={{ color: theme.warnText }}>
              {signed.request.new_device.name} · {signed.request.items.length} saved login
              {signed.request.items.length === 1 ? "" : "s"}
            </Text>
          </Pressable>
        </Link>
      ))}
      {inbox.fills.map(({ signed }) => (
        <Link key={signed.request.id} href={{ pathname: "/fill/[id]", params: { id: signed.request.id } }} asChild>
          <Pressable style={StyleSheet.flatten([styles.card, styles.transfer, { backgroundColor: theme.card, borderColor: theme.accent }])}>
            <Text style={[styles.cardTitle, { color: theme.text }]}>Fill in Chrome: {signed.request.origin}</Text>
            <Text style={{ color: theme.muted }}>
              {signed.request.account} · Chrome shows {signed.request.browser.code}
            </Text>
          </Pressable>
        </Link>
      ))}
      {inbox.sessions.map(({ signed }) => (
        <Link key={signed.request.id} href={{ pathname: "/session/[id]", params: { id: signed.request.id } }} asChild>
          <Pressable style={StyleSheet.flatten([styles.card, styles.transfer, { backgroundColor: theme.card, borderColor: theme.accent }])}>
            <Text style={[styles.cardTitle, { color: theme.text }]}>Sign in your Chrome: {signed.request.origin}</Text>
            <Text style={{ color: theme.muted }}>
              {signed.request.account} · session hand-over · Chrome shows {signed.request.browser.code}
            </Text>
          </Pressable>
        </Link>
      ))}
      <FlatList
        data={inbox.requests}
        keyExtractor={(item) => item.signed.request.id}
        refreshControl={<RefreshControl refreshing={loading} onRefresh={refresh} />}
        contentContainerStyle={inbox.requests.length === 0 ? [styles.fill, styles.centered] : styles.list}
        ListEmptyComponent={<Text style={[styles.body, { color: theme.muted }]}>Nothing waiting for you.</Text>}
        renderItem={({ item }) => (
          <Link href={{ pathname: "/approval/[id]", params: { id: item.signed.request.id } }} asChild>
            <Pressable style={StyleSheet.flatten([styles.card, { backgroundColor: theme.card, borderColor: theme.border }])}>
              <Text style={[styles.cardTitle, { color: theme.text }]}>{item.signed.request.origin}</Text>
              <Text style={{ color: theme.muted }}>
                {item.signed.request.account} · {item.signed.request.methods.join(", ")}
              </Text>
            </Pressable>
          </Link>
        )}
      />
      <View style={styles.computers}>
        {pairings.map((p) => (
          <Link key={p.brokerId} href={{ pathname: "/computer/[brokerId]", params: { brokerId: p.brokerId } }} asChild>
            <Pressable style={StyleSheet.flatten([styles.computer, { backgroundColor: theme.card, borderColor: theme.border }])}>
              <Text style={[styles.cardTitle, { color: theme.text }]}>{p.computerName || p.brokerId}</Text>
              <Text style={{ color: theme.muted }}>Status, history, accounts, sites, devices, lock ›</Text>
            </Pressable>
          </Link>
        ))}
      </View>
      <Link href="/settings" style={[styles.footerLink, { color: theme.accent }]}>
        Settings
      </Link>
    </View>
  );
}

const styles = StyleSheet.create({
  fill: { flex: 1 },
  centered: { alignItems: "center", justifyContent: "center", padding: 24, gap: 12 },
  list: { padding: 16, gap: 12 },
  title: { fontSize: 22, fontWeight: "600" },
  body: { fontSize: 16, textAlign: "center" },
  button: { paddingHorizontal: 20, paddingVertical: 14, borderRadius: 12, marginTop: 8 },
  buttonText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 4 },
  cardTitle: { fontSize: 17, fontWeight: "600" },
  transfer: { marginHorizontal: 16, marginTop: 16 },
  banner: { padding: 12, fontSize: 14 },
  computers: { paddingHorizontal: 16, gap: 8 },
  computer: { padding: 14, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 2 },
  footerLink: { textAlign: "center", padding: 16, fontSize: 14 },
});

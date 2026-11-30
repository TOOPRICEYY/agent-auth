import { Link, useFocusEffect } from "expo-router";
import { useCallback, useState } from "react";
import { FlatList, Pressable, RefreshControl, StyleSheet, Text, View } from "react-native";

import { type Inbox, fetchInbox } from "@/approvals/inbox";
import { type Pairing, loadPairing } from "@/storage/pairingStore";
import { useTheme } from "@/ui/theme";

export default function InboxScreen() {
  const theme = useTheme();
  const [pairing, setPairing] = useState<Pairing | null | undefined>(undefined);
  const [inbox, setInbox] = useState<Inbox>({ requests: [], dropped: 0 });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const current = await loadPairing();
      setPairing(current);
      if (current) setInbox(await fetchInbox(current));
      setError(null);
    } catch {
      setError("Could not reach the relay. Pull down to try again.");
    } finally {
      setLoading(false);
    }
  }, []);

  useFocusEffect(
    useCallback(() => {
      void refresh();
    }, [refresh]),
  );

  if (pairing === undefined) return <View style={styles.fill} />;

  if (pairing === null) {
    return (
      <View style={[styles.fill, styles.centered]}>
        <Text style={[styles.title, { color: theme.text }]}>No computer paired</Text>
        <Text style={[styles.body, { color: theme.muted }]}>
          Run “agent-auth pair” on your computer, then scan the code it shows.
        </Text>
        <Link href="/pair" asChild>
          <Pressable style={[styles.button, { backgroundColor: theme.accent }]}>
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
          {inbox.dropped} request{inbox.dropped === 1 ? "" : "s"} did not come from your computer and{" "}
          {inbox.dropped === 1 ? "was" : "were"} ignored.
        </Text>
      ) : null}
      <FlatList
        data={inbox.requests}
        keyExtractor={(item) => item.request.id}
        refreshControl={<RefreshControl refreshing={loading} onRefresh={refresh} />}
        contentContainerStyle={inbox.requests.length === 0 ? [styles.fill, styles.centered] : styles.list}
        ListEmptyComponent={<Text style={[styles.body, { color: theme.muted }]}>Nothing waiting for you.</Text>}
        renderItem={({ item }) => (
          <Link href={{ pathname: "/approval/[id]", params: { id: item.request.id } }} asChild>
            <Pressable style={[styles.card, { backgroundColor: theme.card, borderColor: theme.border }]}>
              <Text style={[styles.cardTitle, { color: theme.text }]}>{item.request.origin}</Text>
              <Text style={{ color: theme.muted }}>
                {item.request.account} · {item.request.methods.join(", ")}
              </Text>
            </Pressable>
          </Link>
        )}
      />
      <Link href="/settings" style={[styles.footerLink, { color: theme.accent }]}>
        Paired with {pairing.brokerId} · Settings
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
  banner: { padding: 12, fontSize: 14 },
  footerLink: { textAlign: "center", padding: 16, fontSize: 14 },
});

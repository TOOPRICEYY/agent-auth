import { useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useRef, useState } from "react";
import { FlatList, Pressable, RefreshControl, StyleSheet, Text, View } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
import type { AuditEntry } from "@/admin/types";
import { Banner, ago } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

interface Page {
  entries: AuditEntry[];
  total: number;
  more: boolean;
}

const FILTERS = [
  { label: "Sign-ins", prefix: "approval." },
  { label: "Changes", prefix: "admin." },
  { label: "Everything", prefix: "" },
];

/** What an audit line means, in words. Fields are labels the broker logged, never secrets. */
const OUTCOMES: Record<string, { word: string; tone: "ok" | "bad" | "plain" }> = {
  "approval.granted": { word: "Approved", tone: "ok" },
  "approval.denied": { word: "Denied", tone: "bad" },
  "approval.timeout": { word: "No answer", tone: "bad" },
  "approval.rejected": { word: "Refused by the computer", tone: "bad" },
};

function describe(e: AuditEntry, outcome?: AuditEntry): { title: string; detail: string; tone: "ok" | "bad" | "plain" } {
  const where = [e.origin, e.account].filter(Boolean).join(" · ");
  switch (e.event) {
    case "approval.requested": {
      const o = outcome ? OUTCOMES[outcome.event] : undefined;
      const agent = (e.agent as { client?: string; session?: string } | undefined) ?? {};
      return {
        title: `${o?.word ?? "Waiting or unknown"}: ${where}`,
        detail: `${(e.methods as string[] | undefined)?.join(", ") ?? ""} · asked by ${agent.client ?? "agent"}${agent.session ? ` (${agent.session})` : ""}`,
        tone: o?.tone ?? "plain",
      };
    }
    case "approval.granted":
      return { title: `Approved: ${where}`, detail: String(e.scope ?? ""), tone: "ok" };
    case "approval.denied":
      return { title: `Denied: ${where}`, detail: "", tone: "bad" };
    case "approval.locked_out":
      return { title: `Refused (locked): ${where}`, detail: "", tone: "bad" };
    default:
      return { title: e.event, detail: where, tone: "plain" };
  }
}

export default function History() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const [filter, setFilter] = useState(FILTERS[0]);
  const page = useRead<Page>(client, "audit.page", { limit: 50, event_prefix: filter.prefix });
  const [extra, setExtra] = useState<AuditEntry[]>([]);
  // Whether the computer has older entries than the last page fetched. Its own word, not a guess from the count.
  const [moreAfterExtra, setMoreAfterExtra] = useState<boolean | null>(null);
  const loadingMore = useRef(false);

  // The first page is fetched again whenever the screen comes back; pages added below it belonged to the old one.
  const first = page.data?.entries[0]?.index;
  useEffect(() => {
    setExtra([]);
    setMoreAfterExtra(null);
  }, [first, filter]);
  const [open, setOpen] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const all = [...(page.data?.entries ?? []), ...extra];
  // Sign-ins: one row per request, with how it ended (the outcome is a later entry with the same request id).
  const outcomes = new Map<string, AuditEntry>();
  for (const e of all) if (e.event in OUTCOMES && typeof e.request_id === "string") outcomes.set(e.request_id, e);
  const entries = filter.prefix === "approval." ? all.filter((e) => !(e.event in OUTCOMES)) : all;
  const more = moreAfterExtra ?? page.data?.more;

  const loadMore = useCallback(async () => {
    // The list asks for more several times while one page is still on its way.
    if (!client || !more || all.length === 0 || loadingMore.current) return;
    loadingMore.current = true;
    try {
      const next = await client.read<Page>("audit.page", { limit: 50, event_prefix: filter.prefix, before: all[all.length - 1].index });
      const have = new Set(all.map((e) => e.hash));
      setExtra((x) => [...x, ...next.entries.filter((e) => !have.has(e.hash))]);
      setMoreAfterExtra(next.more);
    } catch (e) {
      setError(explain(e));
    } finally {
      loadingMore.current = false;
    }
  }, [client, more, all, filter]);

  return (
    <View style={{ flex: 1 }}>
      <View style={local.filters}>
        {FILTERS.map((f) => (
          <Pressable
            key={f.label}
            onPress={() => {
              setExtra([]);
              setFilter(f);
            }}
            style={[local.chip, { borderColor: theme.border, backgroundColor: f === filter ? theme.accent : theme.card }]}
          >
            <Text style={{ color: f === filter ? theme.onFill : theme.text }}>{f.label}</Text>
          </Pressable>
        ))}
      </View>
      <Banner text={page.error ?? error} />
      <FlatList
        data={entries}
        keyExtractor={(e) => e.hash}
        refreshControl={
          <RefreshControl
            refreshing={page.loading}
            onRefresh={() => {
              setExtra([]);
              void page.reload();
            }}
          />
        }
        onEndReached={loadMore}
        contentContainerStyle={{ padding: 16 }}
        ListEmptyComponent={page.loading ? undefined : <Text style={{ color: theme.muted }}>Nothing yet.</Text>}
        renderItem={({ item }) => {
          const d = describe(item, typeof item.request_id === "string" ? outcomes.get(item.request_id) : undefined);
          const color = d.tone === "ok" ? theme.approve : d.tone === "bad" ? theme.deny : theme.text;
          return (
            <Pressable onPress={() => setOpen(open === item.index ? null : item.index)} style={[local.row, { borderColor: theme.border }]}>
              <Text style={{ color, fontSize: 16 }}>{d.title}</Text>
              <Text style={{ color: theme.muted }}>
                {ago(item.ts)}
                {d.detail ? ` · ${d.detail}` : ""}
              </Text>
              {open === item.index ? (
                <Text style={[local.detail, { color: theme.muted }]} selectable>
                  {JSON.stringify({ ...item, hash: undefined }, null, 2)}
                  {`\nentry #${item.index} · ${item.hash.slice(0, 16)}…`}
                </Text>
              ) : null}
            </Pressable>
          );
        }}
      />
    </View>
  );
}

const local = StyleSheet.create({
  filters: { flexDirection: "row", gap: 8, padding: 16, paddingBottom: 0 },
  chip: { paddingHorizontal: 14, paddingVertical: 8, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth },
  row: { paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth, gap: 2 },
  detail: { fontFamily: "Menlo", fontSize: 12, marginTop: 6 },
});

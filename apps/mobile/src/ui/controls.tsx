import type { ReactNode } from "react";
import { Pressable, StyleSheet, Switch, Text, View } from "react-native";

import { useTheme } from "./theme";

export function Heading({ children }: { children: ReactNode }) {
  const theme = useTheme();
  return <Text style={[styles.heading, { color: theme.muted }]}>{children}</Text>;
}

export function Banner({ text, tone = "warn" }: { text: string | null | undefined; tone?: "warn" | "ok" }) {
  const theme = useTheme();
  if (!text) return null;
  const bg = tone === "warn" ? theme.warnBg : theme.card;
  const fg = tone === "warn" ? theme.warnText : theme.text;
  return <Text style={[styles.banner, { backgroundColor: bg, color: fg, borderColor: theme.border }]}>{text}</Text>;
}

export function Row({
  title,
  detail,
  right,
  onPress,
}: {
  title: string;
  detail?: string;
  right?: ReactNode;
  onPress?: () => void;
}) {
  const theme = useTheme();
  const body = (
    <View style={[styles.row, { borderColor: theme.border }]}>
      <View style={styles.grow}>
        <Text style={[styles.title, { color: theme.text }]}>{title}</Text>
        {detail ? <Text style={{ color: theme.muted }}>{detail}</Text> : null}
      </View>
      {right}
      {onPress && !right ? <Text style={{ color: theme.muted }}>›</Text> : null}
    </View>
  );
  return onPress ? <Pressable onPress={onPress}>{body}</Pressable> : body;
}

export function Toggle({ value, onChange, disabled }: { value: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return <Switch value={value} onValueChange={onChange} disabled={disabled} />;
}

export function LinkText({ children, onPress, danger }: { children: ReactNode; onPress: () => void; danger?: boolean }) {
  const theme = useTheme();
  return (
    <Pressable onPress={onPress} hitSlop={12}>
      <Text style={{ color: danger ? theme.deny : theme.accent }}>{children}</Text>
    </Pressable>
  );
}

export function Button({ label, onPress, danger, filled }: { label: string; onPress: () => void; danger?: boolean; filled?: boolean }) {
  const theme = useTheme();
  const color = danger ? theme.deny : theme.accent;
  return (
    <Pressable
      onPress={onPress}
      style={[styles.button, { borderColor: color, backgroundColor: filled ? color : "transparent" }]}
    >
      <Text style={[styles.buttonText, { color: filled ? "#FFFFFF" : color }]}>{label}</Text>
    </Pressable>
  );
}

export const ago = (unixS: number): string => {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - unixS);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(unixS * 1000).toLocaleDateString();
};

export const duration = (s: number): string =>
  s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min` : `${Math.max(1, Math.floor(s / 60))} min`;

export const styles = StyleSheet.create({
  screen: { padding: 20, gap: 8 },
  heading: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginTop: 16 },
  banner: { padding: 12, fontSize: 14, borderRadius: 10, overflow: "hidden" },
  row: { flexDirection: "row", alignItems: "center", gap: 12, paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  grow: { flex: 1, gap: 2 },
  title: { fontSize: 16 },
  button: { marginTop: 8, paddingVertical: 14, borderRadius: 12, borderWidth: 1.5, alignItems: "center" },
  buttonText: { fontSize: 16, fontWeight: "600" },
});

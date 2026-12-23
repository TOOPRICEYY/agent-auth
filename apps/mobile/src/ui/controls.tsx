import type { ReactNode } from "react";
import { ActivityIndicator, Pressable, StyleSheet, Switch, Text, TextInput, type TextInputProps, View } from "react-native";

import { useTheme } from "./theme";

export function Heading({ children }: { children: ReactNode }) {
  const theme = useTheme();
  return <Text style={[styles.heading, { color: theme.muted }]}>{children}</Text>;
}

export function Banner({ text, tone = "warn" }: { text: string | null | undefined; tone?: "warn" | "ok" }) {
  const theme = useTheme();
  if (!text) return null;
  const bg = tone === "warn" ? theme.warnBg : theme.card;
  const fg = tone === "warn" ? theme.warnText : theme.approve;
  return (
    <Text accessibilityRole="alert" style={[styles.banner, { backgroundColor: bg, color: fg, borderColor: theme.border }]}>
      {text}
    </Text>
  );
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
  return onPress ? (
    <Pressable accessibilityRole="button" onPress={onPress} style={({ pressed }) => (pressed ? styles.pressed : null)}>
      {body}
    </Pressable>
  ) : (
    body
  );
}

/** `label`: what VoiceOver says it switches. The text beside it is a separate element. */
export function Toggle({ label, value, onChange, disabled }: { label: string; value: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return <Switch accessibilityLabel={label} value={value} onValueChange={onChange} disabled={disabled} />;
}

export function LinkText({
  children,
  onPress,
  danger,
  disabled,
}: {
  children: ReactNode;
  onPress: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  const theme = useTheme();
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled: !!disabled }}
      disabled={disabled}
      onPress={onPress}
      hitSlop={12}
      style={({ pressed }) => [styles.link, disabled ? styles.disabled : null, pressed ? styles.pressed : null]}
    >
      <Text style={{ color: danger ? theme.deny : theme.accent, fontSize: 15 }}>{children}</Text>
    </Pressable>
  );
}

export function Button({
  label,
  onPress,
  danger,
  filled,
  disabled,
  busy,
}: {
  label: string;
  onPress: () => void;
  danger?: boolean;
  filled?: boolean;
  disabled?: boolean;
  /** Shows a spinner in place of the label, and takes no taps. */
  busy?: boolean;
}) {
  const theme = useTheme();
  const color = danger ? theme.deny : theme.accent;
  const text = filled ? theme.onFill : color;
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled: !!disabled || !!busy, busy: !!busy }}
      disabled={disabled || busy}
      onPress={onPress}
      style={({ pressed }) => [
        styles.button,
        { borderColor: color, backgroundColor: filled ? color : "transparent" },
        disabled ? styles.disabled : null,
        pressed ? styles.pressed : null,
      ]}
    >
      {busy ? <ActivityIndicator color={text} /> : <Text style={[styles.buttonText, { color: text }]}>{label}</Text>}
    </Pressable>
  );
}

/** One of several choices, of which one is taken. */
export function Chip({ label, selected, disabled, onPress }: { label: string; selected: boolean; disabled?: boolean; onPress: () => void }) {
  const theme = useTheme();
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ selected, disabled: !!disabled }}
      disabled={disabled}
      onPress={onPress}
      style={[
        styles.chip,
        { borderColor: theme.border, backgroundColor: selected ? theme.accent : theme.card },
        disabled && !selected ? styles.disabled : null,
      ]}
    >
      <Text style={{ color: selected ? theme.onFill : theme.text }}>{label}</Text>
    </Pressable>
  );
}

/** A text field styled like the rest of the control centre. */
export function Field(props: TextInputProps) {
  const theme = useTheme();
  return (
    <TextInput
      placeholderTextColor={theme.muted}
      autoCapitalize="none"
      autoCorrect={false}
      {...props}
      style={[styles.field, { color: theme.text, borderColor: theme.border, backgroundColor: theme.card }, props.style]}
    />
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
  [s >= 3600 ? `${Math.floor(s / 3600)} h` : "", s < 3600 || s % 3600 >= 60 ? `${Math.max(1, Math.floor((s % 3600) / 60))} min` : ""].filter(Boolean).join(" ");

export const styles = StyleSheet.create({
  screen: { padding: 20, gap: 8 },
  heading: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginTop: 16 },
  banner: { padding: 12, fontSize: 14, borderRadius: 10, overflow: "hidden" },
  row: { flexDirection: "row", alignItems: "center", gap: 12, paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  grow: { flex: 1, gap: 2 },
  title: { fontSize: 16 },
  button: { marginTop: 8, paddingVertical: 14, borderRadius: 12, borderWidth: 1.5, alignItems: "center", minHeight: 50, justifyContent: "center" },
  buttonText: { fontSize: 16, fontWeight: "600" },
  chip: { paddingHorizontal: 14, minHeight: 44, justifyContent: "center", borderRadius: 22, borderWidth: StyleSheet.hairlineWidth },
  link: { minHeight: 44, justifyContent: "center" },
  field: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16 },
  disabled: { opacity: 0.4 },
  pressed: { opacity: 0.6 },
});

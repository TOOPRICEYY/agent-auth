import { CameraView, useCameraPermissions } from "expo-camera";
import { useFocusEffect } from "expo-router";
import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { AccessibilityInfo, ActivityIndicator, Linking, Pressable, StyleSheet, Text, TextInput, View } from "react-native";

import { useOutbox } from "@/approvals/deliverAnswer";
import { dismissAnswer, outcomeText } from "@/approvals/outbox";
import { type Gone, goHome } from "@/approvals/useRequest";
import { pageLine } from "@/fill/ask";
import { codeFrom, codeOfAnother } from "@/otp/capture";
import { type Pairing, computerLabel } from "@/storage/pairingStore";

import { ago } from "./controls";
import { useTheme } from "./theme";

/** The parts every request screen is built from, so the five look and behave the same. */

export function ActionButton(props: {
  color: string;
  label: string;
  onPress: () => void;
  outline?: boolean;
  disabled?: boolean;
  small?: boolean;
  busy?: boolean;
  /** How far the text may grow with the phone's text size, where the button has to share a small space. */
  maxScale?: number;
}) {
  const theme = useTheme();
  const text = props.outline ? props.color : theme.onFill;
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={props.label}
      accessibilityState={{ disabled: !!props.disabled, busy: !!props.busy }}
      disabled={props.disabled}
      onPress={props.onPress}
      style={({ pressed }) => [
        props.small ? rs.smallButton : rs.button,
        props.outline ? { borderColor: props.color, borderWidth: 1.5 } : { backgroundColor: props.color },
        props.disabled ? rs.disabled : null,
        pressed ? rs.pressed : null,
      ]}
    >
      {props.busy ? <ActivityIndicator color={text} /> : <Text maxFontSizeMultiplier={props.maxScale} numberOfLines={props.maxScale ? 2 : undefined} style={[props.small ? rs.smallButtonText : rs.buttonText, { color: text }]}>{props.label}</Text>}
    </Pressable>
  );
}

export function Centered({ children }: { children: ReactNode }) {
  const theme = useTheme();
  return <View style={[rs.centered, { backgroundColor: theme.bg }]}>{children}</View>;
}

export function Loading() {
  return (
    <Centered>
      <ActivityIndicator />
    </Centered>
  );
}

const GONE_TEXT: Record<Gone, { title: string; body: string }> = {
  expired: { title: "Too late", body: "This request ran out of time. If the agent still needs it, it will ask again." },
  answered: { title: "No longer waiting", body: "This request was answered on another device, the page went on without it, or the agent stopped waiting for it." },
  missing: { title: "Nothing to answer", body: "This request has expired or was withdrawn." },
  unsure: { title: "Not confirmed", body: "The request closed before this phone heard back. Check on the computer whether it went through." },
};

export function GoneView({ id, why }: { id: string; why: Gone }) {
  const theme = useTheme();
  // Answered here, and the answer did not make it: that is the news, not that time ran out since.
  const lost = useOutbox().find((a) => a.id === id && a.state !== "sending");
  if (lost) {
    return (
      <Centered>
        <Text style={[rs.title, { color: theme.deny }]}>{lost.state === "unsure" ? "Not confirmed" : "Your answer did not arrive"}</Text>
        <Text style={[rs.body, { color: theme.text }]}>{outcomeText({ ...lost, expiresAt: 0 }, 1)}</Text>
        <ActionButton
          color={theme.accent}
          label="Back to requests"
          onPress={() => {
            dismissAnswer(id);
            goHome();
          }}
        />
      </Centered>
    );
  }
  return (
    <Centered>
      <Text style={[rs.title, { color: theme.text }]}>{GONE_TEXT[why].title}</Text>
      <Text style={[rs.body, { color: theme.muted }]}>{GONE_TEXT[why].body}</Text>
      <ActionButton color={theme.accent} label="Back to requests" onPress={goHome} />
    </Centered>
  );
}

export function UnreachableView({ computers, onRetry }: { computers: string[]; onRetry: () => void }) {
  const theme = useTheme();
  return (
    <Centered>
      <Text style={[rs.title, { color: theme.text }]}>Can&apos;t reach {computers.join(" or ")}</Text>
      <Text style={[rs.body, { color: theme.muted }]}>
        The request may still be waiting. Check this phone&apos;s connection, and that Tailscale is on if your computer
        uses it.
      </Text>
      <ActionButton color={theme.accent} label="Try again" onPress={onRetry} />
      <ActionButton color={theme.accent} outline label="Back to requests" onPress={goHome} />
    </Centered>
  );
}

/** The screen after an answer went out. Good news closes itself; anything to read waits for Done. */
export function SentView({ title, body, autoClose }: { title: string; body?: string; autoClose?: boolean }) {
  const theme = useTheme();
  // Only while it is the screen in front: closing goes back to the list, and
  // would take a request that has just been opened on top of this one with it.
  // Uncovered again it has nothing left to say, and would read as if that
  // other request had been answered.
  const shown = useRef(false);
  useAnnounce(body ? `${title}. ${body}` : title);
  useFocusEffect(
    useCallback(() => {
      if (!autoClose) return;
      const timer = setTimeout(goHome, shown.current ? 0 : 1500);
      shown.current = true;
      return () => clearTimeout(timer);
    }, [autoClose]),
  );
  return (
    <Centered>
      <Text style={[rs.title, { color: theme.text }]}>{title}</Text>
      {body ? <Text style={[rs.body, { color: theme.muted }]}>{body}</Text> : null}
      <ActionButton color={theme.accent} label="Done" onPress={goHome} />
    </Centered>
  );
}

export const clock = (seconds: number): string => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;

/** How long is left, and how long ago it was asked: with minutes to answer, an old request may no longer be wanted. */
export function ExpiryLabel({ secondsLeft, askedAt }: { secondsLeft: number; askedAt: number }) {
  const theme = useTheme();
  return (
    <Text style={[rs.small, { color: secondsLeft <= 30 ? theme.deny : theme.muted, textAlign: "center" }]}>
      Asked {ago(askedAt)} · expires in {clock(secondsLeft)}
    </Text>
  );
}

/** Which computer is asking, by the name the person knows it by. */
export function FromComputer({ pairing, agent }: { pairing: Pairing; agent?: { client: string; session?: string } }) {
  const theme = useTheme();
  return (
    <Text style={[rs.small, { color: theme.muted }]}>
      Computer: {computerLabel(pairing)}
      {agent ? ` · asked by ${agent.client}${agent.session ? `, session “${agent.session}”` : ""}` : ""}
    </Text>
  );
}

/** Has VoiceOver say what just appeared. iOS does not do that for the "alert" role. */
export function useAnnounce(text: string | null) {
  useEffect(() => {
    if (text) AccessibilityInfo.announceForAccessibility(text);
  }, [text]);
}

export function ErrorText({ text, maxScale }: { text: string | null; maxScale?: number }) {
  const theme = useTheme();
  useAnnounce(text);
  return text ? (
    <Text accessibilityRole="alert" maxFontSizeMultiplier={maxScale} style={[rs.body, { color: theme.deny }]}>
      {text}
    </Text>
  ) : null;
}

/** After Face ID, until the relay has the answer. Without it the spinner reads as "done, closing". */
export function SendingLabel({ id, maxScale }: { id: string; maxScale?: number }) {
  const theme = useTheme();
  const answer = useOutbox().find((a) => a.id === id && a.state === "sending");
  const text = answer
    ? `Sending to ${answer.computer}. Not ${{ approve: "approved", deny: "denied", text: "asked for", pick: "chosen" }[answer.verdict]} yet, keep this open.`
    : null;
  useAnnounce(text);
  return text ? (
    <Text accessibilityRole="alert" maxFontSizeMultiplier={maxScale} style={[rs.body, { color: theme.text }]}>
      {text}
    </Text>
  ) : null;
}

export function Card({ children, tone }: { children: ReactNode; tone?: "plain" | "accent" | "warn" | "ok" }) {
  const theme = useTheme();
  const border = tone === "accent" ? theme.accent : tone === "warn" ? theme.deny : tone === "ok" ? theme.approve : theme.border;
  return <View style={[rs.card, { backgroundColor: tone === "warn" ? theme.warnBg : theme.card, borderColor: border }]}>{children}</View>;
}

/**
 * The reason a request came with, in the asker's own words, right above the buttons, so that they are on screen
 * when the person answers. Set larger than the text around them because they
 * are the only part that says what this request is for.
 */
export function ReasonCard({ reason, label = "The agent says (unverified)" }: { reason: string | undefined; label?: string }) {
  const theme = useTheme();
  const said = pageLine(reason);
  return (
    <Card tone="warn">
      <Text style={[rs.label, { color: theme.warnText }]}>{label}</Text>
      <Text style={[rs.body, rs.left, said ? rs.said : null, { color: theme.warnText }]} selectable>
        {said ? `“${said}”` : "No reason was given."}
      </Text>
    </Card>
  );
}

/** In place of Approve, on a phone that holds no key for this login (approvals/decide.ts, lacksKeys). */
export function NoKeysCard() {
  const theme = useTheme();
  return (
    <Card tone="warn">
      <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
        This phone cannot unlock this login, so it cannot approve it. Answer on the device that can. To let this phone
        do it too, confirm it there: open the computer, then Devices, and choose this phone.
      </Text>
    </Card>
  );
}

export const isCode = (otp: string) => /^\d{4,10}$/.test(otp);

/**
 * Takes in what was typed or pasted where a code goes. A message that names
 * another website is not used, and `foreign` then says which one it named.
 */
export function useCodeEntry(origins: string[], onChange: (v: string) => void) {
  const [foreign, setForeign] = useState<string | null>(null);
  const enter = (text: string) => {
    const other = codeOfAnother(text, origins);
    setForeign(other);
    onChange(other ? "" : codeFrom(text));
  };
  return { enter, foreign };
}

export function ForeignCode({ domain }: { domain: string | null }) {
  return <ErrorText text={domain && `That message says its code is for ${domain}, not for this site, so it was not used. If this site asked for it, deny.`} />;
}

export function OtpInput({ value, onChange, origins }: { value: string; onChange: (v: string) => void; origins: string[] }) {
  const theme = useTheme();
  const { enter, foreign } = useCodeEntry(origins, onChange);
  return (
    <Card>
      <Text style={[rs.label, { color: theme.muted }]}>Code the site sent you</Text>
      <Text style={[rs.body, rs.left, { color: theme.text }]}>If the message names another site or app, deny.</Text>
      <ForeignCode domain={foreign} />
      <TextInput
        value={value}
        onChangeText={enter}
        keyboardType="number-pad"
        returnKeyType="done"
        textContentType="oneTimeCode"
        autoComplete="sms-otp"
        placeholder="123456"
        placeholderTextColor={theme.muted}
        accessibilityLabel="Code the site sent you"
        style={[rs.otp, { color: theme.text, borderColor: theme.border }]}
      />
      <Text style={[rs.small, { color: theme.muted }]}>
        If the keyboard does not offer it, copy the whole message and paste it here. iPhone keeps some codes for the site&apos;s own page.
      </Text>
    </Card>
  );
}

/** The code a request asks for: worked out by this phone if it holds the login's seed, with typing one as the way out. */
export function CodeCard(props: { own: boolean; typing: boolean; onType: () => void; value: string; onChange: (v: string) => void; origins: string[] }) {
  const theme = useTheme();
  if (!props.own || props.typing) return <OtpInput value={props.value} onChange={props.onChange} origins={props.origins} />;
  return (
    <Card>
      <Text style={[rs.label, { color: theme.muted }]}>Authenticator code</Text>
      <Text style={[rs.body, rs.left, { color: theme.text }]}>
        This phone works out the code when you approve, and sends that one code. What makes the codes stays here.
      </Text>
      <Pressable accessibilityRole="button" onPress={props.onType} hitSlop={10}>
        <Text style={[rs.small, { color: theme.accent }]}>Type a code instead</Text>
      </Pressable>
    </Card>
  );
}

/**
 * A QR scan as one step of a request screen: asks for the camera, says what to
 * do when the camera was refused for good, and hands each code to `onScan`
 * once. `onScan` throws to say the code could not be read; the scan resumes.
 */
export function useScanner(onScan: (data: string) => void | Promise<void>) {
  const [permission, requestPermission] = useCameraPermissions();
  const [scanning, setScanning] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [refused, setRefused] = useState(false);
  const handled = useRef(false);

  const start = async () => {
    handled.current = false;
    setProblem(null);
    const now = permission?.granted ? permission : await requestPermission();
    if (now.granted) setScanning(true);
    else setRefused(true);
  };

  const scanned = async (data: string) => {
    if (handled.current) return;
    handled.current = true;
    try {
      await onScan(data);
      setScanning(false);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : "The code could not be read.");
      // Give the message a moment before the same code is read again.
      setTimeout(() => (handled.current = false), 2000);
    }
  };

  return { scanning: scanning && !!permission?.granted, start, stop: () => setScanning(false), scanned, problem, refused };
}

export function ScannerView({ scanner, hint }: { scanner: ReturnType<typeof useScanner>; hint: string }) {
  const theme = useTheme();
  return (
    <View style={rs.fill}>
      <CameraView
        style={rs.fill}
        facing="back"
        barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
        onBarcodeScanned={({ data }) => void scanner.scanned(data)}
      />
      <View style={[rs.panel, { backgroundColor: theme.card }]}>
        <Text style={[rs.body, { color: scanner.problem ? theme.deny : theme.text }]}>{scanner.problem ?? hint}</Text>
        <ActionButton color={theme.accent} outline label="Cancel" onPress={scanner.stop} />
      </View>
    </View>
  );
}

/** The button that starts a scan, and what to do when the camera is switched off for this app. */
export function ScanButton({ scanner, label, disabled }: { scanner: ReturnType<typeof useScanner>; label: string; disabled?: boolean }) {
  const theme = useTheme();
  return (
    <>
      <ActionButton color={theme.accent} label={label} disabled={disabled} onPress={() => void scanner.start()} />
      <CameraRefused scanner={scanner} />
    </>
  );
}

export function CameraRefused({ scanner }: { scanner: ReturnType<typeof useScanner> }) {
  const theme = useTheme();
  if (!scanner.refused) return null;
  return (
    <>
      <Text style={[rs.small, { color: theme.deny }]}>
        The camera is switched off for agent-auth, so the code cannot be scanned. Turn it on in Settings.
      </Text>
      <ActionButton color={theme.accent} outline label="Open Settings" onPress={() => void Linking.openSettings()} />
    </>
  );
}

export const rs = StyleSheet.create({
  fill: { flex: 1 },
  scroll: { padding: 20, gap: 14 },
  centered: { flex: 1, alignItems: "center", justifyContent: "center", padding: 24, gap: 16 },
  panel: { padding: 20, gap: 12 },
  title: { fontSize: 24, fontWeight: "700", textAlign: "center" },
  origin: { fontSize: 24, fontWeight: "700" },
  code: { fontSize: 44, fontWeight: "700", letterSpacing: 8, textAlign: "center", fontVariant: ["tabular-nums"] },
  label: { fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5 },
  body: { fontSize: 16, textAlign: "center" },
  left: { textAlign: "left" },
  bold: { fontWeight: "700" },
  said: { fontSize: 19, lineHeight: 26, fontWeight: "600" },
  small: { fontSize: 13 },
  card: { padding: 16, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, gap: 8 },
  otp: { fontSize: 28, letterSpacing: 6, borderWidth: 1, borderRadius: 10, padding: 12, textAlign: "center" },
  button: { paddingVertical: 15, borderRadius: 12, alignItems: "center", alignSelf: "stretch", minHeight: 50, justifyContent: "center" },
  buttonText: { fontSize: 17, fontWeight: "600", textAlign: "center" },
  smallButton: { paddingVertical: 10, paddingHorizontal: 12, borderRadius: 10, alignItems: "center", minHeight: 44, justifyContent: "center" },
  smallButtonText: { fontSize: 14, fontWeight: "600" },
  disabled: { opacity: 0.4 },
  pressed: { opacity: 0.6 },
});

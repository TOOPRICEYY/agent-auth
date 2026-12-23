import { useState } from "react";
import { Pressable, StyleSheet, Text, TextInput, View } from "react-native";

import { type Typed, isCodeBox, pageLine, pageText } from "@/fill/ask";
import { codeFrom } from "@/otp/capture";
import type { ChosenFields, PageAsk } from "@/protocol/types";
import { Card, rs } from "@/ui/request";
import { useReveal } from "@/ui/RequestFrame";
import { useTheme } from "@/ui/theme";

/** Words the page wrote, set off by a bar so that they cannot pass for this app's. */
function PageWords({ children }: { children: string }) {
  const theme = useTheme();
  return (
    <View style={[styles.quote, { borderColor: theme.muted }]}>
      <Text style={[rs.body, rs.left, { color: theme.text }]} selectable>
        {children}
      </Text>
    </View>
  );
}

const HEADING: Record<string, string> = {
  ways: "The page asks how to go on",
  code: "The page asks for a code",
  question: "The page asks a question",
  wait: "The page waits for you in another app",
};

interface AskProps {
  ask: PageAsk;
  site: string;
  /** This phone works out the code itself, unless the person would rather type one. */
  own: boolean;
  onType: () => void;
  typed: Typed;
  onChange: (typed: Typed) => void;
  picked: string | null;
  onPick: (id: string | null) => void;
  disabled: boolean;
}

/** One step of a sign-in as the page puts it: its words, a number to match, ways to pick from, boxes to fill in. */
export function AskCard({ ask, site, own, onType, typed, onChange, picked, onPick, disabled }: AskProps) {
  const theme = useTheme();
  const says = pageText(ask.says);
  const show = pageLine(ask.show);
  const inputs = ask.inputs ?? [];
  const choices = ask.choices ?? [];
  const elsewhere = ask.kind === "wait" || show !== "";
  return (
    <Card tone="accent">
      <Text style={[rs.body, rs.left, rs.bold, { color: theme.text }]}>{HEADING[ask.kind] ?? "The page asks for something"}</Text>
      {show ? (
        <Text style={[rs.code, { color: theme.text, letterSpacing: 4 }]} accessibilityLabel={`The number to match is ${show}`} selectable>
          {show}
        </Text>
      ) : null}
      {elsewhere ? (
        <Text style={[rs.body, rs.left, { color: theme.text }]}>
          Open the site&apos;s own app, on this phone or wherever you have it
          {show ? ", choose or type this number there, and approve the sign-in." : ", and approve the sign-in there."}
        </Text>
      ) : null}
      {says ? (
        <>
          <Text style={[rs.small, { color: theme.muted }]}>In the words of {site}, not checked:</Text>
          <PageWords>{says}</PageWords>
        </>
      ) : null}

      {inputs.length > 0 && own ? (
        <>
          <Text style={[rs.body, rs.left, { color: theme.text }]}>
            This phone works out the code when you approve, and sends that one code. What makes the codes stays here.
          </Text>
          <Pressable accessibilityRole="button" onPress={onType} hitSlop={10}>
            <Text style={[rs.small, { color: theme.accent }]}>Type it instead</Text>
          </Pressable>
        </>
      ) : (
        inputs.map((input) => (
          <AnswerBox
            key={input.id}
            input={input}
            code={isCodeBox(ask)}
            value={typed[input.id] ?? ""}
            onChange={(value) => onChange({ ...typed, [input.id]: value })}
          />
        ))
      )}

      {choices.length > 0 ? (
        <>
          <Text style={[rs.small, { color: theme.muted }]}>
            {inputs.length > 0 ? "Or pick another way the page offers:" : "What the page offers, in its own words:"}
          </Text>
          {choices.map((choice) => {
            const on = picked === choice.id;
            const small = pageText(choice.says);
            return (
              <Pressable
                key={choice.id}
                accessibilityRole="radio"
                accessibilityState={{ checked: on, disabled }}
                disabled={disabled}
                onPress={() => onPick(on ? null : choice.id)}
                style={[
                  styles.choice,
                  { borderColor: on ? theme.accent : theme.border, borderWidth: on ? 2 : 1, backgroundColor: theme.bg },
                ]}
              >
                <View style={[styles.dot, { borderColor: on ? theme.accent : theme.muted }]}>
                  {on ? <View style={[styles.dotOn, { backgroundColor: theme.accent }]} /> : null}
                </View>
                <View style={styles.grow}>
                  <Text style={[rs.body, rs.left, rs.bold, { color: theme.text }]}>“{pageLine(choice.label) || "no name"}”</Text>
                  {small ? <Text style={[rs.small, { color: theme.text }]}>{small}</Text> : null}
                </View>
              </Pressable>
            );
          })}
        </>
      ) : null}
    </Card>
  );
}

function AnswerBox(props: { input: NonNullable<PageAsk["inputs"]>[number]; code: boolean; value: string; onChange: (v: string) => void }) {
  const theme = useTheme();
  const { input, code, value, onChange } = props;
  const [shown, setShown] = useState(false);
  const reveal = useReveal();
  const label = pageLine(input.label) || "Answer";
  const hidden = !!input.secret && !shown;
  const max = input.max_length ?? 64;
  return (
    <View style={styles.box}>
      <Text style={[rs.body, rs.left, { color: theme.text }]}>“{label}”</Text>
      <View style={[styles.row, { borderColor: theme.muted, backgroundColor: theme.bg }]}>
        <TextInput
          value={value}
          // A whole message can be pasted where a code goes, so that box is not cut short before the code is found in it.
          onChangeText={(t) => onChange(code ? codeFrom(t).slice(0, max) : t)}
          onFocus={reveal}
          maxLength={code ? undefined : max}
          secureTextEntry={hidden}
          keyboardType={input.keyboard === "number" ? "number-pad" : "default"}
          textContentType={code ? "oneTimeCode" : "none"}
          autoComplete={code ? "sms-otp" : "off"}
          autoCapitalize="none"
          autoCorrect={false}
          spellCheck={false}
          accessibilityLabel={label}
          style={[styles.input, code ? styles.code : null, { color: theme.text }]}
        />
        {input.secret ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={`${shown ? "Hide" : "Show"} ${label}`}
            hitSlop={10}
            onPress={() => setShown(!shown)}
            style={styles.reveal}
          >
            <Text style={{ color: theme.accent, fontSize: 16 }}>{shown ? "Hide" : "Show"}</Text>
          </Pressable>
        ) : null}
      </View>
      {code ? (
        <Text style={[rs.small, { color: theme.muted }]}>
          If the keyboard does not offer the code, copy the whole message and paste it here.
        </Text>
      ) : null}
    </View>
  );
}

const PART: Record<string, string> = { username: "Your username", password: "Your password", code: "The code" };

/** Which boxes the agent chose, so that a password headed for the wrong one can be seen and stopped. */
export function FieldsCard({ fields }: { fields: ChosenFields }) {
  const theme = useTheme();
  const color = fields.differs ? theme.warnText : theme.text;
  return (
    <Card tone={fields.differs ? "warn" : "plain"}>
      <Text style={[rs.body, rs.left, rs.bold, { color }]}>
        {fields.differs ? "The agent chose where this goes, and agent-auth would have chosen differently." : "The agent chose where this goes"}
      </Text>
      {fields.parts.map((part, i) => {
        const label = pageLine(part.label);
        const what = PART[part.what] ?? `“${pageLine(part.what)}”`;
        return (
          <Text key={i} style={[rs.body, rs.left, { color }]}>
            •{" "}
            {part.what === "button"
              ? `Then Chrome presses ${label ? `“${label}”` : "a button the page gives no name"}`
              : `${what} goes into ${label ? `the box “${label}”` : "a box the page gives no name"}`}
          </Text>
        );
      })}
      {fields.differs ? (
        <Text style={[rs.body, rs.left, { color }]}>If a box looks wrong for what goes into it, deny.</Text>
      ) : (
        <Text style={[rs.small, { color: theme.muted }]}>
          agent-auth would have chosen the same. The names in quotes are the page&apos;s.
        </Text>
      )}
    </Card>
  );
}

const styles = StyleSheet.create({
  grow: { flex: 1, gap: 4 },
  quote: { borderLeftWidth: 3, paddingLeft: 10 },
  choice: { flexDirection: "row", gap: 12, borderRadius: 10, padding: 12, minHeight: 48 },
  dot: { width: 22, height: 22, borderRadius: 11, borderWidth: 2, alignItems: "center", justifyContent: "center" },
  dotOn: { width: 12, height: 12, borderRadius: 6 },
  box: { gap: 6 },
  row: { flexDirection: "row", alignItems: "center", borderWidth: 1, borderRadius: 10 },
  input: { flex: 1, minWidth: 0, fontSize: 18, padding: 12, minHeight: 48 },
  code: { fontSize: 26, letterSpacing: 5, textAlign: "center" },
  reveal: { paddingHorizontal: 14, minHeight: 44, justifyContent: "center" },
});

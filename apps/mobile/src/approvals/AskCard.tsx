import { useState } from "react";
import { Pressable, StyleSheet, Text, TextInput, View } from "react-native";

import { type Typed, asksPrivate, isCodeBox, isMatchNumber, own, pageLine, pageText, soundsLikeChange } from "@/fill/ask";
import type { ChosenFields, PageAsk } from "@/protocol/types";
import { Card, ForeignCode, rs, useCodeEntry } from "@/ui/request";
import { useReveal } from "@/ui/reveal";
import { useTheme } from "@/ui/theme";

/** Words the page wrote, set off by a bar so that they cannot pass for this app's. */
export function PageWords({ children, small }: { children: string; small?: boolean }) {
  const theme = useTheme();
  return (
    <View style={[styles.quote, { borderColor: theme.muted }]}>
      <Text style={[small ? rs.small : rs.body, rs.left, { color: theme.text }]} selectable={!small}>
        {children}
      </Text>
    </View>
  );
}

const HEADING: Record<string, string> = {
  ways: "The page asks how to go on",
  code: "The page asks for a code",
  question: "The page asks a question",
  wait: "The page waits for you to do something elsewhere",
};

interface AskProps {
  ask: PageAsk;
  /** The addresses a code may be for: the page's and the login's. */
  origins: string[];
  site: string;
  /** This phone works out the code itself, unless the person would rather type one. */
  own: boolean;
  onType: () => void;
  typed: Typed;
  onChange: (typed: Typed) => void;
  picked: string | null;
  onPick: (id: string | null) => void;
  disabled: boolean;
  /** Put the cursor into the box for a code right away: iPhone then offers a texted one without a tap. */
  focus: boolean;
  /** A code came in whole, not typed. */
  onFilled?: () => void;
}

/** One step of a sign-in as the page puts it: its words, a number to match, ways to pick from, boxes to fill in. */
export function AskCard({ ask, site, origins, own: works, onType, typed, onChange, picked, onPick, disabled, focus, onFilled }: AskProps) {
  const theme = useTheme();
  const show = pageLine(ask.show);
  const number = isMatchNumber(show);
  const says = pageText(ask.says);
  const inputs = ask.inputs ?? [];
  const choices = ask.choices ?? [];
  const bare = inputs.length === 0 && choices.length === 0;
  const waits = ask.kind === "wait" || number;
  const plain = [rs.body, rs.left, { color: theme.text }];
  const note = [rs.small, { color: theme.muted }];
  // Before the boxes, where it is read in time.
  const warning =
    inputs.length > 0 && !works ? (
      <Text style={plain}>
        {asksPrivate(ask) ? <Text style={[rs.bold, { color: theme.deny }]}>This page asks for something private. Deny unless you are sure why. </Text> : null}
        <Text style={rs.bold}>Never type your iPhone passcode, a card PIN, your Social Security number, or a password or code of another site here.</Text> agent-auth
        never asks for them.
      </Text>
    ) : null;
  return (
    <Card tone="accent">
      <Text accessibilityRole="header" style={[plain, rs.bold]}>
        {own(HEADING, ask.kind) ?? "The page asks for something"}
      </Text>
      {number ? (
        <>
          <Text style={note}>Number shown by {site}:</Text>
          <Text style={[rs.code, { color: theme.text, letterSpacing: 4 }]} accessibilityLabel={`The number to match is ${show}`} selectable>
            {show}
          </Text>
        </>
      ) : null}
      {waits ? (
        <>
          <Text style={plain}>
            {number
              ? "Open the site's own app, on this phone or wherever you have it, choose or type this number, and approve there."
              : "Do what the page says below, such as approving in the site's own app, or opening a link it sent you."}
          </Text>
          <Text style={[plain, rs.bold]}>
            Do that only if you expected this and it is about the same site and sign-in. If not, deny here and there.
          </Text>
        </>
      ) : bare ? (
        <Text style={[plain, rs.bold]}>
          The page wants something done elsewhere, and agent-auth cannot tell what. Do it only if you expected it and it is about this same
          site and sign-in. If not, deny.
        </Text>
      ) : null}
      {bare ? (
        <Text style={plain}>What you do there is what signs Chrome in. The button below only tells Chrome to go on, and sends nothing of yours.</Text>
      ) : waits ? (
        <Text style={plain}>Once that is done, the page should go on by itself and this request closes.</Text>
      ) : null}
      {says || (show && !number) ? (
        <>
          <Text style={note}>In the words of {site}, not checked:</Text>
          {show && !number ? <PageWords>{show}</PageWords> : null}
          {says ? <PageWords>{says}</PageWords> : null}
        </>
      ) : null}
      {ask.cut ? <Text style={note}>The page said more than fits here.</Text> : null}

      {warning}
      {inputs.length > 0 ? (
        <Text style={note}>
          {works ? "The box, by the page's name for it:" : inputs.length > 1 ? "Its boxes, by the page's names for them:" : "Its box, by the page's name for it:"}
        </Text>
      ) : null}
      {inputs.length > 0 && works ? (
        <>
          <PageWords>{pageLine(inputs[0].label) || "no name"}</PageWords>
          <Text style={plain}>
            This phone works out the code when you approve, and sends that one code. What makes the codes stays here.
          </Text>
          <Pressable accessibilityRole="button" onPress={onType} hitSlop={14}>
            <Text style={[rs.small, { color: theme.accent }]}>Type it instead</Text>
          </Pressable>
        </>
      ) : (
        inputs.map((input) => (
          <AnswerBox
            key={input.id}
            input={input}
            code={isCodeBox(ask)}
            focus={focus && isCodeBox(ask)}
            value={own(typed, input.id) ?? ""}
            origins={origins}
            onFilled={onFilled}
            onChange={(value) => onChange({ ...typed, [input.id]: value })}
          />
        ))
      )}

      {choices.length > 0 ? (
        <>
          <Text style={plain}>
            Your pick is pressed on the page and can change your account, so read all of it.
          </Text>
          <Text style={note}>{inputs.length > 0 ? "Or, instead of typing, pick what else the page offers, in its own words:" : "What the page offers, in its own words:"}</Text>
          {choices.map((choice) => {
            const on = picked === choice.id;
            const small = pageText(choice.says);
            const label = pageLine(choice.label) || "no name";
            return (
              <Pressable
                key={choice.id}
                accessibilityRole="radio"
                accessibilityLabel={`The page offers: ${label}`}
                accessibilityHint={small ? `The page adds: ${small}` : undefined}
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
                  <Text style={[plain, rs.bold]}>“{label}”</Text>
                  {soundsLikeChange(choice) ? (
                    <Text style={[rs.small, rs.bold, { color: theme.deny }]}>This sounds like a change to your account, not a way to sign in.</Text>
                  ) : null}
                  {small ? <PageWords small>{small}</PageWords> : null}
                </View>
              </Pressable>
            );
          })}
          <Text style={note}>Nothing else of yours is sent, and this phone asks again for whatever comes next.</Text>
        </>
      ) : null}
    </Card>
  );
}

function AnswerBox(props: { input: NonNullable<PageAsk["inputs"]>[number]; code: boolean; focus: boolean; origins: string[]; value: string; onChange: (v: string) => void; onFilled?: () => void }) {
  const theme = useTheme();
  const { input, code, value, onChange } = props;
  const [shown, setShown] = useState(false);
  const reveal = useReveal();
  const max = input.max_length ?? 64;
  const { enter, foreign } = useCodeEntry(props.origins, value, onChange, props.onFilled, max);
  const label = pageLine(input.label) || "no name";
  const hidden = !!input.secret && !shown;
  return (
    <View style={styles.box}>
      <PageWords>{label}</PageWords>
      <ForeignCode domain={foreign} />
      <View style={[styles.row, { borderColor: theme.muted, backgroundColor: theme.bg }]}>
        <TextInput
          value={value}
          // Cut to length here and not by the box itself, which would do it before the code is found in a pasted
          // message, or before the spaces that came along are dropped.
          onChangeText={(t) => (code ? enter(t) : onChange((input.secret ? t : t.trimStart()).slice(0, max)))}
          autoFocus={props.focus}
          onFocus={reveal}
          secureTextEntry={hidden}
          keyboardType={input.keyboard === "number" ? "number-pad" : "default"}
          // Also puts a Done key above the number pad, which has none of its own.
          returnKeyType="done"
          textContentType={code ? "oneTimeCode" : "none"}
          autoComplete={code ? "sms-otp" : "off"}
          autoCapitalize="none"
          autoCorrect={false}
          spellCheck={false}
          accessibilityLabel={`The page calls this box: ${label}`}
          style={[styles.input, code ? styles.code : null, { color: theme.text }]}
        />
        {input.secret ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={shown ? "Hide what you typed" : "Show what you typed"}
            hitSlop={10}
            onPress={() => setShown(!shown)}
            style={styles.reveal}
          >
            <Text style={{ color: theme.accent, fontSize: 16 }}>{shown ? "Hide" : "Show"}</Text>
          </Pressable>
        ) : null}
      </View>
      {code ? (
        <Text style={[rs.small, { color: theme.muted }]}>If the keyboard does not offer the code, copy the whole message and paste it here.</Text>
      ) : null}
    </View>
  );
}

const PART: Record<string, string> = {
  username: "Your username goes into the box the page calls:",
  password: "Your password goes into the box the page calls:",
  code: "The code goes into the box the page calls:",
  button: "Then Chrome presses this, which sends or publishes what is in the boxes:",
};

const rank = (what: string): number => ["button", "password"].indexOf(what);

/** Which boxes the agent chose, so that a password headed for the wrong one can be seen and stopped. */
export function FieldsCard({ fields }: { fields: ChosenFields }) {
  const theme = useTheme();
  const color = fields.differs ? theme.warnText : theme.text;
  // The password's box is the one that matters when something is off.
  const parts = fields.differs ? [...fields.parts].sort((a, b) => rank(b.what) - rank(a.what)) : fields.parts;
  return (
    <Card tone={fields.differs ? "warn" : "plain"}>
      <Text accessibilityRole="header" style={[rs.body, rs.left, rs.bold, { color }]}>
        {fields.differs ? "The agent wants your login in other boxes than agent-auth would use. Deny if your password would not go into a password box." : "Where it goes"}
      </Text>
      {parts.map((part, i) => (
        <View key={i} style={styles.part}>
          <Text style={[rs.small, { color }]}>{own(PART, part.what) ?? "Something else goes into what the page calls:"}</Text>
          <PageWords>{pageLine(part.label) || "no name"}</PageWords>
        </View>
      ))}
      {fields.differs !== false ? null : (
        <Text style={[rs.small, { color: theme.muted }]}>The agent chose these, and agent-auth would have chosen the same.</Text>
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
  part: { gap: 2 },
  box: { gap: 6 },
  row: { flexDirection: "row", alignItems: "center", borderWidth: 1, borderRadius: 10 },
  input: { flex: 1, minWidth: 0, fontSize: 18, padding: 12, minHeight: 48 },
  code: { fontSize: 26, letterSpacing: 5, textAlign: "center" },
  reveal: { paddingHorizontal: 14, minHeight: 44, justifyContent: "center" },
});

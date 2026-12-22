import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text, View } from "react-native";

import { OWNER_ONLY, explain, mayLoosen, useComputer, useRead, useWrite } from "@/admin/hooks";
import type { PromptRules, Status } from "@/admin/types";
import { Banner, Button, Chip, Heading, Row, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const CHOICES = [1, 8, 24, 72];
const WAITS = [0, 30, 60, 120, 300, 600];
const WITHIN = [60, 120, 300, 600, 900, 1800];
const waitWords = (s: number) => (s === 0 ? "No wait" : s < 60 || s % 60 ? `${s} seconds` : `${s / 60} minute${s === 60 ? "" : "s"}`);

interface Verify {
  intact: boolean;
  good_entries: number;
  total: number;
  head: string;
}

export default function Security() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const status = useRead<Status>(client, "status.get");
  const [verify, setVerify] = useState<Verify | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const write = useWrite(client);
  const owner = mayLoosen(client) && status.data?.you_are_owner !== false;
  const lockout = status.data?.lockout;
  // An older computer has no such setting, and says so by not listing it.
  const hasWait = !!status.data?.ops.includes("prompts.set");
  const prompts = useRead<PromptRules>(client, "prompts.get", undefined, hasWait);
  const wait = prompts.data?.unanswered_wait_s;
  const within = prompts.data?.answer_within_s;

  async function setWait(seconds: number) {
    const out = await write.run<PromptRules>(`Set the wait after an unanswered request to ${waitWords(seconds).toLowerCase()}`, "prompts.set", { unanswered_wait_s: seconds }, {
      done: seconds === 0 ? "The agent may ask again at once after a request nobody answered." : `After a request nobody answered, the agent now waits ${waitWords(seconds)}.`,
    });
    if (out) prompts.setData(out);
  }

  async function setWithin(seconds: number) {
    const out = await write.run<PromptRules>(`Let a request wait ${waitWords(seconds)} for an answer`, "prompts.set", { answer_within_s: seconds }, {
      done: `From the next request on, you have ${waitWords(seconds)} to answer.`,
    });
    if (out) prompts.setData(out);
  }

  async function act(prompt: string, op: string, args: Record<string, unknown>, done: string) {
    if (await write.run(prompt, op, args, { done })) await status.reload();
  }

  function lock() {
    Alert.alert("Lock agent-auth on this computer?", "Every sign-in is refused and every timed approval ends. The first approver paired with this computer can unlock early.", [
      { text: "Cancel", style: "cancel" },
      ...CHOICES.map((h) => ({
        text: h < 24 ? `${h} hour${h === 1 ? "" : "s"}` : `${h / 24} day${h === 24 ? "" : "s"}`,
        style: "destructive" as const,
        onPress: () => void act(`Lock agent-auth for ${h} h`, "security.lockout", { hours: h }, "Locked. Every sign-in is refused until the lock ends."),
      })),
    ]);
  }

  async function check() {
    setChecking(true);
    try {
      setVerify(await client!.read<Verify>("audit.verify"));
      setError(null);
    } catch (e) {
      setError(explain(e));
    } finally {
      setChecking(false);
    }
  }

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={status.loading && status.data !== undefined} onRefresh={status.reload} />}>
      <Banner text={status.error ?? write.error ?? error} />
      <Banner text={write.done} tone="ok" />
      <Heading>Lock</Heading>
      {lockout?.locked ? (
        <>
          <Row title="Locked" detail={`Until ${new Date(lockout.until * 1000).toLocaleString()}`} />
          {owner ? (
            <Button label="Unlock now" busy={write.busy} onPress={() => void act("Unlock agent-auth", "security.unlock", {}, "Unlocked. Sign-ins ask as usual again.")} />
          ) : (
            <Text style={{ color: theme.muted }}>{OWNER_ONLY} It can unlock early; otherwise the lock ends by itself.</Text>
          )}
        </>
      ) : (
        <>
          <Text style={{ color: theme.muted }}>Not locked. Sign-ins ask this phone as usual.</Text>
          <Button danger filled label="Lock everything…" busy={write.busy} onPress={lock} />
        </>
      )}

      {hasWait ? (
        <>
          {within === undefined ? null : (
            <>
              <Heading>Time to answer</Heading>
              <Text style={{ color: theme.muted }}>
                How long a sign-in request waits for you before it runs out. Confirming a new device always has 5 minutes.
                {owner ? "" : ` ${OWNER_ONLY} You can make the time shorter.`}
              </Text>
              <Seconds
                choices={WITHIN}
                value={within}
                min={prompts.data?.answer_min_s}
                max={prompts.data?.answer_max_s}
                allowed={(s) => !write.busy && (owner || s < within)}
                onPick={(s) => void setWithin(s)}
              />
            </>
          )}
          <Heading>When you miss a request</Heading>
          <Text style={{ color: theme.muted }}>
            How long the agent must wait before it can ask for the same account again, after a request nobody answered.
            {owner ? "" : ` ${OWNER_ONLY} You can make the wait longer.`}
          </Text>
          <Banner text={prompts.error} />
          <Seconds
            choices={WAITS}
            value={wait}
            min={prompts.data?.min_s}
            max={prompts.data?.max_s}
            allowed={(s) => !write.busy && wait !== undefined && (owner || s > wait)}
            onPick={(s) => void setWait(s)}
          />
        </>
      ) : null}

      <Heading>Audit log</Heading>
      <Text style={{ color: theme.muted }}>
        Each entry holds the hash of the one before it, so an edit or a deletion breaks the chain from that point on.
      </Text>
      <Button label="Verify the chain" busy={checking} onPress={() => void check()} />
      {verify ? (
        <Banner
          tone={verify.intact ? "ok" : "warn"}
          text={
            verify.intact
              ? `Intact: all ${verify.total} entries chain correctly. Latest entry ${verify.head.slice(0, 16)}…`
              : `Broken after entry ${verify.good_entries} of ${verify.total}. Something edited or removed the log there.`
          }
        />
      ) : null}

      <Heading>Keys</Heading>
      <Text style={{ color: theme.muted }}>
        Key rotation is not built yet. Until it is: to retire this phone's keys, pair a new phone, give it the vault keys
        (Settings › Show this phone's code), then unpair this one in Devices.
      </Text>
    </ScrollView>
  );
}

/** A setting in seconds, as a row of choices. A value set elsewhere that is not among them is shown too. */
function Seconds(props: {
  choices: number[];
  value: number | undefined;
  min?: number;
  max?: number;
  allowed: (seconds: number) => boolean;
  onPick: (seconds: number) => void;
}) {
  const { choices, value, min = 0, max = Infinity } = props;
  const all = value === undefined || choices.includes(value) ? choices : [...choices, value].sort((a, b) => a - b);
  return (
    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8, paddingVertical: 4 }}>
      {all
        .filter((s) => s === value || (s >= min && s <= max))
        .map((s) => (
          <Chip key={s} label={waitWords(s)} selected={s === value} disabled={s !== value && !props.allowed(s)} onPress={() => (s === value ? undefined : props.onPick(s))} />
        ))}
    </View>
  );
}

import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import { FlatList, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";

import { AdminClient } from "@/admin/client";
import { explain } from "@/admin/hooks";
import { elsewhere, otherAddresses, withAddress } from "@/import/address";
import { type Login, type ParsedExport, readExport } from "@/import/export";
import { Review } from "@/import/Review";
import { type Plan, planImport } from "@/import/run";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, computerLabel, loadPairings } from "@/storage/pairingStore";
import { Banner, Button, Field, Heading, LinkText, Row, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

import { available, isPending, onExport, receive } from "../modules/credential-exchange";

const bare = (origin: string) => origin.replace(/^https:\/\//, "");
const some = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
interface Picked {
  login: Login;
  from: string;
}
const keyOf = (l: Login) => `${l.origin}\n${l.label}`;

function holds(l: Login): string {
  return [l.password ? "password" : "", l.totp ? "authenticator code" : "", l.passkeys.length ? some(l.passkeys.length, "passkey") : ""]
    .filter(Boolean)
    .join(", ");
}

const MANAGERS = [
  {
    name: "Apple Passwords",
    steps: "Open Passwords, tap the … button, then Export Data to Another App. Choose what to send and pick agent-auth.",
  },
  {
    name: "1Password",
    steps: "Tap your account at the top left, then Settings, Advanced, Start Export. Pick agent-auth.",
  },
  {
    name: "Bitwarden",
    steps: "Tap Settings, Vault, Export vault, then Export vault to another app. Pick agent-auth.",
  },
];

/**
 * Import from another password manager (iOS Credential Exchange).
 *
 * The export lives in this screen's memory and nowhere else, and is gone when
 * the screen closes. Nothing is ticked to begin with: importing a login lets
 * the agent ask to use it, so each one is chosen. The computer is told only
 * about the chosen ones, and gets them already encrypted.
 */
export default function ImportScreen() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId?: string }>();
  const [pairings, setPairings] = useState<Pairing[] | undefined>(undefined);
  const [target, setTarget] = useState<string | undefined>(brokerId);
  const [data, setData] = useState<ParsedExport | null>(null);
  const [reading, setReading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  // The chosen logins while their addresses are being checked, each with the address the export gave.
  const [picked, setPicked] = useState<Picked[] | null>(null);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    void loadPairings().then(setPairings);
  }, []);

  const take = useCallback(async () => {
    if (!isPending()) return;
    setReading(true);
    setError(null);
    setPlan(null);
    setPicked(null);
    setChosen(new Set());
    try {
      setData(readExport(await receive()));
    } catch {
      setData(null);
      setError("The export could not be read. Start it again in the other app.");
    } finally {
      setReading(false);
    }
  }, []);
  useEffect(() => {
    void take();
    return onExport(() => void take());
  }, [take]);

  const pairing = pairings?.find((p) => p.brokerId === target) ?? (pairings?.length === 1 ? pairings[0] : undefined);
  const client = useMemo(() => (pairing ? new AdminClient(pairing) : undefined), [pairing]);

  async function check() {
    const identity = await loadIdentity();
    if (!picked || !client || !identity || checking) return;
    setChecking(true);
    setError(null);
    try {
      const me = { deviceId: identity.deviceId, publicKey: await identity.key.publicKey(), encPublicKey: await identity.key.encPublicKey() };
      setPlan(await planImport(client, me, picked.map((p) => p.login)));
    } catch (e) {
      setError(explain(e));
    } finally {
      setChecking(false);
    }
  }

  if (pairings === undefined || reading) {
    return (
      <View style={styles.screen}>
        <Text style={{ color: theme.muted }}>{reading ? "Reading the export…" : ""}</Text>
      </View>
    );
  }
  if (!data) return <HowTo error={error} brokerId={brokerId} />;
  if (!pairings.length) {
    return (
      <View style={styles.screen}>
        <Banner text="Pair a computer first, then export again." />
        <Button filled label="Pair a computer" onPress={() => router.replace("/pair")} />
      </View>
    );
  }
  if (!pairing || !client) {
    return (
      <ScrollView contentContainerStyle={styles.screen}>
        <Heading>Import to which computer?</Heading>
        {pairings.map((p) => (
          <Row key={p.brokerId} title={computerLabel(p)} onPress={() => setTarget(p.brokerId)} />
        ))}
        <Text style={{ color: theme.muted }}>Computers linked by sync share what you import.</Text>
      </ScrollView>
    );
  }
  if (plan) {
    return <Review key={pairing.brokerId} plan={plan} client={client} computer={computerLabel(pairing)} source={data.exporter} onBack={() => setPlan(null)} />;
  }
  if (picked) {
    return <Addresses picked={picked} onPicked={setPicked} error={error} busy={checking} onContinue={() => void check()} onBack={() => setPicked(null)} />;
  }
  return (
    <Picker
      data={data}
      chosen={chosen}
      onChosen={setChosen}
      onContinue={() => {
        setError(null);
        setPicked(data.logins.filter((l) => chosen.has(keyOf(l))).map((login) => ({ login, from: login.origin })));
      }}
    />
  );
}

function HowTo({ error, brokerId }: { error: string | null; brokerId?: string }) {
  const theme = useTheme();
  return (
    <ScrollView contentContainerStyle={styles.screen}>
      <Banner text={error} />
      {available() ? (
        <>
          <Text style={{ color: theme.text, fontSize: 16 }}>
            Start in the app that has your logins and send them here. Passwords, authenticator codes and passkeys come across. You then pick
            which ones the agent may ask for.
          </Text>
          {MANAGERS.map((m) => (
            <View key={m.name}>
              <Heading>{m.name}</Heading>
              <Text style={{ color: theme.text, fontSize: 16 }}>{m.steps}</Text>
            </View>
          ))}
          <Heading>Authenticator apps</Heading>
          <LinkText onPress={() => router.replace({ pathname: "/codes", params: brokerId ? { brokerId } : {} })}>
            Import codes from Google Authenticator, 2FAS, Aegis or a site&apos;s QR code ›
          </LinkText>
          <Heading>Good to know</Heading>
          <Text style={{ color: theme.muted }}>
            Your logins stay in the other app: this makes a copy. If you change a password later, export that login again. Any other
            password manager that can export to another app works the same way.
          </Text>
        </>
      ) : (
        <Banner text="Receiving logins from another app needs an iPhone with iOS 26 or later. On the computer, the Mac app and “agent-auth vault import” read export files." />
      )}
    </ScrollView>
  );
}

function Picker(props: {
  data: ParsedExport;
  chosen: ReadonlySet<string>;
  onChosen: (next: ReadonlySet<string>) => void;
  onContinue: () => void;
}) {
  const theme = useTheme();
  const { data, chosen } = props;
  const [query, setQuery] = useState("");
  const [showSkipped, setShowSkipped] = useState(false);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? data.logins.filter((l) => l.origin.includes(q) || l.label.toLowerCase().includes(q)) : data.logins;
  }, [data, query]);
  const allShown = shown.length > 0 && shown.every((l) => chosen.has(keyOf(l)));

  const flip = (logins: Login[], on: boolean) => {
    const next = new Set(chosen);
    for (const l of logins) {
      if (on) next.add(keyOf(l));
      else next.delete(keyOf(l));
    }
    props.onChosen(next);
  };

  return (
    <View style={{ flex: 1 }}>
      <FlatList
        data={shown}
        extraData={chosen}
        keyExtractor={keyOf}
        keyboardShouldPersistTaps="handled"
        contentContainerStyle={styles.screen}
        ListHeaderComponent={
          <View style={{ gap: 8 }}>
            <Text style={{ color: theme.text, fontSize: 16 }}>
              {some(data.logins.length, "login")} from {data.exporter}. Tick the ones the agent may ask to use. The rest are forgotten when you
              leave this screen.
            </Text>
            <Field value={query} onChangeText={setQuery} placeholder="Search sites and account names" clearButtonMode="while-editing" returnKeyType="search" />
            {shown.length ? (
              <LinkText onPress={() => flip(shown, !allShown)}>
                {allShown ? "Untick" : "Tick"} {query.trim() ? `the ${shown.length} shown` : `all ${shown.length}`}
              </LinkText>
            ) : null}
          </View>
        }
        ListEmptyComponent={<Text style={{ color: theme.muted }}>{data.logins.length ? "No login matches." : "There is nothing here agent-auth can use."}</Text>}
        renderItem={({ item: l }) => {
          const on = chosen.has(keyOf(l));
          return (
            <Pressable accessibilityRole="checkbox" accessibilityState={{ checked: on }} onPress={() => flip([l], !on)}>
              <Row
                title={`${bare(l.origin)} · ${l.label}`}
                detail={holds(l)}
                right={<Text style={[own.tick, { color: on ? theme.accent : theme.muted }]}>{on ? "☑" : "☐"}</Text>}
              />
            </Pressable>
          );
        }}
        ListFooterComponent={
          data.skipped.length ? (
            <View>
              <LinkText onPress={() => setShowSkipped(!showSkipped)}>
                {some(data.skipped.length, "item")} left out {showSkipped ? "▾" : "›"}
              </LinkText>
              {showSkipped
                ? data.skipped.map((s, i) => (
                    <Text key={i} style={{ color: theme.muted }}>
                      {s.origin ? `${bare(s.origin)}: ` : ""}
                      {s.reason}
                    </Text>
                  ))
                : null}
            </View>
          ) : undefined
        }
      />
      <View style={[own.bar, { borderColor: theme.border, backgroundColor: theme.bg }]}>
        <Button filled label={chosen.size ? `Continue with ${chosen.size}` : "Tick at least one"} disabled={!chosen.size} onPress={props.onContinue} />
      </View>
    </View>
  );
}

/** A login leaves here saved for one exact address, so the owner gets to see it and put it right. */
function Addresses(props: {
  picked: Picked[];
  onPicked: (next: Picked[]) => void;
  error: string | null;
  busy: boolean;
  onContinue: () => void;
  onBack: () => void;
}) {
  const theme = useTheme();
  const { picked } = props;
  const [open, setOpen] = useState<number | null>(null);
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);

  function edit(i: number | null) {
    setOpen(i);
    setProblem(null);
    setText(i === null ? "" : bare(picked[i].login.origin));
  }
  function save(i: number, address: string) {
    const out = withAddress(
      picked[i].login,
      address,
      picked.map((p) => p.login),
    );
    if ("problem" in out) {
      setProblem(out.problem);
      return;
    }
    props.onPicked(picked.map((p, at) => (at === i ? { ...p, login: out.login } : p)));
    edit(null);
  }

  return (
    <View style={{ flex: 1 }}>
      <FlatList
        data={picked}
        extraData={[open, text, problem]}
        keyExtractor={(_, i) => String(i)}
        keyboardShouldPersistTaps="handled"
        contentContainerStyle={styles.screen}
        ListHeaderComponent={
          <Text style={{ color: theme.text, fontSize: 16 }}>
            Check the addresses. A login is saved for the exact address of its sign-in page, and your password manager may have another one:
            amazon.com, say, when the page is at www.amazon.com. Put it right here, so the sign-in works without linking the two later. Tap
            one to change it.
          </Text>
        }
        renderItem={({ item: { login, from }, index: i }) => {
          const others = otherAddresses(login);
          return (
            <View style={{ gap: 8 }}>
              <Row
                title={bare(login.origin)}
                detail={login.origin === from ? login.label : `${login.label} · was ${bare(from)}`}
                onPress={() => edit(open === i ? null : i)}
              />
              {login.origin !== from && elsewhere(login.origin, from) ? (
                <Banner text={`${bare(login.origin)} looks like a different site from ${bare(from)}. Whoever runs it will get this login.`} />
              ) : null}
              {open === i ? (
                <>
                  {others.map((o) => (
                    <LinkText key={o} onPress={() => save(i, o)}>
                      Use {bare(o)}
                    </LinkText>
                  ))}
                  <Field value={text} onChangeText={setText} placeholder="Address of the sign-in page" autoCapitalize="none" autoCorrect={false} keyboardType="url" returnKeyType="done" onSubmitEditing={() => save(i, text)} />
                  <Banner text={problem} />
                  <Button label="Use this address" onPress={() => save(i, text)} />
                </>
              ) : null}
            </View>
          );
        }}
      />
      <View style={[own.bar, { borderColor: theme.border, backgroundColor: theme.bg }]}>
        <Banner text={props.error} />
        <Button filled label="Continue" disabled={open !== null} busy={props.busy} onPress={props.onContinue} />
        <Button label="Back" onPress={props.onBack} />
      </View>
    </View>
  );
}

const own = StyleSheet.create({
  tick: { fontSize: 24 },
  bar: { padding: 20, paddingTop: 8, gap: 8, borderTopWidth: StyleSheet.hairlineWidth },
});

import { scanFromURLAsync } from "expo-camera";
import * as Clipboard from "expo-clipboard";
import * as Crypto from "expo-crypto";
import * as DocumentPicker from "expo-document-picker";
import { File, Paths } from "expo-file-system";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import { FlatList, ScrollView, StyleSheet, Text, View } from "react-native";

import { AdminClient, AdminRefused } from "@/admin/client";
import { explain } from "@/admin/hooks";
import type { AccountList } from "@/admin/types";
import { isCancelled } from "@/crypto/cancelled";
import { type CodesRead, type FoundCode, NeedsPassword, NotCodes, type Place, WrongPassword, readCodes, readFile, suggest } from "@/import/codes";
import { type Login, webOrigin } from "@/import/export";
import { type SavedCode, loadSaved, openSaved } from "@/import/move";
import { Review } from "@/import/Review";
import { type Plan, planImport } from "@/import/run";
import { totpCode } from "@/otp/totp";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, computerLabel, loadPairings } from "@/storage/pairingStore";
import { Banner, Button, Field, Heading, LinkText, Row, styles } from "@/ui/controls";
import { ScannerView, useScanner } from "@/ui/request";
import { useTheme } from "@/ui/theme";

const bare = (origin: string) => origin.replace(/^https:\/\//, "");
const some = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const PAGE = 400;
const MAX_FILE = 5_000_000;

interface Entry {
  code: FoundCode;
  /** The login the owner said it is for. Nothing is imported without one. */
  place?: Place;
}
const sameCode = (a: FoundCode, b: FoundCode) => a.seed.secret === b.seed.secret && a.issuer === b.issuer && a.account === b.account;

/**
 * Import from an authenticator app, or from the QR code a site shows when
 * two-step sign-in is set up.
 *
 * What makes the codes lives in this screen's memory until it is encrypted
 * for the owner's phones. The computer never sees it, neither now nor when a
 * code is used. A QR code's own label proves nothing about which site it is
 * for, so every code is matched to a login by the owner, with the current
 * code on screen to compare with the old app.
 */
export default function CodesScreen() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId?: string }>();
  const [pairings, setPairings] = useState<Pairing[] | undefined>(undefined);
  const [target, setTarget] = useState<string | undefined>(brokerId);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [skipped, setSkipped] = useState<CodesRead["skipped"]>([]);
  const [parts, setParts] = useState<{ id: number; of: number; seen: number[] } | null>(null);
  const [locked, setLocked] = useState<string | null>(null); // an encrypted file, until its password opens it
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [matching, setMatching] = useState(false);
  const [logins, setLogins] = useState<Place[]>([]);
  const [plan, setPlan] = useState<{ plan: Plan; moving: boolean } | null>(null);

  useEffect(() => {
    void loadPairings().then(setPairings);
  }, []);
  const pairing = pairings?.find((p) => p.brokerId === target) ?? (pairings?.length === 1 ? pairings[0] : undefined);
  const client = useMemo(() => (pairing ? new AdminClient(pairing) : undefined), [pairing]);

  function take(read: CodesRead) {
    setError(null);
    setEntries((had) => [...had, ...read.codes.filter((c) => !had.some((h) => sameCode(h.code, c))).map((code) => ({ code }))]);
    setSkipped((had) => [...had, ...read.skipped.filter((s) => !had.some((h) => h.name === s.name))]);
    const part = read.part;
    if (part && part.of > 1) {
      setParts((had) => ({ id: part.id, of: part.of, seen: [...new Set([...(had?.id === part.id ? had.seen : []), part.index])] }));
    }
  }
  const scanner = useScanner((data) => take(readCodes(data)));

  /** One thing at a time, with its failure put into words. */
  async function run(what: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await what();
    } catch (e) {
      if (!isCancelled(e)) setError(e instanceof NotCodes || e instanceof WrongPassword ? e.message : explain(e));
    } finally {
      setBusy(false);
    }
  }

  const paste = () =>
    run(async () => {
      const image = await Clipboard.getImageAsync({ format: "png" });
      let texts: string[];
      if (image) {
        // The scanner reads from a file. It holds the codes for as long as that takes.
        const file = new File(Paths.cache, `${Crypto.randomUUID()}.png`);
        try {
          file.create();
          await file.write(Uint8Array.from(atob(image.data.replace(/^data:[^,]*,/, "")), (c) => c.charCodeAt(0)));
          texts = (await scanFromURLAsync(file.uri, ["qr"])).map((r) => r.data);
        } finally {
          if (file.exists) file.delete();
        }
        if (!texts.length) throw new NotCodes("No QR code was found in that picture.");
      } else {
        texts = [await Clipboard.getStringAsync()];
        if (!texts[0]) throw new NotCodes("There is nothing to paste. Copy the picture of the QR code first.");
      }
      for (const text of texts) take(readCodes(text));
      // Any app could read it from there.
      await Clipboard.setStringAsync("");
    });

  const openFile = () =>
    run(async () => {
      const picked = await DocumentPicker.getDocumentAsync({ type: "*/*", copyToCacheDirectory: true });
      if (picked.canceled) return;
      const file = new File(picked.assets[0].uri);
      let text: string;
      try {
        if ((picked.assets[0].size ?? file.size) > MAX_FILE) throw new NotCodes("That file is too large to be a backup of codes.");
        text = await file.text();
      } finally {
        if (file.exists) file.delete(); // our copy, not the owner's file
      }
      try {
        take(await readFile(text));
      } catch (e) {
        if (!(e instanceof NeedsPassword)) throw e;
        setLocked(text);
      }
    });

  const unlock = (password: string) =>
    run(async () => {
      if (locked === null) return;
      take(await readFile(locked, password));
      setLocked(null);
    });

  const match = () =>
    run(async () => {
      if (!client) return;
      const all: Place[] = [];
      let read = 0;
      for (let total = 1; read < total; ) {
        const got = await client.read<AccountList>("vault.list", { brief: true, limit: PAGE, offset: read }, true);
        read += got.accounts.length;
        all.push(...got.accounts.filter((a) => a.origin.startsWith("https://")).map((a) => ({ origin: a.origin, label: a.label })));
        total = got.accounts.length ? (got.total ?? 0) : 0;
      }
      setLogins(all);
      setMatching(true);
    });

  async function review(chosen: Login[], moving: boolean) {
    const identity = await loadIdentity();
    if (!client || !identity) throw new Error("This phone is no longer paired.");
    const me = { deviceId: identity.deviceId, publicKey: await identity.key.publicKey(), encPublicKey: await identity.key.encPublicKey() };
    setPlan({ plan: await planImport(client, me, chosen), moving });
  }

  const finish = () =>
    run(() =>
      review(
        entries.flatMap(({ code, place }) => (place ? [{ origin: place.origin, label: place.label, totp: code.seed, passkeys: [], addresses: [] }] : [])),
        false,
      ),
    );

  const move = (saved: SavedCode[]) =>
    run(async () => {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const { logins: opened, unreadable } = await identity.key.unlock(`Open ${some(saved.length, "saved authenticator code")}`, (k) =>
        openSaved(saved, { open: k.open, random: Crypto.getRandomBytes }),
      );
      if (!opened.length) throw new NotCodes("None of the saved codes could be opened on this phone.");
      await review(opened, true);
      if (unreadable.length) setError(`Could not be opened, and stay as they are: ${unreadable.map(bare).join(", ")}.`);
    });

  if (pairings === undefined) return <View style={styles.screen} />;
  if (scanner.scanning) {
    const next = parts && parts.seen.length < parts.of ? `Code ${parts.seen.length + 1} of ${parts.of}.` : "";
    return <ScannerView scanner={scanner} hint={next || "The QR code from Google Authenticator's export, or from the site's setup page."} />;
  }
  if (!pairings.length) {
    return (
      <View style={styles.screen}>
        <Banner text="Pair a computer first." />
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
    return <Review plan={plan.plan} moving={plan.moving} client={client} computer={computerLabel(pairing)} source={plan.moving ? "codes already saved" : "an authenticator app"} onBack={() => setPlan(null)} />;
  }
  if (locked !== null) {
    return <Password error={error} busy={busy} onOpen={(p) => void unlock(p)} onBack={() => setLocked(null)} />;
  }
  if (matching) {
    return (
      <Matching entries={entries} logins={logins} onEntries={setEntries} error={error} busy={busy} onContinue={() => void finish()} onBack={() => setMatching(false)} />
    );
  }

  const missing = parts ? parts.of - parts.seen.length : 0;
  return (
    <ScrollView contentContainerStyle={styles.screen}>
      <Banner text={error} />
      {entries.length || skipped.length ? (
        <>
          <Heading>{some(entries.length, "code")} read</Heading>
          {missing ? <Banner text={`Google Authenticator split them: ${some(missing, "QR code")} still to scan.`} /> : null}
          {entries.map(({ code }, i) => (
            <Row key={i} title={code.issuer || code.account || "A code with no name"} detail={code.issuer ? code.account : undefined} />
          ))}
          {skipped.map((s) => (
            <Text key={s.name} style={{ color: theme.muted }}>
              Left out: {s.name}, {s.reason}.
            </Text>
          ))}
          {entries.length ? <Button filled label="Match them to logins" busy={busy} onPress={() => void match()} /> : null}
          <Heading>Add more</Heading>
        </>
      ) : (
        <Text style={{ color: theme.text, fontSize: 16 }}>
          Bring in the codes for two-step sign-in. They open on your phones only: when a site asks for one, this phone asks you, works out the code and
          sends just that.
        </Text>
      )}
      <Button filled={!entries.length} label="Scan a QR code" disabled={busy} onPress={() => void scanner.start()} />
      {scanner.refused ? <Banner text="The camera is switched off for agent-auth. Turn it on in Settings, or paste a picture." /> : null}
      <Button label="Paste a picture of a QR code" disabled={busy} onPress={() => void paste()} />
      <Button label="Open a backup file" disabled={busy} onPress={() => void openFile()} />
      {entries.length ? null : (
        <>
          <Heading>Google Authenticator</Heading>
          <Text style={{ color: theme.text, fontSize: 16 }}>
            Open its menu, Transfer accounts, Export accounts. Scan the QR code from another phone. On this phone, take a screenshot, tap it, choose
            Copy and Delete, then paste here.
          </Text>
          <Heading>2FAS and Aegis</Heading>
          <Text style={{ color: theme.text, fontSize: 16 }}>Export a backup with a password, open it here, then delete the file.</Text>
          <Heading>Ente Auth and others</Heading>
          <Text style={{ color: theme.text, fontSize: 16 }}>Show a code&apos;s QR code in that app and scan or paste it, one code at a time.</Text>
          <Heading>Microsoft Authenticator, Authy, Duo</Heading>
          <Text style={{ color: theme.text, fontSize: 16 }}>
            They do not let codes out. Set up two-step sign-in again on the site, and scan the QR code it shows here and with your old app.
          </Text>
          <Saved client={client} busy={busy} onMove={(s) => void move(s)} />
        </>
      )}
    </ScrollView>
  );
}

/** Codes the computer can still ask for whole. Looked up only when asked, because it costs a Face ID. */
function Saved({ client, busy, onMove }: { client: AdminClient; busy: boolean; onMove: (saved: SavedCode[]) => void }) {
  const theme = useTheme();
  const [saved, setSaved] = useState<SavedCode[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const look = async () => {
    setProblem(null);
    try {
      setSaved(await loadSaved(client));
    } catch (e) {
      const old = e instanceof AdminRefused && e.code === "unknown_op";
      setProblem(old ? "agent-auth on that computer is too old for this. Update it first." : explain(e));
    }
  };
  return (
    <>
      <Heading>Codes saved earlier</Heading>
      <Text style={{ color: theme.text, fontSize: 16 }}>
        Codes imported before this version can be moved here. Until then, approving one gives the computer what makes all its future codes. Afterwards
        each code needs an approval of its own, and only your phones can make them.
      </Text>
      <Banner text={problem} />
      {saved === null ? (
        <Button label="Check for saved codes" disabled={busy} onPress={() => void look()} />
      ) : saved.length ? (
        <Button filled label={`Keep ${some(saved.length, "code")} on phones only`} busy={busy} onPress={() => onMove(saved)} />
      ) : (
        <Banner tone="ok" text="There are none to move." />
      )}
    </>
  );
}

function Password(props: { error: string | null; busy: boolean; onOpen: (password: string) => void; onBack: () => void }) {
  const theme = useTheme();
  const [text, setText] = useState("");
  return (
    <ScrollView contentContainerStyle={styles.screen} keyboardShouldPersistTaps="handled">
      <Text style={{ color: theme.text, fontSize: 16 }}>This backup is encrypted. Enter the password you gave it.</Text>
      <Field value={text} onChangeText={setText} placeholder="Backup password" secureTextEntry returnKeyType="done" onSubmitEditing={() => props.onOpen(text)} />
      <Banner text={props.error} />
      <Button filled label="Open" busy={props.busy} disabled={!text} onPress={() => props.onOpen(text)} />
      {props.busy ? <Text style={{ color: theme.muted }}>Opening it can take up to a minute.</Text> : null}
      <Button label="Back" disabled={props.busy} onPress={props.onBack} />
    </ScrollView>
  );
}

function Matching(props: {
  entries: Entry[];
  logins: Place[];
  onEntries: (next: Entry[]) => void;
  error: string | null;
  busy: boolean;
  onContinue: () => void;
  onBack: () => void;
}) {
  const theme = useTheme();
  const { entries, logins } = props;
  const [open, setOpen] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const [account, setAccount] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const tick = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(tick);
  }, []);
  const offers = useMemo(() => entries.map((e) => suggest(e.code, logins)), [entries, logins]);
  const matched = entries.filter((e) => e.place).length;

  function edit(i: number | null) {
    setOpen(i);
    setQuery("");
    setAccount(i === null ? "" : entries[i].code.account);
    setProblem(null);
  }
  function choose(i: number, place: Place | undefined) {
    const taken = place && entries.some((e, at) => at !== i && e.place?.origin === place.origin && e.place.label === place.label);
    if (taken) return setProblem("Another code is already matched to that login.");
    props.onEntries(entries.map((e, at) => (at === i ? { ...e, place } : e)));
    edit(null);
  }
  function chooseTyped(i: number) {
    const { origin, problem: wrong } = webOrigin(query);
    const label = [...account.trim()].slice(0, 200).join("");
    if (wrong) return setProblem(origin ? "The address has to be https." : "That is not a web address.");
    if (!label) return setProblem("Give the account name too.");
    choose(i, { origin, label });
  }

  return (
    <View style={{ flex: 1 }}>
      <FlatList
        data={entries}
        extraData={[open, query, account, problem, now]}
        keyExtractor={(_, i) => String(i)}
        keyboardShouldPersistTaps="handled"
        contentContainerStyle={styles.screen}
        ListHeaderComponent={
          <Text style={{ color: theme.text, fontSize: 16 }}>
            Say which login each code is for. The digits should be the same as in your old app right now. If they are not, leave that one out.
          </Text>
        }
        renderItem={({ item: { code, place }, index: i }) => {
          const { period } = code.seed;
          const q = query.trim().toLowerCase();
          const found = q ? logins.filter((l) => l.origin.includes(q) || l.label.toLowerCase().includes(q)).slice(0, 6) : [];
          return (
            <View style={[own.card, { borderColor: theme.border }]}>
              <Text style={{ color: theme.text, fontSize: 16, fontWeight: "600" }}>
                {[code.issuer, code.account].filter(Boolean).join(" · ") || "A code with no name"}
              </Text>
              <Text style={[own.digits, { color: theme.text }]} accessibilityLabel={`Current code ${[...totpCode(code.seed, now)].join(" ")}`}>
                {totpCode(code.seed, now)}
                <Text style={{ color: theme.muted, fontSize: 14, letterSpacing: 0 }}>  {period - (now % period)} s</Text>
              </Text>
              {place ? (
                <>
                  <Text style={{ color: theme.text }}>
                    For {bare(place.origin)} · {place.label}
                  </Text>
                  <LinkText onPress={() => choose(i, undefined)}>Change or leave out</LinkText>
                </>
              ) : (
                <>
                  {offers[i].map((o) => (
                    <LinkText key={`${o.origin}\n${o.label}`} onPress={() => choose(i, o)}>
                      Use for {bare(o.origin)} · {o.label}
                    </LinkText>
                  ))}
                  {open === i ? (
                    <>
                      <Field value={query} onChangeText={setQuery} placeholder="Search logins, or type the address" keyboardType="url" clearButtonMode="while-editing" />
                      {found.map((l) => (
                        <LinkText key={`${l.origin}\n${l.label}`} onPress={() => choose(i, l)}>
                          Use for {bare(l.origin)} · {l.label}
                        </LinkText>
                      ))}
                      {q && !found.length ? (
                        <>
                          <Text style={{ color: theme.muted }}>No saved login matches. Save it for this address, exactly as the page asking for the code has it:</Text>
                          <Field value={account} onChangeText={setAccount} placeholder="Account name" />
                          <Button label={`Use for ${query.trim()}`} onPress={() => chooseTyped(i)} />
                        </>
                      ) : null}
                      <Banner text={problem} />
                    </>
                  ) : (
                    <LinkText onPress={() => edit(i)}>{offers[i].length ? "Another login…" : "Choose the login…"}</LinkText>
                  )}
                </>
              )}
            </View>
          );
        }}
      />
      <View style={[own.bar, { borderColor: theme.border, backgroundColor: theme.bg }]}>
        <Banner text={props.error ?? (open === null ? problem : null)} />
        {matched && matched < entries.length ? <Text style={{ color: theme.muted }}>{some(entries.length - matched, "code")} without a login will be left out.</Text> : null}
        <Button filled label={matched ? `Continue with ${matched}` : "Match at least one"} disabled={!matched} busy={props.busy} onPress={props.onContinue} />
        <Button label="Back" onPress={props.onBack} />
      </View>
    </View>
  );
}

const own = StyleSheet.create({
  card: { gap: 4, paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  digits: { fontSize: 28, fontWeight: "700", letterSpacing: 4, fontVariant: ["tabular-nums"] },
  bar: { padding: 20, paddingTop: 8, gap: 8, borderTopWidth: StyleSheet.hairlineWidth },
});

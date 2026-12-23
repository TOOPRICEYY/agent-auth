import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo, useRef, useState } from "react";
import { Alert, FlatList, RefreshControl, ScrollView, Text, View } from "react-native";

import { AdminRefused } from "@/admin/client";
import { explain, useComputer, useRead, useWrite } from "@/admin/hooks";
import type { AccountList, AccountRow, DefaultRow, DeviceRow, Status } from "@/admin/types";
import { Banner, Button, Field, Heading, LinkText, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

/** "github.com/login" or "https://github.com/login" → "https://github.com". Null when it is not an https site. */
function siteOrigin(typed: string): string | null {
  const raw = typed.trim();
  if (!raw) return null;
  try {
    const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
    return url.protocol === "https:" && url.hostname ? url.origin : null;
  } catch {
    return null;
  }
}

const METHOD_WORDS: Record<string, string> = { password: "password", totp: "authenticator code", passkey: "passkey", otp: "texted code" };
const PAGE = 100;

function matchingCount(list: AccountList | undefined, query: string): number {
  const q = query.toLowerCase();
  const all = list?.accounts ?? [];
  return q ? all.filter((a) => a.origin.toLowerCase().includes(q) || a.label.toLowerCase().includes(q)).length : all.length;
}
const bare = (origin: string) => origin.replace(/^https:\/\//, "");

export default function Accounts() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const [typed, setTyped] = useState("");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(PAGE);
  // The computer does the searching and sends a page at a time: a vault of
  // hundreds of accounts is more than a relay will carry in one answer.
  // Later pages are asked for by offset and added to the first, so no single
  // answer grows with how far down the list has been read.
  const accounts = useRead<AccountList>(client, "vault.list", { brief: true, query, limit: PAGE });
  const [more, setMore] = useState<AccountRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);
  const devices = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  // Only a computer that can change a site's default login lists the operation.
  const status = useRead<Status>(client, "status.get");
  const canDefault = !!status.data?.ops.includes("vault.set_default");
  const defaults = useRead<{ defaults: DefaultRow[] }>(client, "vault.defaults", undefined, canDefault);
  const byAgent = canDefault ? (defaults.data?.defaults ?? []).filter((d) => d.by === "agent") : [];
  const write = useWrite(client);
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => {
      setQuery(typed.trim());
      setLimit(PAGE);
    }, 300);
    return () => clearTimeout(timer);
  }, [typed]);

  const me = devices.data?.devices.find((d) => d.is_you)?.device_id;
  const names = useMemo(
    () => new Map((devices.data?.devices ?? []).map((d) => [d.device_id, d.is_you ? "this phone" : d.name])),
    [devices.data],
  );
  // An older computer ignores the search and the paging and sends everything
  // (and no total), so the same filter and a local "show more" are applied here too.
  const paged = accounts.data?.total !== undefined && (accounts.data?.accounts.length ?? 0) <= PAGE;
  const latestFirst = useRef(accounts.data);
  latestFirst.current = accounts.data;
  const rows = useMemo(() => {
    const q = query.toLowerCase();
    const all = accounts.data?.accounts ?? [];
    const matching = q ? all.filter((a) => a.origin.toLowerCase().includes(q) || a.label.toLowerCase().includes(q)) : all;
    return paged ? [...matching, ...more] : matching.slice(0, limit);
  }, [accounts.data, query, limit, more, paged]);
  const total = paged ? (accounts.data?.total ?? 0) : matchingCount(accounts.data, query);

  // A fresh first page (a search, a refresh, a change) starts the list again.
  useEffect(() => {
    setMore([]);
    setMoreError(null);
  }, [accounts.data]);

  const showMore = async () => {
    if (!paged) return setLimit((n) => n + PAGE);
    if (!client || loadingMore) return;
    const first = accounts.data;
    setLoadingMore(true);
    setMoreError(null);
    try {
      const next = await client.read<AccountList>("vault.list", { brief: true, query, limit: PAGE, offset: PAGE + more.length }, true);
      // Only if the list it continues is still the one on screen.
      if (first === latestFirst.current) setMore((had) => [...had, ...next.accounts]);
    } catch (e) {
      setMoreError(explain(e));
    } finally {
      setLoadingMore(false);
    }
  };

  /** `label` null: the site has no default again. */
  async function setDefault(origin: string, label: string | null) {
    const words = label === null ? `Use no login by default on ${bare(origin)}` : `Use ${label} by default on ${bare(origin)}`;
    const out = await write.run(words, "vault.set_default", { origin, label }, {
      done: label === null ? `${bare(origin)} has no default login now.` : `${bare(origin)} now uses ${label} by default.`,
    });
    if (out) await Promise.all([accounts.reload(), defaults.reload()]);
  }

  function remove(a: AccountRow) {
    Alert.alert(
      `Delete ${a.label} on ${bare(a.origin)}?`,
      "Its saved password, authenticator seed and passkey are deleted from the computer's vault. This cannot be undone.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: async () => {
            const out = await write.run(`Delete ${a.label} on ${bare(a.origin)}`, "vault.remove", { origin: a.origin, label: a.label }, {
              done: `Deleted ${a.label} on ${bare(a.origin)}.`,
            });
            if (out) {
              setOpen(null);
              await accounts.reload();
            }
          },
        },
      ],
    );
  }

  if (adding) {
    return (
      <AddAccount
        busy={write.busy}
        error={write.error}
        onCancel={() => {
          write.setError(null);
          setAdding(false);
        }}
        onProblem={write.setError}
        onSave={async (origin, label, secrets) => {
          try {
            const out = await write.run<{ stored: string[] }>(`Save ${label} on ${bare(origin)}`, "vault.put", { origin, label }, {
              secrets,
              done: (o) => `Saved ${o.stored.map((m) => METHOD_WORDS[m] ?? m).join(" and ")} for ${label} on ${bare(origin)}.`,
              explain: (e) =>
                e instanceof AdminRefused && e.code === "wrong_kind"
                  ? "This computer's agent-auth only takes new logins from the Mac app. Update it there."
                  : undefined,
            });
            if (!out) return false;
            setAdding(false);
            setTyped(bare(origin));
            await accounts.reload();
            return true;
          } finally {
            for (const v of Object.values(secrets)) v.fill(0);
          }
        }}
      />
    );
  }

  return (
    <FlatList
      data={rows}
      keyExtractor={(a) => `${a.origin}|${a.label}`}
      keyboardShouldPersistTaps="handled"
      contentContainerStyle={styles.screen}
      refreshControl={
        <RefreshControl
          refreshing={accounts.loading && accounts.data !== undefined}
          onRefresh={() => {
            void accounts.reload();
            void devices.reload();
            void defaults.reload();
          }}
        />
      }
      ListHeaderComponent={
        <View style={{ gap: 8 }}>
          <Banner text={accounts.error ?? write.error} />
          <Banner text={write.done} tone="ok" />
          {byAgent.map((d) => (
            <View key={d.origin}>
              <Banner
                text={`Default changed by the agent, ${ago(d.at)}: ${bare(d.origin)} now uses ${d.label}${d.before ? `, not ${d.before}` : ""}. You still approve each sign-in.`}
              />
              <LinkText disabled={write.busy} onPress={() => void setDefault(d.origin, d.before)}>
                {d.before ? `Go back to ${d.before}` : "Remove this default"}
              </LinkText>
              <LinkText disabled={write.busy} onPress={() => void setDefault(d.origin, d.label)}>
                Keep {d.label}
              </LinkText>
            </View>
          ))}
          <Button label="Add or replace an account…" onPress={() => setAdding(true)} disabled={write.busy} />
          <Button
            label="Import from a password manager…"
            onPress={() => router.push({ pathname: "/import", params: { brokerId } })}
            disabled={write.busy}
          />
          <Button
            label="Import from an authenticator app…"
            onPress={() => router.push({ pathname: "/codes", params: { brokerId } })}
            disabled={write.busy}
          />
          <Field value={typed} onChangeText={setTyped} placeholder="Search sites and account names" clearButtonMode="while-editing" returnKeyType="search" />
          <Heading>
            {accounts.data ? (query ? `${total} matching “${query}”` : `${total} saved account${total === 1 ? "" : "s"}`) : "Saved accounts"}
          </Heading>
        </View>
      }
      ListEmptyComponent={
        <Text style={{ color: theme.muted }}>
          {accounts.data === undefined ? (accounts.error ? "" : "Asking the computer…") : query ? "No account matches." : "Nothing saved yet."}
        </Text>
      }
      renderItem={({ item: a }) => {
        const key = `${a.origin}|${a.label}`;
        const unlockers = a.approvers.map((id) => names.get(id) ?? "another device").join(", ");
        return (
          <View>
            <Row
              title={`${bare(a.origin)} · ${a.label}`}
              detail={[
                canDefault && a.default ? "used by default" : "",
                a.methods.map((m) => METHOD_WORDS[m] ?? m).join(", "),
                me && !a.approvers.includes(me) ? "this phone cannot unlock it" : "",
                a.blocked ? "the agent may not ask" : "",
              ]
                .filter(Boolean)
                .join(" · ")}
              onPress={() => setOpen(open === key ? null : key)}
            />
            {open === key ? (
              <View style={{ paddingLeft: 12, paddingBottom: 8, gap: 4 }}>
                <Text style={{ color: theme.muted }}>{unlockers ? `Unlocks on ${unlockers}.` : "No approver can unlock it."}</Text>
                {canDefault ? (
                  <LinkText disabled={write.busy} onPress={() => void setDefault(a.origin, a.default ? null : a.label)}>
                    {a.default ? `Stop using this by default on ${bare(a.origin)}` : `Use this by default on ${bare(a.origin)}`}
                  </LinkText>
                ) : null}
                <LinkText onPress={() => router.push({ pathname: "/computer/[brokerId]/sites", params: { brokerId, origin: a.origin } })}>
                  Rules for {bare(a.origin)} ›
                </LinkText>
                <LinkText danger disabled={write.busy} onPress={() => remove(a)}>
                  Delete this account…
                </LinkText>
              </View>
            ) : null}
          </View>
        );
      }}
      ListFooterComponent={
        <View style={{ gap: 8 }}>
          {moreError ? <Banner text={moreError} /> : null}
          {rows.length < total ? <Button label={`Show more (${total - rows.length} left)`} busy={loadingMore} onPress={showMore} /> : null}
          <Text style={{ color: theme.muted }}>
            Names only. Passwords, codes and keys never leave the computer&apos;s vault, and only an approver can unlock
            them. To change a password, add the account again under the same name.
          </Text>
        </View>
      }
    />
  );
}

/** The form on its own screen-sized view: typing here redraws five fields, not the whole list. */
function AddAccount(props: {
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onProblem: (text: string | null) => void;
  onSave: (origin: string, label: string, secrets: Record<string, Uint8Array>) => Promise<boolean>;
}) {
  const theme = useTheme();
  const [site, setSite] = useState("");
  const [label, setLabel] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [seed, setSeed] = useState("");

  async function save() {
    const origin = siteOrigin(site);
    if (!origin) return props.onProblem("Enter the site's address, e.g. github.com. Only https sites can be saved.");
    const hasLogin = username.trim() !== "" || password !== "";
    if (hasLogin && (!username.trim() || !password)) return props.onProblem("Enter both a username and a password, or neither.");
    if (!hasLogin && !seed.trim()) return props.onProblem("Enter a username and password, an authenticator seed, or both.");
    const encode = (t: string) => new TextEncoder().encode(t);
    // Sealed to the computer for this one change; never sent or kept in the clear.
    const secrets: Record<string, Uint8Array> = {};
    if (hasLogin) secrets.login = encode(JSON.stringify({ username: username.trim(), password }));
    if (seed.trim()) secrets.totp = encode(seed.trim());
    try {
      if (await props.onSave(origin, label.trim() || "default", secrets)) {
        setPassword("");
        setSeed("");
      }
    } catch (e) {
      props.onProblem(explain(e));
    }
  }

  return (
    <ScrollView contentContainerStyle={styles.screen} keyboardShouldPersistTaps="handled">
      <Heading>Add or replace an account</Heading>
      <Banner text={props.error} />
      <Field value={site} onChangeText={setSite} placeholder="Site, e.g. github.com" keyboardType="url" autoFocus />
      <Field value={label} onChangeText={setLabel} placeholder="Account name shown when you approve (default)" />
      <Field value={username} onChangeText={setUsername} placeholder="Username or email" textContentType="username" />
      <Field value={password} onChangeText={setPassword} placeholder="Password" secureTextEntry textContentType="password" />
      <Field value={seed} onChangeText={setSeed} placeholder="Authenticator seed or otpauth:// link (optional)" secureTextEntry />
      <Text style={{ color: theme.muted }}>
        Sealed on this phone to the computer for this one change, then stored in its vault, which only an approver can
        unlock. An account with the same site and name is replaced.
      </Text>
      <Button label="Save with Face ID" filled busy={props.busy} onPress={() => void save()} />
      <Button label="Cancel" disabled={props.busy} onPress={props.onCancel} />
    </ScrollView>
  );
}

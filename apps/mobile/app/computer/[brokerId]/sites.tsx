import { useLocalSearchParams } from "expo-router";
import { useEffect, useState } from "react";
import { Alert, RefreshControl, ScrollView, Text, View } from "react-native";

import { OWNER_ONLY, explain, mayLoosen, useComputer, useRead, useWrite } from "@/admin/hooks";
import type { LinkRow, PolicyView, SitePolicyRow, SiteView, Status } from "@/admin/types";
import { Banner, Button, Field, Heading, LinkText, Row, Toggle, duration, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const METHODS = ["password", "totp", "otp", "passkey", "push_2fa", "session", "human"] as const;
const METHOD_WORDS: Record<(typeof METHODS)[number], string> = {
  password: "Saved password",
  totp: "Authenticator code",
  otp: "Code sent to you",
  passkey: "Passkey",
  push_2fa: "The site's own approval prompt",
  session: "A session already open",
  human: "Signing in by hand",
};
const FLAGS: { key: "fill_in_browser" | "agent_fill" | "agent_session" | "same_machine"; title: string; detail: string }[] = [
  { key: "fill_in_browser", title: "Use in Chrome", detail: "Your own Chrome may be signed in here, each time after your approval" },
  { key: "agent_fill", title: "Agent may ask for a fill", detail: "The agent can ask to fill the tab it is on" },
  { key: "agent_session", title: "Agent may ask to sign Chrome in", detail: "The agent can ask for a signed-in session in your Chrome" },
  { key: "same_machine", title: "Approve on the same computer", detail: "Accept the Mac app on the computer the agent runs on" },
];

const bare = (origin: string) => origin.replace(/^https:\/\//, "");

function toOrigin(typed: string): string | null {
  const raw = typed.trim();
  if (!raw) return null;
  try {
    const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
    return url.protocol === "https:" && url.hostname ? url.origin : null;
  } catch {
    return null;
  }
}

export default function Sites() {
  const theme = useTheme();
  const { brokerId, origin: asked } = useLocalSearchParams<{ brokerId: string; origin?: string }>();
  const { client } = useComputer(brokerId);
  // Only the sites with rules of their own. Every other site follows the
  // defaults; one of those is looked up when it is asked for by address.
  const policy = useRead<PolicyView>(client, "policy.get", { custom_only: true });
  // Only a computer that can link addresses lists the operation.
  const status = useRead<Status>(client, "status.get");
  const links = useRead<{ links: LinkRow[] }>(client, "links.list", undefined, !!status.data?.ops.includes("links.list"));
  const write = useWrite(client);
  const owner = mayLoosen(client);
  const [open, setOpen] = useState<SiteView | null>(null);
  const [typed, setTyped] = useState("");
  const [looking, setLooking] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  /** Show one site's rules, whether or not it has any of its own yet. */
  async function show(origin: string) {
    if (!client) return;
    setProblem(null);
    const listed = policy.data?.sites.find((s) => s.origin === origin);
    if (listed) return setOpen(listed);
    setLooking(true);
    try {
      setOpen(await client.read<SiteView>("policy.site", { origin }));
    } catch (e) {
      // An older computer has no single-site read; its full list is the fallback.
      try {
        const all = await client.read<PolicyView>("policy.get");
        const found = all.sites.find((s) => s.origin === origin);
        setOpen(found ?? { origin, written: {}, effective: all.default.effective, custom: false });
      } catch {
        setProblem(explain(e));
      }
    } finally {
      setLooking(false);
    }
  }

  // Arriving from an account's "Rules for this site".
  useEffect(() => {
    if (asked && client) void show(asked);
  }, [asked, client]); // eslint-disable-line react-hooks/exhaustive-deps

  /** One change to the open site. The computer answers with the rules as they now apply. */
  async function change(set: Record<string, unknown>, words: string) {
    if (!open) return;
    const origin = open.origin;
    const out = await write.run<{ effective: SitePolicyRow }>(`${words} on ${bare(origin)}`, "policy.set_site", { origin, set, unset: [] }, {
      done: `${words} on ${bare(origin)}.`,
    });
    if (!out) return;
    setOpen((now) => (now && now.origin === origin ? { ...now, effective: out.effective, custom: true } : now));
    void policy.reload();
  }

  async function block(origin: string) {
    if (await write.run(`Never let the agent ask on ${bare(origin)}`, "policy.block_add", { origin }, { done: `The agent can no longer ask on ${bare(origin)}.` })) {
      setOpen((now) => (now && now.origin === origin ? { ...now, effective: { ...now.effective, blocked: true }, custom: true } : now));
      void policy.reload();
    }
  }

  async function unblock(origin: string) {
    if (await write.run(`Let the agent ask on ${bare(origin)} again`, "policy.block_remove", { origin }, { done: `The agent may ask on ${bare(origin)} again.` })) {
      setOpen((now) => (now && now.origin === origin ? { ...now, effective: { ...now.effective, blocked: false } } : now));
      void policy.reload();
    }
  }

  function unlink({ login, address }: LinkRow) {
    const words = `Stop using the login for ${bare(login)} on ${bare(address)}`;
    Alert.alert("Remove this link?", `The login saved for ${bare(login)} is then no longer used on ${bare(address)}. Your phone asks again the next time it is wanted there.`, [
      { text: "Cancel", style: "cancel" },
      {
        text: "Remove",
        style: "destructive",
        onPress: () =>
          void write.run(words, "links.remove", { login, address }, { done: `${bare(login)} and ${bare(address)} are no longer linked.` }).then((out) => out && links.reload()),
      },
    ]);
  }

  async function reset(origin: string) {
    if (await write.run(`Reset ${bare(origin)} to the defaults`, "policy.remove_site", { origin }, { done: `${bare(origin)} now follows the defaults.` })) {
      setOpen(null);
      void policy.reload();
    }
  }

  const busy = write.busy;

  if (open) {
    const site = open.effective;
    const timed = site.approval === "grant";
    return (
      <ScrollView contentContainerStyle={styles.screen}>
        <LinkText onPress={() => setOpen(null)}>‹ All sites</LinkText>
        <Heading>{bare(open.origin)}</Heading>
        <Banner text={write.error} />
        <Banner text={write.done} tone="ok" />
        {!owner ? <Text style={{ color: theme.muted }}>{OWNER_ONLY} You can still make them stricter here.</Text> : null}
        <Text style={{ color: theme.muted }}>{open.custom ? "This site has rules of its own." : "This site follows the defaults. A change here gives it rules of its own."}</Text>

        <Row
          title="Never let the agent ask"
          detail={site.blocked ? "On: every request for this site is refused" : "Off"}
          right={<Toggle label="Never let the agent ask" value={site.blocked} disabled={busy || (site.blocked && !owner)} onChange={(v) => void (v ? block(open.origin) : unblock(open.origin))} />}
        />
        <Row
          title="Ask every time"
          detail={timed ? `Off: one approval may last up to ${duration(site.max_grant_ttl_s)}` : "On"}
          right={
            <Toggle
              label="Ask every time"
              value={!timed}
              disabled={busy || (!timed && !owner)}
              onChange={(v) => void change(v ? { approval: "always" } : { approval: "grant", max_grant_ttl: "1h" }, v ? "Ask every time" : "Allow approvals of up to 1 hour")}
            />
          }
        />
        {/* Only settings this computer's agent-auth has: an older one without the Chrome extension has no fill settings. */}
        {FLAGS.filter((f) => f.key in site).map((f) => (
          <Row
            key={f.key}
            title={f.title}
            detail={f.detail}
            right={
              <Toggle
                label={f.title}
                value={!!site[f.key]}
                disabled={busy || (!site[f.key] && !owner)}
                onChange={(v) => void change({ [f.key]: v }, `${v ? "Turn on" : "Turn off"} “${f.title}”`)}
              />
            }
          />
        ))}
        <Row
          title="Phone only"
          detail="Refuse approvals from a Mac for this site"
          right={
            <Toggle
              label="Phone only"
              value={site.approvers.length === 1 && site.approvers[0] === "phone"}
              disabled={busy || !owner}
              onChange={(v) => void change({ approvers: v ? ["phone"] : ["phone", "mac"] }, v ? "Require a phone" : "Allow a Mac to approve")}
            />
          }
        />

        <Heading>Ways the agent may sign in</Heading>
        {METHODS.map((m) => {
          const on = site.methods.includes(m);
          return (
            <Row
              key={m}
              title={METHOD_WORDS[m]}
              right={
                <Toggle
                  label={METHOD_WORDS[m]}
                  value={on}
                  disabled={busy || (!on && !owner)}
                  onChange={(v) => void change({ methods: v ? [...site.methods, m] : site.methods.filter((x) => x !== m) }, `${v ? "Allow" : "Stop"} “${METHOD_WORDS[m]}”`)}
                />
              }
            />
          );
        })}
        {open.custom && owner ? <Button danger label="Reset to the defaults…" disabled={busy} onPress={() => void reset(open.origin)} /> : null}
        <Text style={{ color: theme.muted }}>
          Each change asks for Face ID and is made by the computer itself, which checks this phone&apos;s signature first.
        </Text>
      </ScrollView>
    );
  }

  const origin = toOrigin(typed);
  const custom = (policy.data?.sites ?? []).filter((s) => !s.effective.blocked);

  return (
    <ScrollView
      contentContainerStyle={styles.screen}
      keyboardShouldPersistTaps="handled"
      refreshControl={<RefreshControl refreshing={policy.loading && policy.data !== undefined} onRefresh={policy.reload} />}
    >
      <Banner text={policy.error ?? problem ?? write.error} />
      <Banner text={write.done} tone="ok" />

      <Heading>Find a site</Heading>
      <Field value={typed} onChangeText={setTyped} placeholder="Site address, e.g. signin.costco.com" keyboardType="url" returnKeyType="go" onSubmitEditing={() => origin && void show(origin)} />
      <Button label="Show its rules" busy={looking} disabled={!origin || busy} onPress={() => origin && void show(origin)} />
      <Button danger label="Never let the agent ask there" disabled={!origin || busy || looking} onPress={() => origin && void block(origin)} />

      <Heading>Never let the agent ask</Heading>
      {policy.data && policy.data.blocked.length === 0 ? <Text style={{ color: theme.muted }}>No site is blocked.</Text> : null}
      {(policy.data?.blocked ?? []).map((o) => (
        <Row key={o} title={bare(o)} onPress={() => void show(o)} />
      ))}

      <Heading>Sites with rules of their own</Heading>
      {policy.data === undefined && !policy.error ? <Text style={{ color: theme.muted }}>Asking the computer…</Text> : null}
      {policy.data && custom.length === 0 ? <Text style={{ color: theme.muted }}>None. Every site follows the defaults below.</Text> : null}
      {custom.map((s) => (
        <Row key={s.origin} title={bare(s.origin)} detail={summary(s.effective)} onPress={() => void show(s.origin)} />
      ))}

      {links.data || links.error ? (
        <>
          <Heading>Linked addresses</Heading>
          <Banner text={links.error} />
          <Text style={{ color: theme.muted }}>
            {links.data?.links.length ? "Where a login saved for one address may be used too. Tap one to remove it." : "None. Your phone asks before a login saved for one address is used on another."}
          </Text>
          {(links.data?.links ?? []).map((l) => (
            <Row
              key={`${l.login} ${l.address}`}
              title={bare(l.address)}
              detail={`Gets ${l.scope === "all" ? "the password and codes" : "codes"} of the login saved for ${bare(l.login)}`}
              onPress={busy ? undefined : () => unlink(l)}
            />
          ))}
        </>
      ) : null}

      <Heading>Every other site</Heading>
      {policy.data ? <Text style={{ color: theme.muted }}>{summary(policy.data.default.effective)}. The defaults are changed in the Mac app or the policy file on the computer.</Text> : null}
    </ScrollView>
  );
}

function summary(s: SitePolicyRow): string {
  const ask = s.approval === "never" ? "No approval needed" : s.approval === "grant" ? `Asks, and may allow ${duration(s.max_grant_ttl_s)}` : "Asks every time";
  return [
    ask,
    s.fill_in_browser === false ? "not in your own Chrome" : "",
    s.methods.length < METHODS.length ? `${s.methods.length} of ${METHODS.length} ways to sign in` : "",
    s.approvers.length === 1 ? `${s.approvers[0]} only` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

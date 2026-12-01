import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { Alert, RefreshControl, ScrollView, Text, View } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
import type { PolicyView, SitePolicyRow } from "@/admin/types";
import { Banner, Heading, LinkText, Row, Toggle, duration, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const METHODS = ["password", "totp", "otp", "passkey", "push_2fa", "session", "human"] as const;
const FLAGS: { key: "fill_in_browser" | "agent_fill" | "same_machine"; title: string; detail: string }[] = [
  { key: "fill_in_browser", title: "Fill in my Chrome", detail: "Approved logins may be filled into your own browser" },
  { key: "agent_fill", title: "Agent may ask for a fill", detail: "The agent can ask to fill the tab in front" },
  { key: "same_machine", title: "Approve on the same computer", detail: "Accept the Mac app on the computer the agent runs on" },
];

export default function Sites() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const policy = useRead<PolicyView>(client, "policy.get");
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [undo, setUndo] = useState<string | null>(null);

  async function act(prompt: string, op: string, args: Record<string, unknown>) {
    try {
      await client!.write(prompt, op, args);
      setError(null);
      await policy.reload();
      return true;
    } catch (e) {
      setError(explain(e));
      return false;
    }
  }

  const change = (origin: string, set: Record<string, unknown>, words: string) =>
    act(`${words} on ${origin.replace(/^https:\/\//, "")}`, "policy.set_site", { origin, set, unset: [] });

  function block() {
    Alert.prompt("Never let the agent ask", "Site address, e.g. https://mybank.example", async (origin) => {
      if (origin?.trim()) await act(`Block ${origin.trim()}`, "policy.block_add", { origin: origin.trim() });
    });
  }

  /** The Chrome extension sends people here when a site has filling off ("Filling is off for …"). */
  function allowFilling() {
    Alert.prompt("Allow filling in Chrome", "The address the extension named, e.g. https://signin.costco.com", async (typed) => {
      const origin = typed?.trim();
      if (!origin) return;
      await change(origin.includes("://") ? origin : `https://${origin}`, { fill_in_browser: true }, "Allow filling in Chrome");
    });
  }

  async function unblock(origin: string) {
    if (await act(`Unblock ${origin}`, "policy.block_remove", { origin })) setUndo(origin);
  }

  const sites = (policy.data?.sites ?? []).map((x) => [x.origin, x.effective, x.custom] as const);

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={policy.loading} onRefresh={policy.reload} />}>
      <Banner text={policy.error ?? error} />
      {undo ? (
        <Row
          title={`Unblocked ${undo}`}
          right={
            <LinkText
              onPress={async () => {
                if (await act(`Block ${undo}`, "policy.block_add", { origin: undo })) setUndo(null);
              }}
            >
              Undo
            </LinkText>
          }
        />
      ) : null}

      <Heading>Never let the agent ask</Heading>
      {(policy.data?.blocked ?? []).map((origin) => (
        <Row key={origin} title={origin} right={<LinkText danger onPress={() => void unblock(origin)}>Remove</LinkText>} />
      ))}
      <LinkText onPress={block}>Add a site…</LinkText>

      <Heading>Site rules</Heading>
      <LinkText onPress={allowFilling}>Allow filling on a site…</LinkText>
      {policy.data ? (
        <Row title="Every other site" detail={summary(policy.data.default.effective)} />
      ) : null}
      {sites.map(([origin, site, custom]) => (
        <View key={origin}>
          <Row title={origin} detail={`${summary(site)}${custom ? "" : " · defaults"}`} onPress={() => setOpen(open === origin ? null : origin)} />
          {open === origin ? (
            <View style={{ paddingLeft: 12 }}>
              <Row
                title="Ask every time"
                detail={site.approval === "grant" ? `Off: one approval may last up to ${duration(site.max_grant_ttl_s)}` : "On"}
                right={
                  <Toggle
                    value={site.approval !== "grant"}
                    onChange={(v) => void change(origin, v ? { approval: "always" } : { approval: "grant", max_grant_ttl: "1h" }, v ? "Ask every time" : "Allow 1 hour")}
                  />
                }
              />
              {/* Only settings this computer's agent-auth has: an older one without the Chrome extension has no fill settings. */}
              {FLAGS.filter((f) => f.key in site).map((f) => (
                <Row
                  key={f.key}
                  title={f.title}
                  detail={f.detail}
                  right={<Toggle value={!!site[f.key]} onChange={(v) => void change(origin, { [f.key]: v }, `${v ? "Turn on" : "Turn off"} ${f.title.toLowerCase()}`)} />}
                />
              ))}
              <Row
                title="Phone only"
                detail="Refuse approvals from a Mac for this site"
                right={
                  <Toggle
                    value={site.approvers.length === 1 && site.approvers[0] === "phone"}
                    onChange={(v) => void change(origin, { approvers: v ? ["phone"] : ["phone", "mac"] }, v ? "Require a phone" : "Allow a Mac")}
                  />
                }
              />
              {METHODS.map((m) => (
                <Row
                  key={m}
                  title={`Allow ${m.replace("_", " ")}`}
                  right={
                    <Toggle
                      value={site.methods.includes(m)}
                      onChange={(v) =>
                        void change(origin, { methods: v ? [...site.methods, m] : site.methods.filter((x) => x !== m) }, `${v ? "Allow" : "Stop"} ${m}`)
                      }
                    />
                  }
                />
              ))}
              {custom ? (
                <LinkText danger onPress={() => void act(`Reset ${origin} to the defaults`, "policy.remove_site", { origin })}>
                  Reset to the defaults
                </LinkText>
              ) : null}
            </View>
          ) : null}
        </View>
      ))}
      <Text style={{ color: theme.muted }}>
        Every change asks for Face ID and is written by the computer itself, which checks this phone's signature first.
      </Text>
    </ScrollView>
  );
}

function summary(s: SitePolicyRow): string {
  const ask = s.approval === "never" ? "no approval" : s.approval === "grant" ? `ask, may allow ${duration(s.max_grant_ttl_s)}` : "ask every time";
  return [ask, s.methods.length < METHODS.length ? s.methods.join(", ") : "", s.approvers.length === 1 ? `${s.approvers[0]} only` : ""]
    .filter(Boolean)
    .join(" · ");
}

import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { RefreshControl, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
import type { AccountRow, DeviceRow, GrantRow, PolicyView } from "@/admin/types";
import { AdminRefused } from "@/admin/client";
import { Banner, Button, Heading, LinkText, Row, duration, styles } from "@/ui/controls";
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

export default function Accounts() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { client } = useComputer(brokerId);
  const accounts = useRead<{ accounts: AccountRow[] }>(client, "vault.list");
  const policy = useRead<PolicyView>(client, "policy.get");
  const grants = useRead<{ grants: GrantRow[] }>(client, "grants.list");
  const devices = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [site, setSite] = useState("");
  const [label, setLabel] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [seed, setSeed] = useState("");
  const [saved, setSaved] = useState<string | null>(null);

  const me = devices.data?.devices.find((d) => d.is_you)?.device_id;
  const names = new Map((devices.data?.devices ?? []).map((d) => [d.device_id, d.is_you ? "this phone" : d.name]));

  async function act(prompt: string, op: string, args: Record<string, unknown>) {
    try {
      await client!.write(prompt, op, args);
      setError(null);
      await Promise.all([policy.reload(), grants.reload()]);
    } catch (e) {
      setError(explain(e));
    }
  }

  function clearForm() {
    setSite("");
    setLabel("");
    setUsername("");
    setPassword("");
    setSeed("");
  }

  async function save() {
    setSaved(null);
    const origin = siteOrigin(site);
    if (!origin) return setError("Enter the site's address, e.g. github.com. Only https sites can be saved.");
    const hasLogin = username.trim() !== "" || password !== "";
    if (hasLogin && (!username.trim() || !password)) return setError("Enter both a username and a password, or neither.");
    if (!hasLogin && !seed.trim()) return setError("Enter a username and password, an authenticator seed, or both.");
    const account = label.trim() || "default";
    const encode = (t: string) => new TextEncoder().encode(t);
    // Sealed to the computer for this one change; never sent or kept in the clear.
    const secrets: Record<string, Uint8Array> = {};
    if (hasLogin) secrets.login = encode(JSON.stringify({ username: username.trim(), password }));
    if (seed.trim()) secrets.totp = encode(seed.trim());
    try {
      const out = await client!.write<{ stored: string[] }>(
        `Save ${account} on ${origin.replace(/^https:\/\//, "")}`,
        "vault.put",
        { origin, label: account },
        secrets,
      );
      setError(null);
      clearForm();
      setAdding(false);
      setSaved(`Saved ${out.stored.map((m) => METHOD_WORDS[m] ?? m).join(" and ")} for ${account} on ${origin}.`);
      await accounts.reload();
    } catch (e) {
      setError(
        e instanceof AdminRefused && e.code === "wrong_kind"
          ? "This computer's agent-auth only takes new logins from the Mac app. Update it there."
          : explain(e),
      );
    } finally {
      for (const v of Object.values(secrets)) v.fill(0);
    }
  }

  const reload = () => {
    void accounts.reload();
    void policy.reload();
    void grants.reload();
    void devices.reload();
  };

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={accounts.loading} onRefresh={reload} />}>
      <Banner text={accounts.error ?? policy.error ?? error} />
      <Banner text={saved} tone="ok" />
      <Text style={{ color: theme.muted }}>
        Labels only. Passwords, codes and keys never leave the computer's vault, and only an approver can unlock them.
      </Text>
      <Heading>Saved accounts</Heading>
      {accounts.data?.accounts.length === 0 ? <Text style={{ color: theme.muted }}>Nothing saved yet.</Text> : null}
      {(accounts.data?.accounts ?? []).map((a) => {
        const site = (policy.data?.sites.find((x) => x.origin === a.origin) ?? policy.data?.default)?.effective;
        const timed = site?.approval === "grant";
        const grant = grants.data?.grants.find((g) => g.origin === a.origin && g.account === a.label);
        const unlockers = a.approvers.map((id) => names.get(id) ?? id).join(", ");
        return (
          <Row
            key={`${a.origin}|${a.label}`}
            title={`${a.origin.replace(/^https:\/\//, "")} · ${a.label}`}
            detail={[
              a.methods.map((m) => METHOD_WORDS[m] ?? m).join(", "),
              unlockers ? `unlocks on ${unlockers}` : "no approver can unlock it",
              me && !a.approvers.includes(me) ? "not this phone" : "",
              site?.blocked ? "agent may not ask" : "",
              timed ? `may allow up to ${duration(site!.max_grant_ttl_s)}` : "asks every time",
              grant ? `allowed for ${duration(grant.seconds_left)} more` : "",
            ]
              .filter(Boolean)
              .join(" · ")}
            right={
              <>
                {grant ? (
                  <LinkText danger onPress={() => void act(`End approval for ${a.label}`, "grants.revoke", { origin: a.origin, account: a.label })}>
                    End
                  </LinkText>
                ) : null}
                <LinkText
                  onPress={() =>
                    void act(
                      timed ? `Ask every time on ${a.origin}` : `Allow 1 hour on ${a.origin}`,
                      "policy.set_site",
                      { origin: a.origin, set: timed ? { approval: "always" } : { approval: "grant", max_grant_ttl: "1h" }, unset: [] },
                    )
                  }
                >
                  {timed ? "Ask every time" : "Allow 1 h"}
                </LinkText>
              </>
            }
          />
        );
      })}
      <Heading>Add an account</Heading>
      {adding ? (
        <View style={{ gap: 8 }}>
          {[
            { value: site, set: setSite, placeholder: "Site, e.g. github.com", keyboard: "url" as const },
            { value: label, set: setLabel, placeholder: "Account name shown when you approve (default)" },
            { value: username, set: setUsername, placeholder: "Username or email", content: "username" as const },
            { value: password, set: setPassword, placeholder: "Password", secure: true, content: "password" as const },
            { value: seed, set: setSeed, placeholder: "Authenticator seed or otpauth:// link (optional)", secure: true },
          ].map((f) => (
            <TextInput
              key={f.placeholder}
              value={f.value}
              onChangeText={f.set}
              placeholder={f.placeholder}
              placeholderTextColor={theme.muted}
              secureTextEntry={f.secure}
              keyboardType={f.keyboard ?? "default"}
              textContentType={f.content ?? "none"}
              autoCapitalize="none"
              autoCorrect={false}
              style={[local.input, { color: theme.text, borderColor: theme.border, backgroundColor: theme.card }]}
            />
          ))}
          <Text style={{ color: theme.muted }}>
            Sealed on this phone to the computer for this one change, then stored in its vault, which only an approver
            can unlock. Face ID confirms it.
          </Text>
          <Button label="Save with Face ID" filled onPress={() => void save()} />
          <Button
            label="Cancel"
            onPress={() => {
              clearForm();
              setAdding(false);
            }}
          />
        </View>
      ) : (
        <Button label="Add an account…" onPress={() => setAdding(true)} />
      )}
      <Text style={{ color: theme.muted }}>
        “Allow 1 h” lets you approve once for up to an hour on that site; it applies to every account there. Importing
        from a password manager is done in the Mac app.
      </Text>
    </ScrollView>
  );
}

const local = StyleSheet.create({
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16 },
});

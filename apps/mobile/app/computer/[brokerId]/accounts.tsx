import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { RefreshControl, ScrollView, Text } from "react-native";

import { explain, useComputer, useRead } from "@/admin/hooks";
import type { AccountRow, DeviceRow, GrantRow, PolicyView } from "@/admin/types";
import { Banner, Heading, LinkText, Row, duration, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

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

  const reload = () => {
    void accounts.reload();
    void policy.reload();
    void grants.reload();
    void devices.reload();
  };

  return (
    <ScrollView contentContainerStyle={styles.screen} refreshControl={<RefreshControl refreshing={accounts.loading} onRefresh={reload} />}>
      <Banner text={accounts.error ?? policy.error ?? error} />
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
      <Text style={{ color: theme.muted }}>
        “Allow 1 h” lets you approve once for up to an hour on that site; it applies to every account there. Adding and
        importing logins is done in the Mac app.
      </Text>
    </ScrollView>
  );
}

import { Stack, router, useLocalSearchParams } from "expo-router";
import { useEffect } from "react";
import { RefreshControl, ScrollView, Text } from "react-native";

import { useComputer, useRead } from "@/admin/hooks";
import type { DeviceRow, Health, Status } from "@/admin/types";
import { goHome } from "@/approvals/useRequest";
import { computerLabel, loadPairings, savePairing } from "@/storage/pairingStore";
import { Banner, Heading, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const SECTIONS = [
  { path: "accounts", title: "Accounts", detail: "Saved logins: find, add, replace, delete" },
  { path: "sites", title: "Sites", detail: "Rules per site, and sites the agent may never ask for" },
  { path: "devices", title: "Devices", detail: "Phones, Macs and browsers that can approve" },
  { path: "sessions", title: "Agent sessions", detail: "Where the agent is signed in, and timed approvals" },
  { path: "history", title: "History", detail: "Every sign-in asked for, approved or denied" },
  { path: "security", title: "Security", detail: "Lock everything, check the audit log" },
] as const;

export default function ComputerHome() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { pairing, client, missing } = useComputer(brokerId);
  const status = useRead<Status>(client, "status.get");
  const devices = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  // The health check probes the relay and Tailscale and takes a few seconds on
  // the computer, which answers one call at a time: it goes last, after the rest are in.
  const health = useRead<Health>(client, "status.health", undefined, status.data !== undefined && devices.data !== undefined);
  const pending = useRead<{ approvals: unknown[]; handoffs: string[] }>(client, "requests.pending");

  // Remember the computer's own name so lists and Face ID prompts can use it.
  // Read again before saving: the pairing may have been removed meanwhile, and
  // saving a stale copy would bring an unpaired computer back.
  const name = status.data?.computer;
  useEffect(() => {
    if (!name) return;
    void loadPairings().then((all) => {
      const current = all.find((p) => p.brokerId === brokerId);
      if (current && current.computerName !== name) return savePairing({ ...current, computerName: name });
    });
  }, [name, brokerId]);

  if (missing) return <Banner text="This computer is not paired with this phone." />;
  const s = status.data;
  const newDevices = (devices.data?.devices ?? []).filter((d) => !d.is_you && Date.now() / 1000 - d.paired_at < 7 * 86400);

  return (
    <ScrollView
      contentContainerStyle={styles.screen}
      refreshControl={
        <RefreshControl
          refreshing={status.loading && status.data !== undefined}
          onRefresh={() => {
            void status.reload();
            void devices.reload();
            void health.reload();
            void pending.reload();
          }}
        />
      }
    >
      <Stack.Screen options={{ title: name || (pairing ? computerLabel(pairing) : "Computer") }} />
      <Banner text={status.error} />
      {s && s.you_are_owner === false ? (
        <Banner tone="ok" text="This phone can approve, lock and tighten rules here. Loosening a rule is for the first phone or Mac that was paired." />
      ) : null}
      {s?.lockout.locked ? (
        <Banner text={`Locked: every sign-in is refused until ${new Date(s.lockout.until * 1000).toLocaleString()}.`} />
      ) : null}
      {newDevices.map((d) => (
        <Banner key={d.device_id} text={`${d.pending ? "A device is waiting to be confirmed" : "New approver paired"} ${ago(d.paired_at)}: ${d.name} (${d.kind}). Not yours? Remove it in Devices.`} />
      ))}
      {s && !s.audit.intact ? <Banner text="The audit log's hash chain is broken: an entry was edited or removed." /> : null}

      <Heading>Status</Heading>
      {s ? (
        <>
          <Row title="agent-auth" detail={`Answering · version ${s.version} · ${s.isolation === "separate-user" ? "runs as its own user" : "runs as your user"}`} />
          <Row title="Relay" detail={relayLine(s, health.data)} />
          <Row title="Push" detail={pushLine(health.data)} />
          {health.data?.tailscale ? (
            <Row title="Tailscale" detail={health.data.tailscale.found ? `Found${health.data.tailscale.funnel ? " · Funnel ON (relay is public)" : ""}` : "Not found"} />
          ) : null}
          {pending.data ? (
            <Row
              title="Waiting for you"
              detail={`${pending.data.approvals.length} sign-in request${pending.data.approvals.length === 1 ? "" : "s"}${pending.data.handoffs.length ? ` · ${pending.data.handoffs.length} to sign in by hand` : ""}`}
              onPress={goHome}
            />
          ) : null}
          <Row
            title="Saved"
            detail={`${s.accounts} account${s.accounts === 1 ? "" : "s"} · ${s.devices} approver${s.devices === 1 ? "" : "s"} · ${s.standing_grants} timed approval${s.standing_grants === 1 ? "" : "s"}`}
          />
          <Row title="Audit log" detail={`${s.audit.entries} entries · chain ${s.audit.intact ? "intact" : "BROKEN"}`} />
        </>
      ) : status.loading ? (
        <Text style={{ color: theme.muted }}>Asking the computer…</Text>
      ) : null}

      <Heading>Manage</Heading>
      {SECTIONS.map((section) => (
        <Row
          key={section.path}
          title={section.title}
          detail={section.detail}
          onPress={() => router.push({ pathname: `/computer/[brokerId]/${section.path}`, params: { brokerId } })}
        />
      ))}
    </ScrollView>
  );
}

function relayLine(s: Status, h: Health | undefined): string {
  if (!s.relay.configured) return "Not configured";
  if (!h) return s.relay.url;
  return `${h.relay.up ? "Up" : `Down${h.relay.problem ? ` (${h.relay.problem})` : ""}`} · ${s.relay.url}`;
}

function pushLine(h: Health | undefined): string {
  if (!h) return "…";
  const push = h.relay.push;
  if (push === undefined || push === null) return "The relay does not say (update it)";
  const names = (Array.isArray(push) ? push : [push]).filter((p): p is string => typeof p === "string" && p !== "none");
  return names.length ? `On (${names.join(", ")})` : "Off: the phone only sees requests while the app is open";
}

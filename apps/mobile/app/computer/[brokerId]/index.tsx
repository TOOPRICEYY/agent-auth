import { Stack, router, useLocalSearchParams } from "expo-router";
import { RefreshControl, ScrollView, Text } from "react-native";

import { useComputer, useRead } from "@/admin/hooks";
import type { DeviceRow, Health, Status } from "@/admin/types";
import { savePairing } from "@/storage/pairingStore";
import { Banner, Heading, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const SECTIONS = [
  { path: "history", title: "History", detail: "Every sign-in asked for, approved or denied" },
  { path: "accounts", title: "Accounts", detail: "Saved logins (labels only) and how often to ask" },
  { path: "sites", title: "Sites", detail: "Per-site rules and the never-ask list" },
  { path: "sessions", title: "Agent sessions", detail: "What the agent is signed in to, and standing approvals" },
  { path: "devices", title: "Devices", detail: "Phones, Macs and browsers that can approve" },
  { path: "security", title: "Security", detail: "Lock everything, check the audit log" },
] as const;

export default function ComputerHome() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { pairing, client, missing } = useComputer(brokerId);
  const status = useRead<Status>(client, "status.get");
  const devices = useRead<{ devices: DeviceRow[] }>(client, "devices.list");
  const health = useRead<Health>(client, "status.health");
  const pending = useRead<{ approvals: unknown[]; handoffs: string[] }>(client, "requests.pending");

  // Remember the computer's own name so lists and Face ID prompts can use it.
  const name = status.data?.computer;
  if (pairing && name && pairing.computerName !== name) void savePairing({ ...pairing, computerName: name });

  if (missing) return <Banner text="This computer is not paired with this phone." />;
  const s = status.data;
  const newDevices = (devices.data?.devices ?? []).filter((d) => !d.is_you && Date.now() / 1000 - d.paired_at < 7 * 86400);

  return (
    <ScrollView
      contentContainerStyle={styles.screen}
      refreshControl={
        <RefreshControl
          refreshing={status.loading}
          onRefresh={() => {
            void status.reload();
            void devices.reload();
            void health.reload();
            void pending.reload();
          }}
        />
      }
    >
      <Stack.Screen options={{ title: name || pairing?.computerName || "Computer" }} />
      <Banner text={status.error} />
      {s?.lockout.locked ? (
        <Banner text={`Locked: every sign-in is refused until ${new Date(s.lockout.until * 1000).toLocaleString()}.`} />
      ) : null}
      {newDevices.map((d) => (
        <Banner key={d.device_id} text={`${d.pending ? "A device is waiting to be confirmed" : "New approver paired"} ${ago(d.paired_at)}: ${d.name} (${d.kind}). Not you? Unpair it in Devices.`} />
      ))}
      {s && !s.audit.intact ? <Banner text="The audit log's hash chain is broken: an entry was edited or removed." /> : null}

      <Heading>Status</Heading>
      {s ? (
        <>
          <Row title="Broker" detail={`Answering · agent-auth ${s.version} · ${s.isolation === "separate-user" ? "runs as its own user" : "runs as your user"}`} />
          <Row title="Relay" detail={relayLine(s, health.data)} />
          <Row title="Push" detail={pushLine(health.data)} />
          {health.data?.tailscale ? (
            <Row title="Tailscale" detail={health.data.tailscale.found ? `Found${health.data.tailscale.funnel ? " · Funnel ON (relay is public)" : ""}` : "Not found"} />
          ) : null}
          {pending.data ? (
            <Row
              title="Waiting for you"
              detail={`${pending.data.approvals.length} sign-in request${pending.data.approvals.length === 1 ? "" : "s"}${pending.data.handoffs.length ? ` · ${pending.data.handoffs.length} hand-off` : ""}`}
              onPress={() => router.push("/")}
            />
          ) : null}
          <Row
            title="Saved"
            detail={`${s.accounts} account${s.accounts === 1 ? "" : "s"} · ${s.devices} approver${s.devices === 1 ? "" : "s"} · ${s.standing_grants} standing approval${s.standing_grants === 1 ? "" : "s"}`}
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
  if (typeof push === "string") return push === "none" ? "Off: the phone only sees requests when you open the app" : `On (${push})`;
  return JSON.stringify(push);
}

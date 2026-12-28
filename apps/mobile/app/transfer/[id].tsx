import * as Crypto from "expo-crypto";
import { useLocalSearchParams } from "expo-router";
import { useState } from "react";
import { ScrollView, Text } from "react-native";

import { deliverAnswer } from "@/approvals/deliverAnswer";
import { useRequest } from "@/approvals/useRequest";
import type { Verdict } from "@/protocol/types";
import { loadIdentity } from "@/storage/identity";
import { computerLabel } from "@/storage/pairingStore";
import { type DeviceCard, buildTransferDecision, cardMatches, parseDeviceCard, transferSummary } from "@/transfer/transfer";
import {
  ActionButton,
  Card,
  ErrorText,
  ExpiryLabel,
  FromComputer,
  GoneView,
  Loading,
  SendingLabel,
  ScanButton,
  ScannerView,
  SentView,
  UnreachableView,
  rs,
  useScanner,
} from "@/ui/request";
import { useTheme } from "@/ui/theme";

/**
 * Confirm another phone or Mac as an approver.
 *
 * The order of this screen is the security of the feature: nothing can be
 * approved until this phone's camera has read the new device's code and found
 * it to be the device the computer named. A wrong scan is a dead end, not a
 * warning with a Continue button.
 */
export { ErrorBoundary } from "@/ui/Broken";

export default function TransferScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const { state, secondsLeft, busy, error, send, retry } = useRequest("transfer", id);
  const [card, setCard] = useState<DeviceCard | null>(null);
  const [mismatch, setMismatch] = useState(false);
  const [sent, setSent] = useState<{ verdict: Verdict; shared: number; skipped: number } | null>(null);

  const ready = state.kind === "ready" ? state : null;
  const scanner = useScanner((data) => {
    if (!ready) return;
    const scanned = parseDeviceCard(data); // throws with words the scanner shows
    if (cardMatches(ready.request, scanned)) setCard(scanned);
    else setMismatch(true);
  });

  async function answer(verdict: Verdict) {
    if (!ready) return;
    const { request, pairing } = ready;
    let result = { shared: 0, skipped: 0 };
    const ok = await send(async () => {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const now = Math.floor(Date.now() / 1000);
      const who = `${request.new_device.name} on ${computerLabel(pairing)}`;
      const prompt = verdict === "approve" ? `Make ${who} an approver` : `Deny adding ${who}`;
      const out = await identity.key.unlock(prompt, (k) => {
        const built = buildTransferDecision(request, pairing.deviceId, verdict, now, card ?? undefined, {
          open: k.open,
          random: Crypto.getRandomBytes,
        });
        return {
          ...built,
          sig: k.sign(built.decision),
          // Signed in the same unlock: one biometric covers "share the keys" and "this device is mine".
          signedEndorsement: built.endorsement ? { endorsement: built.endorsement, sig: k.sign(built.endorsement) } : undefined,
        };
      });
      await deliverAnswer(pairing, request, request.new_device.name, verdict, {
        decision: out.decision,
        sig: out.sig,
        ...(out.signedEndorsement ? { endorsement: out.signedEndorsement } : {}),
      });
      const released = new Set(out.decision.keys.map((k) => k.item));
      const whole = transferSummary({ ...request, items: request.items.filter((i) => released.has(i.item)) }).logins;
      result = { shared: whole, skipped: out.skipped };
    });
    if (ok) setSent({ verdict, ...result });
  }

  if (sent) {
    return sent.verdict === "approve" ? (
      <SentView
        title="Confirmed"
        body={
          `It can now approve sign-ins, and unlock ${sent.shared} saved login${sent.shared === 1 ? "" : "s"}.` +
          (sent.skipped > 0 ? ` ${sent.skipped} saved item${sent.skipped === 1 ? "" : "s"} could not be opened and ${sent.skipped === 1 ? "was" : "were"} left out.` : "")
        }
      />
    ) : (
      <SentView title="Denied" />
    );
  }
  if (state.kind === "loading") return <Loading />;
  if (state.kind === "unreachable") return <UnreachableView computers={state.computers} onRetry={retry} />;
  if (state.kind === "gone") return <GoneView id={id} why={state.why} />;

  const { request } = state;
  const summary = transferSummary(request);

  if (scanner.scanning) {
    return (
      <ScannerView
        scanner={scanner}
        hint={`On ${request.new_device.name}: open agent-auth and show this device's code (Settings on a phone, “This Mac” on a Mac).`}
      />
    );
  }

  return (
    <ScrollView contentContainerStyle={rs.scroll}>
      <Text style={[rs.label, { color: theme.muted }]}>Your computer asks to add an approver</Text>
      <Text style={[rs.origin, { color: theme.text }]}>{request.new_device.name}</Text>
      <FromComputer pairing={state.pairing} />

      <Card>
        <Text style={[rs.body, rs.left, { color: theme.text }]}>
          It will be able to approve sign-ins, and to unlock {summary.logins} saved login{summary.logins === 1 ? "" : "s"} on{" "}
          {summary.sites.length} site{summary.sites.length === 1 ? "" : "s"}, the same as this phone.
          {" "}If it is a phone, it can also approve updates of agent-auth there, where this one can.
        </Text>
        {summary.sites.slice(0, 8).map((site) => (
          <Text key={site} style={[rs.small, { color: theme.muted }]}>
            {site}
          </Text>
        ))}
        {summary.sites.length > 8 ? <Text style={[rs.small, { color: theme.muted }]}>and {summary.sites.length - 8} more</Text> : null}
        <Text style={[rs.small, { color: theme.muted }]}>Only do this for a device that is yours and in front of you right now.</Text>
      </Card>

      {mismatch ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
            The device you scanned is not the one your computer asked about. Nothing was shared. This should not happen
            by accident: deny this request and check the computer.
          </Text>
        </Card>
      ) : card ? (
        <Card tone="ok">
          <Text style={[rs.body, rs.left, { color: theme.text }]}>
            Scanned {card.name} ({card.kind === "mac" ? "a Mac" : "a phone"}). It matches.
          </Text>
        </Card>
      ) : (
        <ScanButton scanner={scanner} label="Scan the new device's code" disabled={busy} />
      )}

      <ErrorText text={error} />
      <SendingLabel id={id} />
      <ExpiryLabel secondsLeft={secondsLeft} askedAt={request.created_at} />
      {card && !mismatch ? (
        <ActionButton color={theme.approve} label="Make it an approver" busy={busy} disabled={busy} onPress={() => void answer("approve")} />
      ) : null}
      <ActionButton color={theme.deny} outline label="Deny" disabled={busy} onPress={() => void answer("deny")} />
    </ScrollView>
  );
}

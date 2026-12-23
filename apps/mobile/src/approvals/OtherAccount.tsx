import { useState } from "react";
import { Text, View } from "react-native";

import { AdminClient, AdminRefused } from "@/admin/client";
import { explain } from "@/admin/hooks";
import type { Pairing } from "@/storage/pairingStore";
import { LinkText } from "@/ui/controls";
import { ActionButton, ErrorText, rs } from "@/ui/request";
import { useTheme } from "@/ui/theme";

import { NextRequest } from "./NextRequest";
import { answering } from "./inbox";
import { type Asked, asksAgain, offered, rememberedOthers } from "./otherAccounts";

/** Asking for another account in place of the one in a request. It approves nothing: the computer sends a new request. */
export function useOtherAccount(settle: () => void) {
  const [others, setOthers] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [switched, setSwitched] = useState<{ pairing: Pairing; asked: Asked; label: string } | null>(null);

  const attempt = async (work: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (e) {
      setError(
        e instanceof AdminRefused && e.code === "not_found"
          ? "That account cannot be used for this request, or the request is no longer waiting. Nothing was approved."
          : explain(e),
      );
    } finally {
      setBusy(false);
    }
  };

  const show = (pairing: Pairing, asked: Asked) =>
    attempt(async () => {
      const known = rememberedOthers(pairing.brokerId, asked);
      if (known) return setOthers(known);
      const read = await new AdminClient(pairing).read<{ others: { label: string }[] }>("requests.accounts", { request_id: asked.id });
      setOthers(read.others.map((o) => o.label));
    });

  const pick = (pairing: Pairing, asked: Asked, label: string) =>
    attempt(async () => {
      // The request leaves the relay before the computer's word arrives here. That is not a withdrawal to report.
      answering(asked.id);
      await new AdminClient(pairing).write(`Ask again for ${label} on ${asked.origin}`, "requests.switch_account", { request_id: asked.id, label });
      settle();
      setSwitched({ pairing, asked, label });
    });

  return { others, busy, error, switched, show, pick, close: () => setOthers(null) };
}

type Other = ReturnType<typeof useOtherAccount>;

export function OtherAccount({ other, pairing, asked, disabled }: { other: Other; pairing: Pairing; asked: Asked; disabled: boolean }) {
  const theme = useTheme();
  if (!offered(pairing.brokerId, asked)) return null;
  return (
    <View style={{ gap: 8 }}>
      {other.others === null ? (
        <LinkText disabled={disabled || other.busy} onPress={() => void other.show(pairing, asked)}>
          {other.busy ? "Asking the computer…" : "Use another account…"}
        </LinkText>
      ) : other.others.length === 0 ? (
        <Text style={[rs.small, { color: theme.muted }]}>No other account can be used here.</Text>
      ) : (
        <>
          <Text style={[rs.small, { color: theme.muted }]}>
            The computer then asks again for the account you pick. Nothing is approved until you approve that.
          </Text>
          {other.others.map((label) => (
            <ActionButton
              key={label}
              color={theme.accent}
              outline
              label={`Use ${label}`}
              disabled={disabled || other.busy}
              onPress={() => void other.pick(pairing, asked, label)}
            />
          ))}
          <LinkText disabled={other.busy} onPress={other.close}>
            Keep {asked.account}
          </LinkText>
        </>
      )}
      <ErrorText text={other.error} />
    </View>
  );
}

/** After the switch: the new request opens by itself, and is approved like any other. */
export function AfterSwitch({ pairing, asked, label }: { pairing: Pairing; asked: Asked; label: string }) {
  return (
    <NextRequest
      pairing={pairing}
      isNext={(found) => asksAgain(asked, label, found)}
      words={`Asking again for ${label}…`}
      waitMs={20_000}
      nothing={{ title: "No new request yet", body: `Nothing was approved. If the agent still wants ${label}, its request opens here, or shows up in the list.` }}
    />
  );
}

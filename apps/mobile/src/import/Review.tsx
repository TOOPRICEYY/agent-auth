import * as Crypto from "expo-crypto";
import { router } from "expo-router";
import { useRef, useState } from "react";
import { ScrollView, Text } from "react-native";

import { type AdminClient, AdminRefused } from "@/admin/client";
import { explain } from "@/admin/hooks";
import { type ImportCounts, type Plan, type Progress, sealPlan, sendImport } from "@/import/run";
import type { VaultItem } from "@/import/seal";
import { Banner, Button, Heading, Row, Toggle, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const random = (n: number) => Crypto.getRandomBytes(n);
const bare = (origin: string) => origin.replace(/^https:\/\//, "");
const some = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * The last step of every import: what goes where, one Face ID, and what became
 * of each thing. `moving`: authenticator codes already saved on the computer,
 * which take the place of the ones there.
 */
export function Review(props: { plan: Plan; client: AdminClient; computer: string; source: string; moving?: boolean; onBack: () => void }) {
  const theme = useTheme();
  const { plan, computer, moving } = props;
  const [replace, setReplace] = useState(!!moving);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [counts, setCounts] = useState<ImportCounts | null>(null);
  const [tooLong, setTooLong] = useState<string[]>([]);
  const [stale, setStale] = useState(false);
  // Kept across tries: after a lost answer the same items go again, and the computer stores them once.
  const sealed = useRef<Record<string, VaultItem>[] | null>(null);
  const sent = useRef(new Map<number, ImportCounts>());
  const [begun, setBegun] = useState(false);

  const logins = plan.ready.map((r) => r.login);
  const codes = logins.filter((l) => l.totp).length;
  const passkeys = logins.reduce((n, l) => n + l.passkeys.length, 0);

  async function go() {
    setError(null);
    setBegun(true);
    try {
      if (!sealed.current) {
        setProgress({ phase: "sealing", done: 0, total: plan.ready.length });
        const out = await sealPlan(plan, Math.floor(Date.now() / 1000), random, setProgress);
        sealed.current = out.batches;
        setTooLong(out.tooLong);
      }
      const prompt = moving ? `Keep ${some(codes, "authenticator code")} on this phone only` : `Import ${some(logins.length, "login")} to ${computer}`;
      setCounts(await sendImport(props.client, prompt, sealed.current, { replace, source: props.source }, sent.current, setProgress));
    } catch (e) {
      setStale(e instanceof AdminRefused && e.code === "approvers_changed");
      setError(explain(e));
    } finally {
      setProgress(null);
    }
  }

  if (counts) {
    const stored = [
      counts.password ? some(counts.password, "password") : "",
      counts.totp ? some(counts.totp, "authenticator code") : "",
      counts.passkey ? some(counts.passkey, "passkey") : "",
    ].filter(Boolean);
    return (
      <ScrollView contentContainerStyle={styles.screen}>
        <Banner tone="ok" text={stored.length ? `Saved ${stored.join(", ")} on ${computer}.` : `Nothing new to save on ${computer}.`} />
        {counts.skipped ? <Text style={{ color: theme.muted }}>{some(counts.skipped, "item was", "items were")} already there and left as they were.</Text> : null}
        {tooLong.length ? <Banner text={`Not saved, too long to store: ${tooLong.map(bare).join(", ")}.`} /> : null}
        {plan.unsealable.length ? <Banner text={`Not saved, because this phone may not approve for them: ${plan.unsealable.map(bare).join(", ")}.`} /> : null}
        <CodesLeftOut plan={plan} />
        {counts.totp ? <KeepOldApp /> : null}
        {plan.leftOut.length ? <LeftOut names={plan.leftOut} /> : null}
        <Button filled label="Done" onPress={() => (router.canGoBack() ? router.back() : router.replace("/"))} />
      </ScrollView>
    );
  }
  return (
    <ScrollView contentContainerStyle={styles.screen}>
      <Heading>To {computer}</Heading>
      <Text style={{ color: theme.text, fontSize: 16 }}>
        {logins.length ? `${some(logins.length, "login")} on ${some(new Set(logins.map((l) => l.origin)).size, "site")}.` : "Nothing here can be imported."}
        {logins.some((l) => l.password || l.passkeys.length)
          ? " Passwords and passkeys are encrypted on this phone, and the computer cannot read them until you approve a sign-in."
          : ""}
      </Text>
      {passkeys ? (
        <Banner
          text={`${passkeys === 1 ? "One is a passkey, and it is" : `${passkeys} are passkeys, and they are`} a copy of your own. To take a passkey back from the agent you would have to delete it at the site, which ends yours too. If a site lets you have several, giving the agent its own is safer.`}
        />
      ) : null}
      {codes ? (
        <Text style={{ color: theme.text, fontSize: 16 }}>
          {some(codes, "authenticator code")} will open on your phones only. Each time a site asks for one, your phone asks you, works out the
          code and sends just that one. The computer never gets what makes the codes.
        </Text>
      ) : null}
      <CodesLeftOut plan={plan} />
      {plan.alreadyStored && !moving ? (
        <Row
          title={`Replace ${some(plan.alreadyStored, "password or code", "passwords or codes")} already saved`}
          detail="Off: the ones on the computer are kept."
          right={<Toggle label="Replace what is already saved" value={replace} onChange={setReplace} disabled={begun} />}
        />
      ) : null}
      {plan.blocked.length ? (
        <Text style={{ color: theme.muted }}>The agent stays blocked from {plan.blocked.map(bare).join(", ")}.</Text>
      ) : null}
      {plan.unsealable.length ? (
        <Banner text={`Left out, because this phone may not approve for them: ${plan.unsealable.map(bare).join(", ")}.`} />
      ) : null}
      {plan.leftOut.length ? <LeftOut names={plan.leftOut} /> : null}
      <Banner text={error} />
      {error && sent.current.size ? (
        <Banner text={`Only ${sent.current.size} of ${sealed.current?.length} parts are saved so far. Try again sends the rest.`} />
      ) : null}
      <Button
        filled
        label={progress ? "" : error ? "Try again" : `${moving ? "Move" : "Import"} with Face ID`}
        busy={!!progress}
        disabled={!logins.length || stale}
        onPress={() => void go()}
      />
      {progress ? (
        <Text style={{ color: theme.muted }}>
          {progress.phase === "sealing" ? `Encrypting ${progress.done} of ${progress.total}…` : `Sending part ${Math.min(progress.done + 1, progress.total)} of ${progress.total}…`}
        </Text>
      ) : (
        <Button label="Back" onPress={props.onBack} />
      )}
    </ScrollView>
  );
}

function CodesLeftOut({ plan }: { plan: Plan }) {
  return (
    <>
      {plan.codesTooOld ? (
        <Banner text={`${some(plan.codesTooOld, "authenticator code")} left out: agent-auth on that computer is too old to keep codes on the phone. Update it, then import again.`} />
      ) : null}
      {plan.codesNoPhone.length ? (
        <Banner text={`Authenticator codes left out, because no phone may approve for these sites: ${plan.codesNoPhone.map(bare).join(", ")}.`} />
      ) : null}
    </>
  );
}

function KeepOldApp() {
  const theme = useTheme();
  return (
    <Text style={{ color: theme.muted }}>
      Keep the codes in your old app too, or keep each site&apos;s recovery codes. If you lose this phone and have no other phone paired, the
      codes here are gone.
    </Text>
  );
}

/** Approvers this phone cannot vouch for: another device confirmed them, so their keys are only the computer's word. */
function LeftOut({ names }: { names: Plan["leftOut"] }) {
  const theme = useTheme();
  return (
    <Text style={{ color: theme.muted }}>
      {names.map((d) => d.name).join(" and ")} will not be able to approve these sign-ins, because this phone has never scanned{" "}
      {names.length === 1 ? "its code" : "their codes"}. To share the keys afterwards, run{" "}
      {names.map((d) => `“agent-auth devices --grant ${d.id}”`).join(" and ")} on the computer and scan the code with this phone.
    </Text>
  );
}

import * as Application from "expo-application";
import * as Clipboard from "expo-clipboard";
import * as Crypto from "expo-crypto";
import { useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Alert, RefreshControl, ScrollView, Text } from "react-native";

import { AdminRefused } from "@/admin/client";
import { explain, useComputer, useRead, useWrite } from "@/admin/hooks";
import { loadIdentity } from "@/storage/identity";
import { computerLabel } from "@/storage/pairingStore";
import { type Checked, type Offer, type UpdateStatus, askGitHub, blocked, INSTALL_LIMIT_S, buildApproval, cautions, extensionLine, installing, keyCode, otherCode, readStatus, short, testsSaid, whoMay, whyNot } from "@/updates/updates";
import { Banner, Button, Heading, Row, ago, styles } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

const POLL_MS = 2500;
const CHECK_LIMIT_MS = 3 * 60_000;
const SHOWN = 12;

export { ErrorBoundary } from "@/ui/Broken";

export default function Updates() {
  const theme = useTheme();
  const { brokerId } = useLocalSearchParams<{ brokerId: string }>();
  const { pairing, client } = useComputer(brokerId);
  const status = useRead<unknown>(client, "updates.status");
  const write = useWrite(client);
  const [waitingFor, setWaitingFor] = useState<"check" | "install" | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [checked, setChecked] = useState<{ of: string; said: Checked }>();
  // Worked out here from this phone's own key, never taken from the computer (see `otherCode`).
  const [code, setCode] = useState<string | null>();
  useEffect(() => {
    void loadIdentity()
      .then(async (me) => setCode(me ? keyCode(await me.key.publicKey()) : null))
      .catch(() => setCode(null));
  }, []);
  const here = useRef(true);
  useEffect(() => {
    here.current = true;
    return () => void (here.current = false);
  }, []);

  const answered = status.data;
  const s = useMemo(() => (answered === undefined ? undefined : readStatus(answered)), [answered]);
  const offer = s?.offer ?? null;
  // A version from before this screen: the same command brings it up to date and switches this on.
  const older = status.code === "unknown_op";
  // It cannot say whether the command fits there; whether agent-auth has a user of its own, it can.
  const there = useRead<{ isolation: string }>(client, "status.get", undefined, older);
  const lies = !older && !!code && otherCode(code, s);
  const name = pairing ? computerLabel(pairing) : "this computer";
  const build = Number(Application.nativeBuildVersion) || null;
  const underWay = !!s && installing(s, Date.now() / 1000);
  const busy = waitingFor !== null || write.busy || underWay;

  // True only of a look that came after the last change: one that was not kept is still out there.
  const upToDate = !!s?.checked_at && s.checked_at > Math.max(s.installed?.at ?? 0, s.last?.at ?? 0);

  // This phone's own look at GitHub, once per pair of versions.
  const offered = offer && `${s?.installed?.commit}...${offer.from}...${offer.commit}`;
  useEffect(() => {
    if (!s || !offered || checked?.of === offered) return;
    let current = true;
    void askGitHub(s).then((said) => current && setChecked({ of: offered, said }));
    return () => void (current = false);
  }, [s, offered, checked]);
  const said = checked && checked.of === offered ? checked.said : undefined;

  /** A failure in the app's own words, or the computer's marked as such. */
  const ours = (e: unknown) => whyNot(explain(e), e instanceof AdminRefused ? e.code : null, name) ?? "";

  const { setData } = status;
  /** Ask again and again until the updater is done. The computer goes quiet for a while when it restarts: that is no failure. */
  const follow = useCallback(
    async (what: "check" | "install") => {
      if (!client) return;
      setWaitingFor(what);
      setProblem(null);
      const end = Date.now() + (what === "check" ? CHECK_LIMIT_MS : INSTALL_LIMIT_S * 1000);
      try {
        while (here.current && Date.now() < end) {
          await new Promise((r) => setTimeout(r, POLL_MS));
          try {
            const answer = await client.read<unknown>("updates.status", {}, false);
            if (!here.current) return;
            setData(answer);
            const next = readStatus(answer);
            if (next.phase === "idle" && !next.waiting) return;
          } catch {
            /* restarting, or a moment without a connection */
          }
        }
        if (here.current) setProblem(`${name} has not finished. Pull down to look again.`);
      } finally {
        if (here.current) setWaitingFor(null);
      }
    },
    [client, name, setData],
  );

  async function look() {
    if (!client) return;
    setWaitingFor("check");
    setProblem(null);
    write.setDone(null);
    try {
      await client.read("updates.check");
    } catch (e) {
      setProblem(ours(e));
      setWaitingFor(null);
      return;
    }
    setChecked(undefined);
    await follow("check");
  }

  async function approve(action: "install" | "rollback") {
    if (!client || !s || !pairing) return;
    const to = action === "install" ? s.offer : s.previous;
    const out = await write.run(
      action === "install" ? `Update ${name} to ${short(to?.commit)}` : `Put ${name} back to ${short(to?.commit)}`,
      "updates.approve",
      (sign) => {
        const approval = buildApproval({
          action,
          status: s,
          brokerId: pairing.brokerId,
          deviceId: pairing.deviceId,
          nowS: Math.floor(Date.now() / 1000),
          random: (n) => Crypto.getRandomBytes(n),
        });
        return { approval, sig: sign(approval) };
      },
      { explain: ours },
    );
    if (out) await follow("install");
  }

  function confirmBack() {
    Alert.alert("Go back to the version before?", `${name} runs ${short(s?.previous?.commit)} again. Sign-ins under way there are interrupted.`, [
      { text: "Cancel", style: "cancel" },
      { text: "Go back", style: "destructive", onPress: () => void approve("rollback") },
    ]);
  }

  return (
    <ScrollView
      contentContainerStyle={styles.screen}
      refreshControl={<RefreshControl refreshing={status.loading && s !== undefined && waitingFor === null} onRefresh={() => {
            void status.reload();
            if (older) void there.reload();
          }} />}
    >
      <Banner text={waitingFor ? null : ((older ? there.error && whyNot(there.error, there.code, name) : whyNot(status.error, status.code, name)) ?? write.error ?? problem)} />
      {lies ? (
        <Banner text={`${name} names another code for this phone than the phone's own key has. Something there may not be telling the truth. Do not use a code from the computer, and find out why before you install or approve anything there.`} />
      ) : null}
      {older ? (
        there.data ? <SetUp name={name} code={code} possible={there.data.isolation === "separate-user"} older /> : <Asking loading={there.loading} />
      ) : !s ? (
        <Asking loading={status.loading} />
      ) : !s.set_up ? (
        lies ? null : <SetUp name={name} code={code} possible={s.possible} />
      ) : (
        <>
          <LastTime status={s} />
          <Heading>Installed</Heading>
          <Row title={`Version ${short(s.installed?.commit)}`} detail={s.installed?.at ? `Since ${ago(s.installed.at)}` : undefined} />
          <Row title="Updates come from" detail={`${s.repo}, ${s.branch} branch`} />
          <Row title="Who may start one" detail={whoMay(s)} />
          {s.you_may || !code || lies ? null : (
            <Text style={{ color: theme.muted }}>
              {s.pair_to_allow
                ? "This phone can look, but not update yet. To allow it, run “agent-auth pair” at the computer and scan the code it shows with this phone. Nothing you have here is lost."
                : `This phone can look, but not update. To change that, run the installer at the computer with this phone's code: ${code}`}
            </Text>
          )}

          <Heading>Newer version</Heading>
          {waitingFor === "install" || underWay ? (
            <Banner tone="ok" text={`${name} is updating. This takes a few minutes, and it stops answering for a moment while it restarts.`} />
          ) : offer ? (
            <Offered offer={offer} said={said} build={build} busy={busy} may={!!s.you_may && !lies} onInstall={() => void approve("install")} />
          ) : (
            <Text style={{ color: theme.muted }}>
              {s.error ? "" : upToDate ? `Nothing newer when last looked, ${ago(s.checked_at ?? 0)}.` : s.checked_at ? "Look again to see whether there is a newer one." : "Not looked yet. The computer never looks by itself."}
            </Text>
          )}
          {s.phase === "installing" && !underWay && waitingFor === null ? (
            <Banner text="An update there did not finish. Look for a newer version: that starts the updater again, and it puts things in order first." />
          ) : null}
          {s.error && !(s.last?.action === "refused" && s.last.detail === s.error) ? <Banner text={`The last look did not work. The computer says: ${s.error}.`} /> : null}
          <Button label="Look for a newer version" busy={waitingFor === "check"} disabled={busy} onPress={() => void look()} />

          {s.previous && s.you_may && !lies ? (
            <>
              <Heading>Version before</Heading>
              <Row title={`Version ${short(s.previous.commit)}`} detail="Still on the computer" />
              <Button danger label="Go back to it…" disabled={busy} onPress={confirmBack} />
            </>
          ) : null}
          <Chromes status={s} />
        </>
      )}
    </ScrollView>
  );
}

function LastTime({ status }: { status: UpdateStatus }) {
  const last = status.last;
  if (!last || Date.now() / 1000 - last.at > 7 * 86400) return null;
  if (last.action === "refused") return <Banner text={`Not installed, ${ago(last.at)}. The computer says: ${last.detail}.`} />;
  if (!last.ok) return <Banner text={`Version ${short(last.to)} was not kept, ${ago(last.at)}. ${last.detail}`} />;
  const words = last.action === "rollback" ? `Back on version ${short(last.to)}` : `Updated to version ${short(last.to)}`;
  return <Banner tone="ok" text={`${words}, ${ago(last.at)}.${last.detail ? ` ${last.detail}` : ""}`} />;
}

function Offered(props: { offer: Offer; said: Checked | undefined; build: number | null; busy: boolean; may: boolean; onInstall: () => void }) {
  const { offer, said, build } = props;
  const theme = useTheme();
  const [all, setAll] = useState(false);
  const stop = blocked(offer, said, build);
  const list = said?.state === "agrees" ? said.commits : said?.state === "unlisted" ? [] : offer.commits;
  const total = said?.state === "agrees" ? said.total : said?.state === "unlisted" ? 0 : offer.total;
  const shown = all ? list : list.slice(0, SHOWN);
  return (
    <>
      <Row
        title={`Version ${short(offer.commit)}`}
        detail={[
          total ? `${total} change${total === 1 ? "" : "s"} since yours` : null,
          testsSaid(offer, said) === "passed" ? "tests passed" : null,
          said?.state === "agrees" ? "this phone checked it with GitHub" : said ? null : "asking GitHub…",
        ]
          .filter(Boolean)
          .join(" · ")}
      />
      {stop ? <Banner text={stop} /> : cautions(offer, said).map((line) => <Banner key={line} text={line} />)}
      {shown.map((c) => (
        <Row key={c.sha} title={c.title || short(c.sha)} detail={`${c.by} · ${c.sha.slice(0, 7)}`} />
      ))}
      {list.length > shown.length ? <Button label={`Show all ${list.length}`} onPress={() => setAll(true)} /> : null}
      {list.length ? <Text style={{ color: theme.muted }}>The titles are what the authors wrote. Install only what you expect to see here.</Text> : null}
      {props.may && !stop ? <Button filled label="Install with Face ID" busy={props.busy} disabled={!said} onPress={props.onInstall} /> : null}
    </>
  );
}

function Asking({ loading }: { loading: boolean }) {
  const theme = useTheme();
  return <Text style={{ color: theme.muted }}>{loading ? "Asking the computer…" : ""}</Text>;
}

function SetUp({ name, code, possible = true, older = false }: { name: string; code: string | null | undefined; possible?: boolean; older?: boolean }) {
  const theme = useTheme();
  const [copied, setCopied] = useState(false);
  const command = `sudo scripts/install-separate-user.sh --updates-from ${code}`;
  if (!possible) {
    return (
      <Text style={{ color: theme.muted }}>
        {older ? `agent-auth on ${name} is from before updates by phone. ` : ""}Updating from this phone needs agent-auth to run as its own user on {name}, so that nothing else there can change it. It runs as your user now.
      </Text>
    );
  }
  if (code === null) return <Banner text="This phone's own key could not be read, so it has no code to show. Close the app and open it again." />;
  if (!code) return null;
  return (
    <>
      {older ? (
        <Text style={{ color: theme.text, fontSize: 16 }}>agent-auth on {name} is from before updates by phone. The command below brings it up to date as well.</Text>
      ) : null}
      <Text style={{ color: theme.text, fontSize: 16 }}>
        Set this up once at {name}. From then on agent-auth there is updated only when this phone approves, and nobody has to sit at it.
      </Text>
      <Heading>This phone's code</Heading>
      <Text selectable accessibilityLabel="This phone's code" style={{ color: theme.text, fontSize: 24, fontWeight: "600", letterSpacing: 1 }}>
        {code}
      </Text>
      <Text style={{ color: theme.muted }}>In a fresh copy of the agent-auth repository at the computer, run this. Check that the code in it is the one above.</Text>
      <Text selectable style={{ color: theme.text, fontFamily: "Menlo" }}>
        {command}
      </Text>
      <Button label={copied ? "Copied" : "Copy the command"} onPress={() => void Clipboard.setStringAsync(command).then(() => setCopied(true))} />
    </>
  );
}

function Chromes({ status }: { status: UpdateStatus }) {
  const theme = useTheme();
  const rows = status.extension?.browsers ?? [];
  const other = rows.some((b) => !b.managed);
  if (!rows.length) return null;
  return (
    <>
      <Heading>Chrome extension</Heading>
      {rows.map((b) => (
        <Row key={b.name} title={b.name} detail={extensionLine(b)} />
      ))}
      {other ? (
        <Text style={{ color: theme.muted }}>In that Chrome, once: open chrome://extensions, choose Load unpacked, and pick {status.extension?.folder}. From then on it follows updates by itself.</Text>
      ) : null}
    </>
  );
}

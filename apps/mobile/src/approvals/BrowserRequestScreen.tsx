import * as Crypto from "expo-crypto";
import { useEffect, useRef, useState } from "react";
import { Text, View } from "react-native";
import { Stack } from "expo-router";

import { lacksKeys } from "@/approvals/decide";
import { deliverAnswer } from "@/approvals/deliverAnswer";
import { relayFor } from "@/approvals/inbox";
import { NextRequest, SignInGoesOn } from "@/approvals/NextRequest";
import { nextStepOf } from "@/approvals/nextStep";
import { AskCard, FieldsCard, PageWords } from "@/approvals/AskCard";
import { AfterSwitch, OtherAccount, useOtherAccount } from "@/approvals/OtherAccount";
import { openedAsNext, openedByItself } from "@/approvals/opening";
import { useRequest } from "@/approvals/useRequest";
import { type BrowserCard, askedByAgent, browserMatches, buildFillDecision, buildPick, buildTextInstead, fillWhat, linkChoices, parseBrowserCard } from "@/fill/fill";
import { type Typed, allTyped, answersOf, asksPrivate, clip, ownCodeFits, pageLine, pageText, waitsElsewhere } from "@/fill/ask";
import { hostName, sameSite } from "@/protocol/site";
import type { FillRequest, LinkScope, SessionRequest, Verdict } from "@/protocol/types";
import { buildSessionDecision, sessionAskedBy, sessionWith } from "@/session/session";
import { findBrowser, pinBrowser } from "@/storage/browserStore";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, computerLabel } from "@/storage/pairingStore";
import {
  ActionButton,
  CameraRefused,
  Card,
  ErrorText,
  FromComputer,
  GoneView,
  Loading,
  NoKeysCard,
  SendingLabel,
  CodeCard,
  ScannerView,
  SentView,
  UnreachableView,
  isCode,
  rs,
  sendsItself,
  useScanner,
} from "@/ui/request";
import { FOOTER_SCALE, FooterNote, ReasonLine, RequestFrame, SiteLine } from "@/ui/RequestFrame";
import { Chip } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

// How long the site gets to offer or send its text before this screen says that nothing came.
const TEXT_WAIT_MS = 40_000;
const CODE_SAFETY = "A text may still be on its way. Give its code to nobody, and type it only when this app asks for it.";

/** An address without the part that is the same for all of them. A plain http one keeps it. */
const hostOf = (origin: string): string => origin.replace(/^https:\/\//, "");

/** The page did not need an answer any more. What it asks next, if anything, opens by itself. */
function WentOn({ pairing, asked }: { pairing: Pairing; asked: FillRequest }) {
  return (
    <NextRequest
      pairing={pairing}
      isNext={(f) => nextStepOf(asked, f)}
      words="The page went on, or the agent stopped waiting. Looking for a next step."
      waitMs={15_000}
      nothing={{ title: "No longer waiting", body: "The page went on, or the agent stopped waiting. Nothing more is asked of you now." }}
    />
  );
}

/** After picking one of the ways a page offers: Chrome presses it, and what the page shows next opens here by itself. */
function PickWait({ pairing, asked }: { pairing: Pairing; asked: FillRequest }) {
  return (
    <NextRequest
      pairing={pairing}
      isNext={(f) => nextStepOf(asked, f)}
      words={`Passing your choice to ${asked.origin}…`}
      waitMs={TEXT_WAIT_MS}
      nothing={{
        title: "Nothing more yet",
        body: `Your choice was sent. If the site needs anything else, a new request opens here, or shows up in the list. ${CODE_SAFETY}`,
      }}
    />
  );
}

/** After "text me instead": Chrome works the site's page, and its next request opens here by itself. */
function TextWait({ pairing, asked }: { pairing: Pairing; asked: FillRequest }) {
  return (
    <NextRequest
      pairing={pairing}
      isNext={(f) => nextStepOf(asked, f)}
      words={asked.text_offer ? `Asking ${asked.origin} to text you the code…` : `Opening the text option on ${asked.origin}…`}
      waitMs={TEXT_WAIT_MS}
      nothing={{
        title: "Nothing from the site yet",
        body: `Chrome may not have been able to use the site's text option. If it could not, the agent is told and can ask again. A new request opens here, or shows up in the list. ${CODE_SAFETY}`,
      }}
    />
  );
}

/**
 * The two requests that end in the person's own Chrome: filling a login into
 * it ("fill"), and signing it in by handing it a session ("session").
 *
 * Two things on this screen carry the security, the same for both. The four
 * digits: Chrome shows them, and this screen shows the ones in the request,
 * so a request from anything else on the computer does not match. And the
 * pin: what is approved is sealed only to an extension this camera has
 * scanned. The first request from a new Chrome asks for that scan; a scan
 * that does not match the request is a dead end.
 *
 * A request can come from the agent, with nobody at the browser having
 * clicked. That is a different question ("may the agent be signed in here?")
 * and the screen says so before anything else, in the warning colours. The
 * reason given, marked as unverified, stays on screen with the buttons. Deny
 * then has a second form that ends it for the site.
 *
 * A fill can also carry what the page asks at this step (`ask`): its words are
 * drawn as the page's, and answered by picking, typing, or doing it elsewhere.
 */
export function BrowserRequestScreen({ mode, id }: { mode: "fill" | "session"; id: string }) {
  const theme = useTheme();
  const { state, secondsLeft, busy: sending, held, error, send, retry, settle } = useRequest(mode, id);
  const other = useOtherAccount(settle);
  const busy = sending || other.busy || held;
  const [pinned, setPinned] = useState<BrowserCard | null | undefined>(undefined);
  const [mismatch, setMismatch] = useState(false);
  const [otp, setOtp] = useState("");
  const [typing, setTyping] = useState(false);
  const [typed, setTyped] = useState<Typed>({});
  const [picked, setPicked] = useState<string | null>(null);
  const [linkAs, setLinkAs] = useState<LinkScope | null>(null);
  const [sent, setSent] = useState<{ verdict: Verdict | "text" | "pick"; never: boolean } | null>(null);

  const ready = state.kind === "ready" ? state : null;
  const fill = mode === "fill" && ready ? (ready.request as FillRequest) : null;
  // Kept for when it is withdrawn while open: a page that waited for another app goes on by itself once approved there.
  const waited = useRef<{ pairing: Pairing; asked: FillRequest } | null>(null);
  if (ready && fill?.ask && (fill.ask.kind === "wait" || waitsElsewhere(fill))) waited.current = { pairing: ready.pairing, asked: fill };
  // The narrower link unless the person picks the wider one, or the request needs it.
  const scopes = fill ? linkChoices(fill) : [];
  const scope = linkAs ?? scopes[0];
  const browserKey = ready?.request.browser.enc_public_key;
  useEffect(() => {
    if (!browserKey) return;
    let alive = true;
    void findBrowser(browserKey).then((found) => alive && setPinned(found));
    return () => {
      alive = false;
    };
  }, [browserKey]);

  const scanner = useScanner(async (data) => {
    if (!ready) return;
    const card = parseBrowserCard(data); // throws with words the scanner shows
    const matches =
      mode === "fill" ? browserMatches(ready.request as FillRequest, card) : card.enc_public_key === ready.request.browser.enc_public_key;
    if (!matches) return setMismatch(true);
    setPinned(await pinBrowser(card));
  });

  async function answer(verdict: Verdict | "text" | "pick", never = false) {
    if (!ready) return;
    const { request, pairing } = ready;
    const ok = await send(async () => {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const ask = fill?.ask;
      // Nothing to send: the page waits for something done in another app.
      const waits = !!fill && waitsElsewhere(fill);
      const typedIn = fill && ask?.inputs?.length && !(ownCodeFits(fill, pairing.deviceId) && !typing) ? answersOf(ask, typed) : undefined;
      const where = `${request.origin} on ${computerLabel(pairing)}`;
      const prompt =
        verdict === "text"
          ? `Use the text option of ${where}`
          : verdict === "pick"
            ? `Choose how to go on at ${where}`
            : verdict === "deny"
              ? `Deny Chrome sign-in to ${where}`
              : waits
                ? `Go on with the sign-in to ${where}`
                : mode === "fill"
                  ? `Fill ${fill?.login_origin ? `the login for ${fill.login_origin} into ` : ""}${request.origin} in ${fill?.own_browser ? "agent-auth's own browser" : "Chrome"} on ${computerLabel(pairing)}${fill?.sends_to ? `, which sends it to ${fill.sends_to}` : ""}`
                  : `Sign Chrome in to ${where}`;
      const now = Math.floor(Date.now() / 1000);
      const signed = await identity.key.unlock(prompt, (k) => {
        const releaser = { open: k.open, random: Crypto.getRandomBytes };
        const decision =
          verdict === "text"
            ? buildTextInstead(request as FillRequest, pairing.deviceId, now)
            : verdict === "pick"
              ? buildPick(request as FillRequest, pairing.deviceId, now, picked ?? "", pinned ?? undefined)
              : mode === "fill"
                ? buildFillDecision(request as FillRequest, pairing.deviceId, verdict, now, pinned ?? undefined, releaser, otp || undefined, never, scope, typedIn)
                : buildSessionDecision(request as SessionRequest, pairing.deviceId, verdict, now, pinned ?? undefined, releaser, never);
        return { decision, sig: k.sign(decision) } as Parameters<ReturnType<typeof relayFor>["decide"]>[1];
      });
      await deliverAnswer(pairing, request, request.origin, verdict, signed);
    });
    if (!ok) return; // what was typed stays, to be sent again
    setTyped({});
    setOtp("");
    setSent({ verdict, never });
  }

  if (other.switched) return <AfterSwitch {...other.switched} />;
  if (sent) {
    const goesOn = ready ? { pairing: ready.pairing, asked: ready.request } : null;
    if (sent.verdict === "text" && ready && fill) return <TextWait pairing={ready.pairing} asked={fill} />;
    if (sent.verdict === "pick" && ready && fill) return <PickWait pairing={ready.pairing} asked={fill} />;
    if (sent.verdict === "approve" && goesOn && fill?.ask && !fill.ask.inputs?.length) {
      return <SignInGoesOn {...goesOn} title="Thanks" words="The computer carries on once the site has let you in." />;
    }
    if (sent.verdict === "approve" && goesOn) {
      return mode === "fill" ? (
        <SignInGoesOn {...goesOn} title={fill?.own_browser ? "Sent" : "Sent to Chrome"} words={`Signing in to ${goesOn.asked.origin}.`} />
      ) : (
        <SignInGoesOn {...goesOn} title="Approved" words={`The computer is signing in to ${goesOn.asked.origin} now. Chrome follows in a moment.`} />
      );
    }
    return (
      <SentView
        title="Denied"
        body={
          sent.never
            ? `The agent cannot ask on this site again. To undo that, on the computer: agent-auth chrome agent --allow ${ready?.request.origin ?? "SITE"}`
            : undefined
        }
      />
    );
  }
  if (state.kind === "loading" || (ready && pinned === undefined)) return <Loading />;
  if (state.kind === "unreachable") return <UnreachableView computers={state.computers} onRetry={retry} />;
  if (state.kind === "gone" && state.why === "answered" && waited.current) return <WentOn {...waited.current} />;
  if (state.kind === "gone") return <GoneView id={id} why={state.why} />;
  if (scanner.scanning) {
    return <ScannerView scanner={scanner} hint="In Chrome: the agent-auth extension's menu, then “Link your phone”." />;
  }

  const { request } = state;
  const agent = mode === "fill" ? askedByAgent(request as FillRequest) : request.asked_by === "agent";
  // With several Chromes linked, which one. From this phone's own record of the
  // code it scanned, never from the request.
  const chrome = pinned?.name.trim() ? `“${pinned.name}”` : null;
  const ask = fill?.ask;
  const inputs = ask?.inputs?.length ?? 0;
  const choices = ask?.choices?.length ?? 0;
  // The site's text option is open in Chrome and nothing is texted yet: a yes or no, with nothing to fill in.
  // The same page's own ways, when the computer sends them, say more.
  const offer = ask ? undefined : fill?.text_offer;
  const wantsCode = !!fill?.wants_otp && !offer && !ask;
  const ownCode = !!fill && ownCodeFits(fill, state.pairing.deviceId);
  const needsCode = (wantsCode && !(ownCode && !typing) && !isCode(otp)) || (!!ask && inputs > 0 && !(ownCode && !typing) && !allTyped(ask, typed));
  // The computer refuses a yes that does not bring the keys the login needs, and the request would be spent.
  const waiting = !!fill && waitsElsewhere(fill);
  // The page is in agent-auth's own browser on the computer: there is no Chrome to have scanned, and nothing stored goes to it.
  const ownBrowser = fill?.own_browser === true;
  const keyless = !waiting && lacksKeys(request, state.pairing.deviceId);
  // Nothing to approve: one of the page's ways is picked, or it waits for something done elsewhere.
  const picking = choices > 0 && (picked !== null || inputs === 0);
  const linking = scopes.length > 0 && !waiting;
  const way = ask?.choices?.find((c) => c.id === picked);
  const site = hostOf(request.origin);
  const origins = [request.origin, ...(fill?.login_origin ? [fill.login_origin] : [])];
  // Not the green button for what agent-auth itself would not have done, or for an address it does not know.
  // Sent on by the page's own form. Plain words when it stays with the site, a warning when it leaves it or goes unencrypted.
  const sendsTo = fill?.sends_to;
  const leaves = !!sendsTo && !(sendsTo.startsWith("https://") && sameSite(hostName(sendsTo), hostName(request.origin)));
  const doubtful = !!fill?.fields?.differs || fill?.link === "ask" || leaves;
  // Not over a warning, nor on a page nobody has been told about yet.
  const focus = (fill?.follows === true || openedByItself(id)) && !doubtful && (!!pinned || ownBrowser);
  // Send a code the moment iPhone fills it in; Face ID follows and names the site. Only on from an approval given a
  // moment ago: the first request of a sign-in is for reading.
  const quick = focus && !!fill && (fill.follows === true || openedAsNext(id)) && !fill.code_origins?.length && sendsItself(fill.methods) && !(ask && asksPrivate(ask)) && !mismatch && !keyless && !linking && !busy && !needsCode;
  const onFilled = quick ? () => void answer("approve") : undefined;
  const asker = mode === "session" && (request as SessionRequest).asked_on === "page" ? "The reason given (unverified):" : "The agent says (unverified):";

  const primary = mismatch ? null : picking && !way ? (
    <View style={{ minHeight: 50, justifyContent: "center" }}>
      <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.body, { color: theme.muted }]}>
        {ask?.kind === "wait" ? "Waiting for you there" : "Pick one above"}
      </Text>
    </View>
  ) : picking ? (
    <ActionButton
      maxScale={FOOTER_SCALE}
      color={theme.accent}
      label={`Choose “${clip(pageLine(way?.label) || "no name", 40)}”`}
      busy={sending}
      disabled={busy}
      onPress={() => void answer("pick")}
    />
  ) : offer ? (
    <ActionButton maxScale={FOOTER_SCALE} color={theme.approve} label="Text me" busy={sending} disabled={busy} onPress={() => void answer("text")} />
  ) : keyless ? null : !pinned && !ownBrowser ? (
    <ActionButton maxScale={FOOTER_SCALE} color={theme.accent} label="Scan Chrome's code" disabled={busy} onPress={() => void scanner.start()} />
  ) : (
    <ActionButton
      maxScale={FOOTER_SCALE}
      color={doubtful ? theme.deny : theme.approve}
      outline={doubtful}
      label={
        waiting
          ? "I've approved it there"
          : linking || fill?.fields?.differs
            ? `${linking ? "Link and fill in" : "Fill in"}${fill?.fields?.differs ? " anyway" : ""}`
            : `${inputs > 0 ? "Send to" : mode === "fill" ? "Fill in" : "Sign in"} ${ownBrowser ? site : pinned?.name.trim() || "Chrome"}`
      }
      busy={sending}
      disabled={busy || needsCode}
      onPress={() => void answer("approve")}
    />
  );

  // Also what goes along with typed answers: a request can ask for both.
  const stored = fill ? { ...fill, methods: fill.methods.filter((m) => !(ask && inputs > 0 && !(ownCode && !typing) && m === "otp")) } : null;
  const gets = [ask && inputs > 0 && !(ownCode && !typing) ? "what you type above" : "", stored ? fillWhat(stored, ownCode && !typing) : ""]
    .filter(Boolean)
    .join(", and also ")
    // What was typed is for the page at hand, whichever address the login is saved for.
    .concat(fill?.login_origin && !(ask && inputs > 0) ? ` for ${hostOf(fill.login_origin)}` : "");

  const footer = (
    <>
      {agent ? <ReasonLine reason={request.reason} label={asker} /> : null}
      {error || sending ? (
        <FooterNote>
          <ErrorText text={error} maxScale={FOOTER_SCALE} />
          <SendingLabel id={id} maxScale={FOOTER_SCALE} />
        </FooterNote>
      ) : null}
      <SiteLine origin={request.origin} secondsLeft={secondsLeft} />
      <View style={{ flexDirection: "row", gap: 10 }}>
        <View style={{ flex: 1 }}>
          <ActionButton maxScale={FOOTER_SCALE} color={theme.deny} outline label="Deny" disabled={busy} onPress={() => void answer("deny")} />
        </View>
        {primary ? <View style={{ flex: 2 }}>{primary}</View> : null}
      </View>
    </>
  );

  // The digits come first, unless the same Chrome was compared a moment ago or a warning matters more.
  const digits = (
    <Card tone="accent">
      <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <Text style={[rs.body, rs.left, { color: theme.text, flexShrink: 1 }]}>{chrome ?? "Chrome"} should be showing</Text>
        <Text style={[rs.code, { color: theme.text, fontSize: 32, letterSpacing: 4 }]}>{request.browser.code}</Text>
      </View>
      <Text style={[rs.small, { color: theme.muted }]}>
        {agent || mode === "session"
          ? "Compare with the agent-auth button in Chrome's toolbar. If it shows different digits, deny. If you cannot see that computer, go on only if you expected this."
          : "If it shows different digits, or you did not just ask, deny. Something else on the computer asked."}
      </Text>
    </Card>
  );
  const asks = ask ? (
    <AskCard
      ask={ask}
      site={site}
      origins={origins}
      own={ownCode && !typing}
      onType={() => setTyping(true)}
      typed={typed}
      onChange={(t) => {
        setTyped(t);
        setPicked(null); // typing is the later choice, so the button must not still send the pick
      }}
      picked={picked}
      onPick={setPicked}
      disabled={busy}
      focus={focus}
      onFilled={onFilled}
    />
  ) : offer ? (
    <Card>
      <Text style={[rs.small, { color: theme.muted }]}>In the words of {site}, not checked:</Text>
      {pageText(offer.says) ? <PageWords>{pageText(offer.says)}</PageWords> : null}
      <Text style={[rs.small, { color: theme.muted }]}>Its button:</Text>
      <PageWords>{pageLine(offer.button)}</PageWords>
      <Text style={[rs.small, { color: theme.muted }]}>
        agent-auth presses that button for you. You then type the code that arrives.
      </Text>
    </Card>
  ) : null;
  // Right under the two addresses: this is how a fake page would ask, and the buttons are always in reach.
  const unlinked = fill?.link === "ask" ? (
    <Card tone="warn">
      <Text accessibilityRole="header" style={[rs.body, rs.left, rs.bold, { color: theme.warnText }]}>
        {site} is not {hostOf(fill.login_origin ?? "")}. It could be a fake. Deny unless you know both belong to the same company.
      </Text>
      {!linking || offer || picking ? (
        <Text style={[rs.body, rs.left, { color: theme.warnText }]}>The two are not linked on this phone. Answering this step does not link them or send any of your login.</Text>
      ) : (
        <>
          <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
            Approving links them until you unlink them in this computer&apos;s Sites: pages on {site} can then ask for {scope === "all" ? "the password and codes" : "codes"} of this
            login, and this phone still asks you each time.
          </Text>
          {scopes.length > 1 ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
              <Chip label="Codes only" selected={scope === "code"} disabled={busy} onPress={() => setLinkAs("code")} />
              <Chip label="Codes and password" selected={scope === "all"} disabled={busy} onPress={() => setLinkAs("all")} />
            </View>
          ) : null}
          <Text style={[rs.small, { color: theme.warnText }]}>Only the phone or Mac paired with it first can link.</Text>
        </>
      )}
    </Card>
  ) : null;
  const load = fill?.methods.includes("password") ? "login" : "code";
  const sentOn = !sendsTo ? null : leaves ? (
    <Card tone="warn">
      <Text accessibilityRole="header" style={[rs.body, rs.left, rs.bold, { color: theme.warnText }]}>
        This page sends your {load} to {hostOf(sendsTo)}, not to {site}.
      </Text>
      <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
        Some sites do that, and so do fakes. Deny unless you know that address belongs to them.
      </Text>
    </Card>
  ) : (
    <Text style={[rs.body, rs.left, { color: theme.text }]}>
      This page sends your {load} to {hostOf(sendsTo)}, another address of the same site.
    </Text>
  );
  const stranger = !pinned && !ownBrowser && !mismatch && (!keyless || picking || offer) ? (
    <Card tone="warn">
      <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
        This Chrome is not linked to this phone yet. If you are not at that computer, deny.
        {offer || picking ? " You can answer this step without linking, but a code or password needs it." : ""} To link it, scan the code on the
        extension&apos;s options page there, once.
      </Text>
      {offer || picking ? <ActionButton color={theme.accent} outline label="Scan Chrome's code" disabled={busy} onPress={() => void scanner.start()} /> : null}
      <CameraRefused scanner={scanner} />
    </Card>
  ) : null;
  const chosen = fill?.fields ? <FieldsCard fields={fill.fields} /> : null;

  return (
    <RequestFrame footer={footer}>
      {ask || offer ? <Stack.Screen options={{ title: "Sign-in step" }} /> : null}
      {agent ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, rs.bold, { color: theme.warnText }]}>
            {mode === "session" ? sessionAskedBy(request as SessionRequest).title : "Requested by the agent, not by you."}
          </Text>
          <Text style={[rs.small, { color: theme.warnText }]}>
            {fill?.follows
              ? `This is the next step of the sign-in you just approved${fill.login_origin ? ", now at another address" : ""}.`
              : mode === "fill"
                ? "Nobody clicked in Chrome. The agent may be able to read what is filled in, so approve only if you want it signed in here now."
                : sessionAskedBy(request as SessionRequest).body}
          </Text>
        </Card>
      ) : null}
      {fill?.again === true && !offer ? (
        <Text style={[rs.body, rs.left, { color: theme.text }]}>
          {ask && ask.kind !== "code"
            ? "The page asks once more. Your last answer was not taken, or something on the page changed."
            : "The page asks for a code once more. The last one was not taken, or the site wants another."}
        </Text>
      ) : null}
      {fill?.texted ? (
        <Text style={[rs.body, rs.left, { color: theme.text }]}>The site was asked to text you a code. Type it below when it arrives.</Text>
      ) : fill?.follows && !agent ? (
        <Text style={[rs.small, { color: theme.muted }]}>The next step of the sign-in you just approved.</Text>
      ) : null}
      <View style={{ gap: 6 }}>
        <Text style={[rs.label, { color: theme.muted }]}>
          {mode === "session"
            ? `Sign in ${chrome ?? "your Chrome"} to`
            : ask
              ? `Signing in ${chrome ?? "Chrome"} to`
              : offer
                ? "Text a code from"
                : agent
                  ? `The agent asked ${chrome ?? "Chrome"} to fill`
                  : `Started from the extension menu in ${chrome ?? "Chrome"}`}
        </Text>
        <Text accessibilityRole="header" style={[rs.origin, { color: theme.text }]} selectable>
          {request.origin}
        </Text>
        {fill?.login_origin ? (
          <>
            <Text style={[rs.label, { color: theme.muted }]}>With the login saved for</Text>
            <Text style={[rs.origin, { color: theme.text }]} selectable>
              {fill.login_origin}
            </Text>
          </>
        ) : null}
        <Text style={[rs.body, rs.left, { color: theme.text }]}>
          as <Text style={rs.bold}>{pageLine(request.account)}</Text>
        </Text>
        <OtherAccount other={other} pairing={state.pairing} asked={request} disabled={busy} />
        <FromComputer pairing={state.pairing} />
      </View>

      {unlinked}
      {sentOn}
      {stranger}
      {fill?.fields?.differs ? chosen : null}
      {fill?.follows ? asks : null}
      {digits}
      {fill?.follows ? null : asks}
      {fill?.fields?.differs ? null : chosen}

      {picking || waiting || offer ? null : (
        <Card>
          {mode === "fill" ? (
            <>
              <Text style={[rs.body, rs.left, { color: theme.text }]}>
                {ownBrowser ? "agent-auth's own browser, which the agent cannot see," : "Chrome"} will get {gets} and put {inputs > 0 || wantsCode ? "it" : "them"} into the page at {site}
                {request.asked_by === "agent" ? ", then submit the form at once." : "."}
              </Text>
              <Text style={[rs.small, { color: theme.muted }]}>
                Encrypted until it reaches {ownBrowser ? "agent-auth on the computer" : pinned ? pinned.name : "the extension"}, so nothing on the way can read it.
                {agent && fill?.follows && !ownBrowser ? " The agent may be able to read it on the page." : ""}
              </Text>
            </>
          ) : (
            <>
              <Text style={[rs.body, rs.left, { color: theme.text }]}>
                The computer signs in with {sessionWith(request as SessionRequest)} inside agent-auth&apos;s own browser,
                then passes the signed-in session to Chrome. No password goes to Chrome.
              </Text>
              <Text style={[rs.small, { color: theme.muted }]}>
                The session is sealed to {pinned ? pinned.name : "the extension"} on its way, and covers this site only.
              </Text>
            </>
          )}
        </Card>
      )}

      {pageLine(request.tab_title) ? (
        <View style={{ gap: 4 }}>
          <Text style={[rs.small, { color: theme.muted }]}>The page&apos;s title, in its own words:</Text>
          <PageWords small>{pageLine(request.tab_title)}</PageWords>
        </View>
      ) : null}

      {fill?.code_origins?.length ? (
        <Card>
          <Text style={[rs.body, rs.left, { color: theme.text }]}>The code may also be used on these linked addresses:</Text>
          {fill.code_origins.map((o) => (
            <Text key={o} style={[rs.body, rs.left, { color: theme.text }]} selectable>
              {o}
            </Text>
          ))}
        </Card>
      ) : null}

      {keyless && !picking ? (
        <NoKeysCard />
      ) : mismatch ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
            The Chrome you scanned is not the one asking. Nothing was shared. This should not happen by accident: deny
            this request.
          </Text>
        </Card>
      ) : null}

      {wantsCode && pinned && !keyless ? <CodeCard own={ownCode} typing={typing} onType={() => setTyping(true)} value={otp} onChange={setOtp} onFilled={onFilled} origins={origins} focus={focus} /> : null}

      {fill?.can_text && !fill.text_offer && (!ask || (ask.kind === "code" && choices === 0)) && !mismatch ? (
        <>
          <ActionButton color={theme.accent} outline label="Text me instead" disabled={busy} onPress={() => void answer("text")} />
          <Text style={[rs.small, { color: theme.muted, textAlign: "center" }]}>
            No code at hand? agent-auth opens the site&apos;s text option and shows it to you first.
          </Text>
        </>
      ) : null}
      {agent ? (
        <ActionButton
          color={theme.deny}
          outline
          label="Deny, and never let the agent ask on this site"
          disabled={busy}
          onPress={() => void answer("deny", true)}
        />
      ) : null}
    </RequestFrame>
  );
}

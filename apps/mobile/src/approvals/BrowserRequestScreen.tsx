import * as Crypto from "expo-crypto";
import { router, useFocusEffect } from "expo-router";
import { useCallback, useEffect, useState } from "react";
import { ScrollView, Text, View } from "react-native";

import { lacksKeys } from "@/approvals/decide";
import { deliverAnswer } from "@/approvals/deliverAnswer";
import { fetchInbox, relayFor } from "@/approvals/inbox";
import { hasPhoneCode } from "@/approvals/phoneCode";
import { useRequest } from "@/approvals/useRequest";
import { type BrowserCard, askedByAgent, browserMatches, buildFillDecision, buildTextInstead, continuesTexting, fillWhat, linkChoices, parseBrowserCard } from "@/fill/fill";
import type { FillRequest, LinkScope, SessionRequest, Verdict } from "@/protocol/types";
import { buildSessionDecision, sessionWith } from "@/session/session";
import { findBrowser, pinBrowser } from "@/storage/browserStore";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, computerLabel } from "@/storage/pairingStore";
import {
  ActionButton,
  Card,
  ErrorText,
  ExpiryLabel,
  FromComputer,
  GoneView,
  Loading,
  NoKeysCard,
  SendingLabel,
  CodeCard,
  ScanButton,
  ScannerView,
  SentView,
  UnreachableView,
  isCode,
  rs,
  useScanner,
} from "@/ui/request";
import { Chip } from "@/ui/controls";
import { useTheme } from "@/ui/theme";

// How long the site gets to offer or send its text before this screen stops waiting.
const TEXT_WAIT_MS = 30_000;
const TEXT_POLL_MS = 2_000;

/** After "text me instead": Chrome works the site's page, and its next request opens here by itself. */
function TextWait({ pairing, asked }: { pairing: Pairing; asked: FillRequest }) {
  const theme = useTheme();
  const [over, setOver] = useState(false);
  useFocusEffect(
    useCallback(() => {
      let alive = true;
      const look = async () => {
        const next = (await fetchInbox([pairing])).fills.find((f) => continuesTexting(asked, f.signed.request));
        if (alive && next) router.replace({ pathname: "/fill/[id]", params: { id: next.signed.request.id } });
      };
      const poll = setInterval(() => void look().catch(() => undefined), TEXT_POLL_MS);
      const end = setTimeout(() => {
        clearInterval(poll);
        setOver(true);
      }, TEXT_WAIT_MS);
      return () => {
        alive = false;
        clearInterval(poll);
        clearTimeout(end);
      };
    }, [pairing, asked]),
  );
  if (over) {
    return (
      <SentView
        title="Nothing from the site yet"
        body="Chrome may not have been able to use the site's text option. The agent has been told, and can ask again. A new request shows up in the list."
      />
    );
  }
  return (
    <View style={rs.scroll}>
      <Loading />
      <Text accessibilityRole="alert" style={[rs.body, { color: theme.text }]}>
        {asked.text_offer ? `Asking ${asked.origin} to text you the code…` : `Opening the text option on ${asked.origin}…`}
      </Text>
      <Text style={[rs.small, { color: theme.muted, textAlign: "center" }]}>The next step opens here by itself.</Text>
    </View>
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
 * and the screen says so before anything else, in the warning colours, with
 * the agent's reason marked as the agent's own words. Deny then has a second
 * form that ends it for the site.
 */
export function BrowserRequestScreen({ mode, id }: { mode: "fill" | "session"; id: string }) {
  const theme = useTheme();
  const { state, secondsLeft, busy, error, send, retry } = useRequest(mode, id);
  const [pinned, setPinned] = useState<BrowserCard | null | undefined>(undefined);
  const [mismatch, setMismatch] = useState(false);
  const [otp, setOtp] = useState("");
  const [typing, setTyping] = useState(false);
  const [linkAs, setLinkAs] = useState<LinkScope | null>(null);
  const [sent, setSent] = useState<{ verdict: Verdict | "text"; never: boolean } | null>(null);

  const ready = state.kind === "ready" ? state : null;
  const fill = mode === "fill" && ready ? (ready.request as FillRequest) : null;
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

  async function answer(verdict: Verdict | "text", never = false) {
    if (!ready) return;
    const { request, pairing } = ready;
    const ok = await send(async () => {
      const identity = await loadIdentity();
      if (!identity) throw new Error("This phone is no longer paired.");
      const where = `${request.origin} on ${computerLabel(pairing)}`;
      const prompt =
        verdict === "text"
          ? `Use the text option of ${where}`
          : verdict === "deny"
            ? `Deny Chrome sign-in to ${where}`
            : mode === "fill"
              ? `Fill ${fill?.login_origin ? `the login for ${fill.login_origin} into ` : ""}${request.origin} in Chrome on ${computerLabel(pairing)}`
              : `Sign Chrome in to ${where}`;
      const now = Math.floor(Date.now() / 1000);
      const signed = await identity.key.unlock(prompt, (k) => {
        const releaser = { open: k.open, random: Crypto.getRandomBytes };
        const decision =
          verdict === "text"
            ? buildTextInstead(request as FillRequest, pairing.deviceId, now)
            : mode === "fill"
              ? buildFillDecision(request as FillRequest, pairing.deviceId, verdict, now, pinned ?? undefined, releaser, otp || undefined, never, scope)
              : buildSessionDecision(request as SessionRequest, pairing.deviceId, verdict, now, pinned ?? undefined, releaser, never);
        return { decision, sig: k.sign(decision) } as Parameters<ReturnType<typeof relayFor>["decide"]>[1];
      });
      await deliverAnswer(pairing, request, request.origin, verdict, signed);
    });
    if (ok) setSent({ verdict, never });
  }

  if (sent) {
    if (sent.verdict === "text" && ready && fill) return <TextWait pairing={ready.pairing} asked={fill} />;
    if (sent.verdict === "approve") {
      return mode === "fill" ? (
        <SentView title="Sent to Chrome" autoClose />
      ) : (
        <SentView title="Approved" body="The computer is signing in now. Chrome follows in a moment." autoClose />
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
  if (state.kind === "gone") return <GoneView id={id} why={state.why} />;
  if (scanner.scanning) {
    return <ScannerView scanner={scanner} hint="In Chrome: the agent-auth extension's menu, then “Link your phone”." />;
  }

  const { request } = state;
  const agent = mode === "fill" ? askedByAgent(request as FillRequest) : request.asked_by === "agent";
  // With several Chromes linked, which one. From this phone's own record of the
  // code it scanned, never from the request.
  const chrome = pinned?.name.trim() ? `“${pinned.name}”` : null;
  // The site's text option is open in Chrome and nothing is texted yet: a yes or no, with nothing to fill in.
  const offer = fill?.text_offer;
  const wantsCode = mode === "fill" && (request as FillRequest).wants_otp && !offer;
  const ownCode = !!fill && hasPhoneCode(fill, state.pairing.deviceId);
  const needsCode = wantsCode && !(ownCode && !typing) && !isCode(otp);
  // The computer refuses a yes that does not bring the keys the login needs, and the request would be spent.
  const keyless = lacksKeys(request, state.pairing.deviceId);

  return (
    <ScrollView contentContainerStyle={rs.scroll} keyboardShouldPersistTaps="handled">
      {agent ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, rs.bold, { color: theme.warnText }]}>Requested by the agent, not by you.</Text>
          <Text style={[rs.small, { color: theme.warnText }]}>
            {mode === "fill"
              ? "Nobody clicked in Chrome. The agent can read the page it fills, so approve only if you want it signed in here now."
              : "Nobody clicked in Chrome. Approve only if you want the agent signed in to this site, as this account, now. It will be able to do there whatever you could."}
          </Text>
          <Text style={[rs.label, { color: theme.warnText }]}>The agent says (unverified)</Text>
          <Text style={[rs.body, rs.left, { color: theme.warnText }]} selectable>
            {request.reason?.trim() ? `“${request.reason.trim()}”` : "It gave no reason."}
          </Text>
          {request.tab_title?.trim() ? (
            <>
              <Text style={[rs.label, { color: theme.warnText }]}>The page calls itself</Text>
              <Text style={[rs.small, { color: theme.warnText }]} numberOfLines={2}>
                {request.tab_title.trim()}
              </Text>
            </>
          ) : null}
        </Card>
      ) : null}
      {fill?.texted ? (
        <Text style={[rs.body, rs.left, { color: theme.text }]}>The site was asked to text you a code. Type it below when it arrives.</Text>
      ) : fill?.follows ? (
        <Text style={[rs.small, { color: theme.muted }]}>The next step of the sign-in you just approved.</Text>
      ) : null}
      <Text style={[rs.label, { color: theme.muted }]}>
        {mode === "session" ? `Sign in ${chrome ?? "your Chrome"} to` : offer ? "Text a code from" : agent ? `The agent asked ${chrome ?? "Chrome"} to fill` : `Started from the extension menu in ${chrome ?? "Chrome"}`}
      </Text>
      <Text style={[rs.origin, { color: theme.text }]} selectable>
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
        as <Text style={rs.bold}>{request.account}</Text>
      </Text>
      <FromComputer pairing={state.pairing} />

      <Card tone="accent">
        <Text style={[rs.label, { color: theme.muted }]}>{chrome ?? "Chrome"} should be showing</Text>
        <Text style={[rs.code, { color: theme.text }]}>{request.browser.code}</Text>
        <Text style={[rs.small, { color: theme.muted }]}>
          {agent || mode === "session"
            ? "They are on the agent-auth button in Chrome's toolbar. If it shows different digits, deny."
            : "If it shows different digits, or you did not just ask, deny. Something else on the computer asked."}
        </Text>
      </Card>

      {offer ? (
        <Card>
          <Text style={[rs.label, { color: theme.muted }]}>The site says (unverified)</Text>
          {offer.says.trim() ? (
            <Text style={[rs.body, rs.left, { color: theme.text }]} selectable>
              “{offer.says.trim()}”
            </Text>
          ) : null}
          <Text style={[rs.body, rs.left, { color: theme.text }]}>Its button: “{offer.button.trim()}”</Text>
          <Text style={[rs.small, { color: theme.muted }]}>
            agent-auth presses that button for you. You then type the code that arrives.
          </Text>
        </Card>
      ) : (
        <Card>
          {mode === "fill" ? (
            <>
              <Text style={[rs.body, rs.left, { color: theme.text }]}>
                Chrome will get {fillWhat(request as FillRequest, ownCode && !typing)} for this site, and fill it into that page{(request as FillRequest).code_origins?.length ? "" : " only"}
                {agent ? ", then submit the form at once." : "."}
              </Text>
              <Text style={[rs.small, { color: theme.muted }]}>
                It is sealed to {pinned ? pinned.name : "the extension"} on its way, so the computer passing it on cannot
                read it.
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

      {fill && !offer && scopes.length > 0 ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, rs.bold, { color: theme.warnText }]}>{scopes.length === 1 ? "These two addresses do not share the password yet." : "These two addresses are not linked yet."}</Text>
          <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
            Approving links them. From then on, pages on {fill.origin} can ask for{" "}
            {scope === "all" ? "the password and codes" : "codes"} of the login saved for {fill.login_origin}, and
            this phone still asks you each time. Approve only if you know both belong to the same company. If not, deny: this is how a fake page would ask.
          </Text>
          {scopes.length > 1 ? (
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
              <Chip label="Codes only" selected={scope === "code"} disabled={busy} onPress={() => setLinkAs("code")} />
              <Chip label="Codes and password" selected={scope === "all"} disabled={busy} onPress={() => setLinkAs("all")} />
            </View>
          ) : null}
          <Text style={[rs.small, { color: theme.warnText }]}>Only the first approver paired with this computer can link addresses.</Text>
        </Card>
      ) : null}

      {keyless ? (
        <NoKeysCard />
      ) : mismatch ? (
        <Card tone="warn">
          <Text style={[rs.body, rs.left, { color: theme.warnText }]}>
            The Chrome you scanned is not the one asking. Nothing was shared. This should not happen by accident: deny
            this request.
          </Text>
        </Card>
      ) : !pinned && !offer ? (
        <>
          <Text style={[rs.body, rs.left, { color: theme.text }]}>
            This Chrome is not linked to this phone yet. Its code is on the extension&apos;s options page, on that
            computer. Scan it once to link it. If you are not at that computer, deny: linking has to be done in front
            of it.
          </Text>
          <ScanButton scanner={scanner} label="Scan Chrome's code" disabled={busy} />
        </>
      ) : null}

      {wantsCode && pinned && !keyless ? <CodeCard own={ownCode} typing={typing} onType={() => setTyping(true)} value={otp} onChange={setOtp} /> : null}

      <ErrorText text={error} />
      <SendingLabel id={id} />
      <ExpiryLabel secondsLeft={secondsLeft} askedAt={request.created_at} />

      {offer && !mismatch ? <ActionButton color={theme.approve} label="Text me" busy={busy} disabled={busy} onPress={() => void answer("text")} /> : null}
      {pinned && !offer && !mismatch && !keyless ? (
        <ActionButton
          color={theme.approve}
          label={`${scopes.length > 0 ? "Link and fill in" : mode === "fill" ? "Fill in" : "Sign in"} ${pinned?.name.trim() || "Chrome"}`}
          busy={busy}
          disabled={busy || needsCode}
          onPress={() => void answer("approve")}
        />
      ) : null}
      {fill?.can_text && !offer && !mismatch ? (
        <>
          <ActionButton color={theme.accent} outline label="Text me instead" disabled={busy} onPress={() => void answer("text")} />
          <Text style={[rs.small, { color: theme.muted, textAlign: "center" }]}>
            No code at hand? agent-auth opens the site&apos;s text option and shows it to you first.
          </Text>
        </>
      ) : null}
      <ActionButton color={theme.deny} outline label="Deny" disabled={busy} onPress={() => void answer("deny")} />
      {agent ? (
        <ActionButton
          color={theme.deny}
          outline
          label="Deny, and never let the agent ask on this site"
          disabled={busy}
          onPress={() => void answer("deny", true)}
        />
      ) : null}
    </ScrollView>
  );
}

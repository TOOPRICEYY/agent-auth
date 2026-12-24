import * as Crypto from "expo-crypto";
import { Stack, useLocalSearchParams } from "expo-router";
import { useEffect, useState } from "react";
import { Text, View } from "react-native";

import { buildDecision, grantChoices, lacksKeys, type Choice } from "@/approvals/decide";
import { SignInGoesOn } from "@/approvals/NextRequest";
import { openedAsNext, openedByItself } from "@/approvals/opening";
import { deliverAnswer } from "@/approvals/deliverAnswer";
import { AfterSwitch, OtherAccount, useOtherAccount } from "@/approvals/OtherAccount";
import { hasPhoneCode } from "@/approvals/phoneCode";
import { useRequest } from "@/approvals/useRequest";
import { RelayRefused } from "@/relay/client";
import { type CeremonyPlan, type CeremonyProblem, PROBLEM_TEXT, planCeremony } from "@/passkeys/ceremony";
import { asksOnce, create, listPasskeys, signInAndUnlock } from "@/passkeys/enclave";
import type { UnlockedKey } from "@/crypto/deviceKey";
import type { ApprovalRequest, Method, WebAuthnResult } from "@/protocol/types";
import { loadIdentity } from "@/storage/identity";
import { computerLabel } from "@/storage/pairingStore";
import {
  ActionButton,
  Card,
  ErrorText,
  FromComputer,
  GoneView,
  Loading,
  NoKeysCard,
  SendingLabel,
  CodeCard,
  SentView,
  UnreachableView,
  isCode,
  rs,
  sendsItself,
} from "@/ui/request";
import { ago } from "@/ui/controls";
import { FOOTER_SCALE, FooterNote, ReasonLine, RequestFrame, SiteLine } from "@/ui/RequestFrame";
import { useTheme } from "@/ui/theme";

import { available as enclaveAvailable } from "../../modules/enclave-passkeys";

const METHOD_TEXT: Record<Method, string> = {
  password: "type your saved password",
  totp: "enter an authenticator code",
  otp: "enter the code you were sent",
  passkey: "use the agent's passkey",
  push_2fa: "wait for you to approve the site's own prompt",
  human: "hand the window to you",
  session: "reuse a browser session you already opened",
};

/** For a passkey request in enclave mode: what this phone would do, or why it will not. */
type Ceremony = CeremonyPlan | CeremonyProblem | "no_enclave" | null;

async function planFor(request: ApprovalRequest, deviceId: string): Promise<Ceremony> {
  if (!request.webauthn) return null;
  if (request.webauthn.device_id === deviceId && !enclaveAvailable()) return "no_enclave";
  return planCeremony(request, deviceId, await listPasskeys());
}

export { ErrorBoundary } from "@/ui/Broken";

export default function Screen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  // A request that replaces this one in place must start with an empty screen.
  return <ApprovalScreen key={id} id={id} />;
}

function ApprovalScreen({ id }: { id: string }) {
  const theme = useTheme();
  // A push carries only an id, so it lands here whatever kind of request it is, and this moves on to the right screen.
  const { state, secondsLeft, busy: sending, held, error, send, retry, settle } = useRequest("approval", id, true);
  const other = useOtherAccount(settle);
  const busy = sending || other.busy || held;
  const [ceremony, setCeremony] = useState<Ceremony | undefined>(undefined);
  const [otp, setOtp] = useState("");
  const [typing, setTyping] = useState(false);
  const [sent, setSent] = useState<"approve" | "deny" | null>(null);

  const ready = state.kind === "ready" ? state : null;
  useEffect(() => {
    if (!ready) return;
    let alive = true;
    void planFor(ready.request, ready.pairing.deviceId).then((plan) => alive && setCeremony(plan));
    return () => {
      alive = false;
    };
  }, [ready?.request, ready?.pairing]); // eslint-disable-line react-hooks/exhaustive-deps

  async function answer(choice: Choice) {
    if (!ready) return;
    const { request, pairing } = ready;
    const ok = await send(async () => {
      let undo = async () => {};
      try {
        const key = (await loadIdentity())?.key;
        if (!key) throw new Error("This phone is no longer paired.");
        let webauthn: WebAuthnResult | undefined;
        let signIn: Extract<CeremonyPlan, { op: "get" }> | undefined;
        if (choice.verdict === "approve" && request.webauthn) {
          // Planned again from what is stored now, not from what the screen
          // computed earlier.
          const plan = await planFor(request, pairing.deviceId);
          if (plan === null || typeof plan === "string") throw new Error(problemText(plan));
          if (plan.op === "get") signIn = plan;
          else ({ result: webauthn, undo } = await create(request, plan, pairing.brokerId));
        }
        // The system's Face ID sheet names the same thing the screen does, so the two can be compared.
        const where = `${request.origin} on ${computerLabel(pairing)}`;
        const prompt = choice.verdict === "approve" ? `Approve sign-in to ${where}` : `Deny sign-in to ${where}`;
        // One biometric check covers both steps: releasing the vault keys this
        // login needs and signing the answer.
        const sign = (k: UnlockedKey, passkey: WebAuthnResult | undefined) => {
          const decision = buildDecision(
            request,
            pairing.deviceId,
            choice,
            Math.floor(Date.now() / 1000),
            { open: k.open, random: Crypto.getRandomBytes },
            passkey,
          );
          return { decision, sig: k.sign(decision) };
        };
        const signed = signIn ? await signInAndUnlock(key, signIn, prompt, sign) : await key.unlock(prompt, (k) => sign(k, webauthn));
        const undoKey = undo;
        // From here a new key may already be on its way to the site. Delete it
        // only if the relay plainly refused the answer: a dropped connection
        // can come after the relay passed it on, and the site would then hold
        // a passkey whose private key no longer exists.
        undo = async () => {};
        try {
          await deliverAnswer(pairing, request, request.origin, choice.verdict, signed);
        } catch (e) {
          if (e instanceof RelayRefused && e.status >= 400 && e.status < 500) await undoKey().catch(() => {});
          throw e;
        }
      } catch (e) {
        await undo().catch(() => {});
        throw e;
      }
    });
    if (ok) setSent(choice.verdict);
  }

  if (other.switched) return <AfterSwitch {...other.switched} />;
  if (sent) {
    return sent === "approve" && ready ? (
      <SignInGoesOn pairing={ready.pairing} asked={ready.request} title="Approved" words={`The computer is signing in to ${ready.request.origin}.`} />
    ) : (
      <SentView title="Denied" body="The agent cannot ask for this account again for 10 minutes." />
    );
  }
  if (state.kind === "loading") return <Loading />;
  if (state.kind === "unreachable") return <UnreachableView computers={state.computers} onRetry={retry} />;
  if (state.kind === "gone") return <GoneView id={id} why={state.why} />;

  const { request } = state;
  const ownCode = hasPhoneCode(request, state.pairing.deviceId);
  const needsCode = request.wants_otp && !(ownCode && !typing) && !isCode(otp);
  // A passkey request this phone cannot carry out can only be denied. Until
  // the plan is known, approving waits for it.
  const planning = !!request.webauthn && ceremony === undefined;
  const blocked = typeof ceremony === "string";
  // The computer refuses a yes that does not bring the keys the login needs, and the request would be spent.
  const keyless = lacksKeys(request, state.pairing.deviceId);
  const quick = openedAsNext(id) && sendsItself(request.methods) && !request.webauthn && !keyless && !busy && !needsCode;
  const onFilled = quick ? () => void answer({ verdict: "approve", scope: "once", otp }) : undefined;

  const footer = (
    <>
      <ReasonLine reason={request.reason} label="The agent says (unverified):" />
      {error || sending ? (
        <FooterNote>
          <ErrorText text={error} maxScale={FOOTER_SCALE} />
          <SendingLabel id={id} maxScale={FOOTER_SCALE} />
        </FooterNote>
      ) : null}
      <SiteLine origin={request.origin} secondsLeft={secondsLeft} />
      <View style={{ flexDirection: "row", gap: 10 }}>
        <View style={{ flex: 1 }}>
          <ActionButton maxScale={FOOTER_SCALE} color={theme.deny} outline label="Deny" disabled={busy} onPress={() => void answer({ verdict: "deny" })} />
        </View>
        {keyless || blocked ? null : (
          <View style={{ flex: 2 }}>
            <ActionButton
              maxScale={FOOTER_SCALE}
              color={theme.approve}
              label="Approve once"
              busy={sending}
              disabled={busy || needsCode || planning}
              onPress={() => void answer({ verdict: "approve", scope: "once", otp })}
            />
          </View>
        )}
      </View>
    </>
  );

  return (
    <RequestFrame footer={footer}>
      <Stack.Screen options={{ title: "Sign-in request" }} />
      <Text style={[rs.label, { color: theme.muted }]}>An agent wants to sign in to</Text>
      <Text style={[rs.origin, { color: theme.text }]} selectable>
        {request.origin}
      </Text>
      <Text style={[rs.body, rs.left, { color: theme.text }]}>
        as <Text style={rs.bold}>{request.account}</Text>
      </Text>
      <OtherAccount other={other} pairing={state.pairing} asked={request} disabled={busy} />
      <FromComputer pairing={state.pairing} agent={request.agent} />

      <Card>
        <Text style={[rs.label, { color: theme.muted }]}>If you approve, it will</Text>
        {request.methods.map((m) => (
          <Text key={m} style={[rs.body, rs.left, { color: theme.text }]}>
            • {m === "otp" && ownCode && !typing ? "enter one authenticator code from this phone" : (METHOD_TEXT[m] ?? m)}
          </Text>
        ))}
        <Text style={[rs.small, { color: theme.muted }]}>
          The agent never sees the password, code or key. It does get the signed-in session.
        </Text>
      </Card>

      {request.webauthn ? (
        <Card>
          <Text style={[rs.label, { color: theme.muted }]}>Passkey held on this phone</Text>
          {blocked ? (
            <Text style={[rs.body, rs.left, { color: theme.deny }]}>{problemText(ceremony)}</Text>
          ) : ceremony && ceremony.op === "create" ? (
            <Text style={[rs.body, rs.left, { color: theme.text }]}>
              Create the agent&apos;s passkey for <Text style={rs.bold}>{ceremony.rpId}</Text>
              {ceremony.userName ? ` (account ${ceremony.userName})` : ""} in this iPhone&apos;s Secure Enclave. It
              can never be copied off this phone, and every sign-in with it will ask you here.
            </Text>
          ) : ceremony ? (
            <Text style={[rs.body, rs.left, { color: theme.text }]}>
              Sign in to <Text style={rs.bold}>{ceremony.rpId}</Text> with the agent&apos;s passkey from this
              iPhone&apos;s Secure Enclave. The signature works for this one sign-in only.
              {asksOnce() ? "" : " Face ID asks twice: once for the passkey, once for your approval."}
            </Text>
          ) : null}
        </Card>
      ) : null}

      {keyless ? <NoKeysCard /> : null}

      {request.wants_otp && !keyless ? <CodeCard own={ownCode} typing={typing} onType={() => setTyping(true)} value={otp} onChange={setOtp} onFilled={onFilled} origins={[request.origin]} focus={openedByItself(id)} /> : null}

      {/* A code is single-use, so a timed grant makes no sense alongside one. */}
      {request.wants_otp || request.webauthn || keyless
        ? null
        : grantChoices(request.max_ttl_s).map((c) => (
            <ActionButton
              key={c.ttlS}
              color={theme.accent}
              outline
              label={`Approve for ${c.label}`}
              disabled={busy}
              onPress={() => void answer({ verdict: "approve", scope: "timed", ttlS: c.ttlS })}
            />
          ))}
      <Text style={[rs.small, { color: theme.muted, textAlign: "center" }]}>Asked {ago(request.created_at)}</Text>
    </RequestFrame>
  );
}

function problemText(problem: Ceremony | undefined): string {
  if (problem === "no_enclave") return "This phone has no Secure Enclave, so it cannot hold the agent's passkey.";
  return typeof problem === "string" ? PROBLEM_TEXT[problem] : "This passkey request cannot be carried out here.";
}

"""Drives one login from "page shows a wall" to "signed in" or "needs a human".

Order of checks for every step, and the reason for the order:

  1. detect      what is the page asking for?
  2. policy      is this method allowed on this origin at all? (the human's
                 standing rule; cheapest check, and no push if the answer is no)
  3. approval    has a paired phone approved this origin + account + method,
                 just now or within a live grant?
  4. perform     only now does the method touch the vault.
  5. audit       every outcome is written down, without secrets.

One approval covers the whole login (password, then TOTP), because asking twice
in ten seconds trains people to tap Approve without reading. The exception is
a code computed on the phone (auth/totp.py, PhoneCodeMethod): it is asked for
when the site wants it, which is what keeps its seed off this computer.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeout

from agent_auth.approvals.models import AgentInfo, Grant, Method
from agent_auth.approvals.service import ApprovalError, ApprovalService, outcome_of
from agent_auth.audit.log import AuditLog
from agent_auth.auth.base import AuthContext, AuthMethod, Challenge, StepStatus, asks_own_approval
from agent_auth.auth.detect import asks_for_a_code, detect, detect_settled, looks_signed_in
from agent_auth.auth.human import HumanMethod
from agent_auth.auth.named_fields import NamedFields
from agent_auth.auth.otp import OtpMethod
from agent_auth.auth.page_step import Steps, asks_more, hides_an_answer
from agent_auth.auth.passkey import PasskeyMethod
from agent_auth.auth.password import PasswordMethod
from agent_auth.auth.push_2fa import Push2faMethod
from agent_auth.auth.totp import PhoneCodeMethod, TotpMethod
from agent_auth.policy.engine import PolicyEngine, origin_of
from agent_auth.policy.same_site import same_site
from agent_auth.vault.base import Account, Vault, VaultLocked

MAX_STEPS = 14  # the login, a code or two, and whatever else the page asks its owner in between (page_step.py has limits of its own)
SECOND_STEP = "not signed in yet: the site now asks how to send the user a security code, and that is theirs to choose"
MOST_CODES = 3  # sent-out codes typed in one sign-in: the first, and two more if the site did not take it
# What a site may still want once it took the login. Fixed words: they reach the agent and must not carry the page's.
WANTS = {
    Challenge.SECOND_STEP: "to know how to send the user a code, or another way to confirm it is them",
    Challenge.OTP: "a code it sent to the user",
    Challenge.TOTP: "a code from the user's authenticator app",
    Challenge.PUSH_2FA: "the user to approve it in another app, perhaps with a number that its page shows",
    Challenge.CAPTCHA: "a captcha solved, which only a person can do",
    Challenge.UNKNOWN: "something agent-auth does not know how to answer",
}
STALE_PAGE_S = 120  # a sign-in form open for longer than this while the phone was asked is loaded again


def _moved_under_us(e: PlaywrightError) -> bool:
    said = e.message.lower()
    return "context was destroyed" in said or "because of a navigation" in said or "frame was detached" in said


def _browser_trouble(e: PlaywrightError) -> str:
    if isinstance(e, PlaywrightTimeout):
        return "the page stopped responding during the sign-in. It can be tried again"
    return "agent-auth's browser closed or crashed during the sign-in. It can be tried again"


def default_methods() -> list[AuthMethod]:
    return [PasskeyMethod(), PasswordMethod(), TotpMethod(), PhoneCodeMethod(), OtpMethod(), Push2faMethod(), HumanMethod()]


@dataclass(frozen=True)
class LoginOutcome:
    status: str  # "signed_in" | "needs_human" | "denied" | "no_answer" | "unavailable" | "failed"
    detail: str
    steps: tuple[str, ...] = ()
    second_step: bool = False  # the site took what was entered and now wants something more
    wants: str = ""  # what that is, in our words (WANTS)
    asked: bool = False  # it ended with the owner's answer to such a step, or with none

    def as_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail, "steps": list(self.steps)}


class Orchestrator:
    def __init__(
        self,
        *,
        vault: Vault,
        policy: PolicyEngine,
        approvals: ApprovalService,
        audit: AuditLog,
        methods: list[AuthMethod] | None = None,
        links=None,  # approvals/links.py: other addresses the owner linked
    ):
        self.links = links
        self.vault = vault
        self.policy = policy
        self.approvals = approvals
        self.audit = audit
        self.methods = methods or default_methods()

    def _method_for(self, challenge: Challenge, ctx: AuthContext) -> AuthMethod | None:
        site = self.policy.for_origin(ctx.origin)
        usable = [m for m in self.methods if site.allows(m.method) and m.available(ctx)]
        automated = [m for m in usable if m.method is not Method.HUMAN]
        for m in automated:
            if challenge in m.challenges:
                return m
        # A username box does not say which credential the site will ask for
        # next, and passkey-first pages (a name field and an "Authenticate"
        # button) look just like the first step of a password login, or like
        # nothing we recognise. If this account has no password to offer but
        # does have a passkey, try that before handing over to the human.
        if challenge in (Challenge.PASSWORD, Challenge.UNKNOWN):
            for m in automated:
                if m.method is Method.PASSKEY:
                    return m
        for m in usable:
            if challenge in m.challenges:
                return m
        return None

    def _plan(self, ctx: AuthContext) -> list[Method]:
        """Every secret-using method this account could need, for a single approval."""
        site = self.policy.for_origin(ctx.origin)
        return [
            m.method
            for m in self.methods
            # OTP is left out: its code only exists once the site has sent it,
            # so it always gets a request of its own, made at that moment.
            if m.method not in (Method.HUMAN, Method.PUSH_2FA, Method.OTP)
            and site.allows(m.method)
            and m.available(ctx)
            # An enclave-mode passkey is approved on its own, together with
            # the challenge it signs; it releases nothing from the vault.
            and not asks_own_approval(m, ctx)
        ]

    async def _grant(
        self, ctx: AuthContext, method: Method, agent: AgentInfo, reason: str, wants_otp: bool, mine: list[Grant]
    ) -> Grant:
        if not wants_otp:  # an OTP is single-use, so an earlier grant cannot carry one
            now = int(time.time())
            # First what this login was itself granted (covers password then
            # TOTP with one tap), then a timed grant the human left standing.
            # A grant is reusable only if it still holds the key of every
            # item this step needs. If a password was replaced since, ask again.
            needed = {k.item for k in self.vault.key_requests(ctx.origin, ctx.account.label, [method])}
            for grant in mine:
                if grant.covers(ctx.origin, ctx.account.label, method, now) and needed <= set(grant.keys):
                    return grant
            standing = self.approvals.find_grant(ctx.origin, ctx.account.label, method, needed)
            if standing:
                return standing
        site = self.policy.for_origin(ctx.origin)
        methods = self._plan(ctx)
        if method not in methods:
            methods.append(method)
        if wants_otp and mine:
            methods = [method]  # the rest was approved a moment ago: this asks for the code and releases nothing
        return await self.approvals.request(
            origin=ctx.origin,
            account=ctx.account.label,
            methods=methods,
            agent=agent,
            reason=reason,
            max_ttl_s=site.grant_ttl_s(),
            wants_otp=wants_otp,
            # The sealed keys for everything this login may need go out with
            # the request, so one approval releases password and TOTP together.
            keys=self.vault.key_requests(ctx.origin, ctx.account.label, methods),
        )

    def _for_the_owner(self, challenge: Challenge, ctx: AuthContext, texted: bool, code_box: bool) -> bool:
        """Is this a step to put to the owner as the page words it? Not a plain code, which has a shorter question of its own."""
        at = origin_of(ctx.page.url)
        if at != ctx.origin:
            if at in ctx.code_origins and challenge in (Challenge.TOTP, Challenge.OTP):
                return False
            # Another address of the same site. No stored secret goes there with an answer of theirs.
            return same_site(ctx.origin, at) and not self.policy.for_origin(at).blocked and challenge not in (Challenge.PASSWORD, Challenge.CAPTCHA)
        if challenge in (Challenge.SECOND_STEP, Challenge.PUSH_2FA, Challenge.NONE):
            return True
        return challenge is Challenge.UNKNOWN and not code_box

    async def obstacle(self, page: Any, account: Account) -> str | None:
        """Why a sign-in for this account cannot start on the page as it is, or None if it can. Types nothing."""
        ctx = AuthContext(
            session="", page=page, origin=account.origin, account=account, vault=self.vault, policy=self.policy
        )
        try:
            challenge = await detect_settled(page)
        except PlaywrightError as e:
            return _browser_trouble(e)
        if origin_of(page.url) != account.origin:
            return f"it was sent on to {origin_of(page.url)}, which is not this account's address"
        if challenge is Challenge.NONE:
            return "it found no sign-in form there"
        if challenge is Challenge.CAPTCHA:
            return "that page wants a captcha solved first"
        method = self._method_for(challenge, ctx)
        if method is None or method.method in (Method.HUMAN, Method.PUSH_2FA):
            return "it found nothing there that it can fill in for this account"
        return None

    async def login(
        self,
        *,
        session: str,
        page: Any,
        account: Account,
        agent: AgentInfo,
        reason: str = "",
        grants: list[Grant] | None = None,
        have_it_texted: Callable[[Any], Awaitable[bool]] | None = None,
        ask_owner: Steps | None = None,
        named: NamedFields | None = None,
    ) -> LoginOutcome:
        """`grants` are approvals already given for this very login (a session hand-over's), used before asking.

        `have_it_texted` is for a page that asks how to send a code: it asks the owner, and returns True once the site
        has sent one. Without it, or if it cannot, that step is left to a person.

        `ask_owner` puts whatever else the page asks after the login to the owner's phone, in the page's own words.

        `named` are the boxes the agent pointed out on the first page; without them they are looked for by rules.
        """
        ctx = AuthContext(
            session=session, page=page, origin=account.origin, account=account, vault=self.vault, policy=self.policy
        )
        site = self.policy.for_origin(ctx.origin)
        steps: list[str] = []
        mine: list[Grant] = list(grants or [])  # grants obtained by or for this login; they die with it
        started = time.time()

        def done(status: str, detail: str, second_step: bool = False, wants: str = "", asked: bool = False) -> LoginOutcome:
            self.audit.append(
                "login." + status,
                session=session,
                origin=ctx.origin,
                account=account.label,
                steps=steps,
                seconds=int(time.time() - started),
            )
            return LoginOutcome(status, detail, tuple(steps), second_step, wants, asked)

        ctx.named = named
        interrupted, reopened, texted = 0, False, False
        watched = 0  # how many steps had been taken when the page was last watched for one more
        try:
            for _ in range(MAX_STEPS):
                linked_to = self.links.code_addresses(account.origin) if self.links else []  # the owner may link one while asked
                ctx.code_origins = tuple(o for o in linked_to if not self.policy.for_origin(o).blocked)
                challenge = await detect_settled(page, entered=bool(steps))
                if ctx.named is not None:
                    challenge = Challenge.PASSWORD  # whatever the rules make of that page
                entered = any(s.endswith(":advanced") for s in steps)
                hidden = challenge is Challenge.PASSWORD and "password" in ctx.sent and origin_of(page.url) == ctx.origin and await hides_an_answer(page)
                if ask_owner and entered and (hidden or self._for_the_owner(challenge, ctx, texted, await asks_for_a_code(page))):
                    try:
                        went = await ask_owner.take(page, unsure=hidden or challenge is Challenge.NONE)
                    except ApprovalError as e:
                        return done(outcome_of(e), str(e), asked=True)
                    if went and went.on:
                        steps.append("asked:advanced")
                        ctx.sent["asked"] = ctx.sent.get("asked", 0) + 1
                        texted = texted or went.sent
                        continue
                    if went:
                        return done("needs_human", went.stuck, second_step=True, wants=f"something that could not be finished from the phone: {went.stuck}")
                if ask_owner and entered and watched < len(steps) and challenge in (Challenge.NONE, Challenge.UNKNOWN) and not await asks_for_a_code(page):
                    # Perhaps only the page between two steps. Once for each: what comes then is looked at like any other.
                    watched = len(steps)
                    if await asks_more(page, steps[-1] in ("asked:advanced", "push_2fa:advanced")):
                        continue
                    # Time being up is no sign of being signed in: a page still blank or loading stays unknown.
                    challenge = await (detect if await looks_signed_in(page) else detect_settled)(page, entered=True)
                if challenge is Challenge.NONE:
                    return done("signed_in", "signed in" if steps else "already signed in")

                if page.url.startswith("chrome-error:"):
                    return done("failed", "the site stopped answering in the middle of the sign-in")

                # The code may be asked for on another address of the site, if the owner linked the two.
                linked = bool(steps) and challenge in (Challenge.TOTP, Challenge.OTP) and origin_of(page.url) in ctx.code_origins
                if origin_of(page.url) != ctx.origin and not linked:
                    # Federated logins (Google, Okta) legitimately move to another
                    # origin. Until accounts can be linked to an identity provider,
                    # that is a human step rather than a guess.
                    return done("needs_human", f"login moved to {origin_of(page.url)}, which is not this account's origin")

                if challenge is Challenge.SECOND_STEP and steps and have_it_texted and not texted:
                    try:
                        texted = await have_it_texted(page)
                    except ApprovalError as e:
                        return done(outcome_of(e), str(e))
                    if texted:
                        steps.append("texted:advanced")
                        continue
                if (
                    (texted or (entered and have_it_texted))
                    and (challenge is Challenge.UNKNOWN or (challenge is Challenge.TOTP and (texted or self._method_for(challenge, ctx) is None)))
                    and await asks_for_a_code(page)
                ):
                    # Whatever the page calls it, it is a code: the one just sent, or one that only its owner can look up.
                    challenge = Challenge.OTP
                if challenge is Challenge.OTP and ctx.sent.get("otp_tries", 0) >= MOST_CODES:
                    return done("needs_human", f"the site did not take {MOST_CODES} codes in a row, and no more were asked for", second_step=True, wants=WANTS[Challenge.OTP] + f", and it did not take the {MOST_CODES} it was given")

                if challenge is Challenge.SECOND_STEP:
                    return done("needs_human", SECOND_STEP, second_step=True, wants=WANTS[challenge])

                method = self._method_for(challenge, ctx)
                if method is None:
                    return done("needs_human", f"no permitted method for a {challenge.value} challenge", second_step=entered and challenge in WANTS, wants=WANTS.get(challenge, ""))
                if linked and not self.policy.for_origin(origin_of(page.url)).allows(method.method):
                    return done("needs_human", f"policy does not allow a {method.method.value} on {origin_of(page.url)}")

                if method.method is Method.PASSKEY and "passkey:advanced" in steps:
                    # The passkey was presented and the site still shows a login.
                    # Signing again would not change its mind, and each signature
                    # is a use of the key, so stop rather than repeat.
                    return done(
                        "needs_human",
                        "the site did not complete the passkey sign-in. If it reports a problem with the passkey "
                        "(a signature counter that went backwards reads as a cloned key), remove the agent's "
                        "passkey on the site and enrol it again with `agent-auth passkey add`",
                    )

                if asks_own_approval(method, ctx):
                    # Asked inside perform(), always, whatever the site's policy
                    # says: the approver must sign, so the approver must be asked.
                    ctx.approvals, ctx.agent, ctx.reason = self.approvals, agent, reason
                elif method.method is Method.PUSH_2FA and mine:
                    pass  # this sign-in was approved a moment ago, and the site is asking its owner itself
                elif site.needs_approval(method.method):
                    asked = time.time()
                    try:
                        again = challenge is Challenge.OTP and "otp_tries" in ctx.sent
                        why = f"[the site did not take the last code] {reason}" if again else reason
                        ctx.grant = await self._grant(ctx, method.method, agent, why, challenge is Challenge.OTP, mine)
                    except ApprovalError as e:
                        return done(outcome_of(e), str(e))
                    if ctx.grant not in mine:
                        mine.append(ctx.grant)
                        if not steps and not ctx.grant.otp and time.time() - asked > STALE_PAGE_S and not reopened:
                            # The form has been open while the phone was asked, and many sites refuse one that is
                            # old. Nothing was entered yet, so take a new one; the approval still counts for it.
                            reopened = True
                            await page.reload(wait_until="domcontentloaded")
                            continue
                    try:
                        ctx.secrets = self.vault.unlock(ctx.origin, account.label, [method.method], ctx.grant.keys)
                    except VaultLocked as e:
                        return done("failed", str(e))

                try:
                    result = await method.perform(ctx, challenge)
                except PermissionError as e:
                    return done("failed", str(e))
                except ApprovalError as e:
                    return done(outcome_of(e), str(e))
                except NotImplementedError as e:
                    return done("needs_human", str(e))
                except PlaywrightError as e:
                    if interrupted < 2 and _moved_under_us(e):
                        # The page went somewhere while it was being read.
                        # Look again; what was already sent is in ctx.sent and
                        # is not sent twice.
                        interrupted += 1
                        continue
                    raise
                steps.append(f"{method.method.value}:{result.status.value}")

                if result.status is StepStatus.NEEDS_HUMAN:
                    # After the login was taken, whatever else the page wants is a second step that is not finished.
                    after = entered and challenge in WANTS
                    return done("needs_human", result.detail, second_step=after, wants=(WANTS[challenge] + (", and it did not take the ones it was given" if challenge in (Challenge.TOTP, Challenge.OTP) else "")) if after else "")
                if result.status is StepStatus.FAILED:
                    return done("failed", result.detail)
        except PlaywrightError as e:
            # The browser went away or the page would not answer. The words are
            # ours: Playwright's own can quote what was being typed.
            return done("failed", _browser_trouble(e))
        return done("failed", "login did not finish within the step limit")

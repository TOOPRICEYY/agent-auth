"""The contract every authentication method implements.

A login is a short conversation with a site: it shows a challenge (password
box, code box, passkey prompt, "approve on your phone"), we answer, it shows the
next one or lets us in. So the unit here is one *step*: given the challenge on
screen, answer it. The orchestrator loops over steps; methods never loop.

Rules for a method:
  * It receives secrets only through `ctx.secrets` or `ctx.grant`, and only after
    the orchestrator has checked policy and obtained approval.
  * It types into the page; it never returns a secret, and never puts one in a
    StepResult, an exception message or a log line.
  * If it cannot proceed unattended it returns NEEDS_HUMAN. It does not guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from agent_auth.approvals.models import Grant, Method
from agent_auth.policy.engine import PolicyEngine, origin_of
from agent_auth.vault.base import Account, Unlocked, Vault


class Challenge(str, Enum):
    NONE = "none"  # no login wall: already signed in
    PASSWORD = "password"
    TOTP = "totp"  # code from an authenticator app
    OTP = "otp"  # code sent by SMS or email
    PASSKEY = "passkey"
    PUSH_2FA = "push_2fa"  # "approve the prompt on your phone"
    CAPTCHA = "captcha"
    SECOND_STEP = "second_step"  # the login was taken; now: how shall we send you a code?
    UNKNOWN = "unknown"  # looks like a login wall, but we cannot tell what it wants


class StepStatus(str, Enum):
    ADVANCED = "advanced"  # answered; look at the page again
    NEEDS_HUMAN = "needs_human"  # hand the visible window to the human
    FAILED = "failed"  # the site rejected the answer; do not retry blindly


@dataclass(frozen=True)
class StepResult:
    status: StepStatus
    detail: str = ""  # shown to the agent; must never contain a secret


@dataclass
class AuthContext:
    session: str
    page: Any  # playwright.async_api.Page
    origin: str  # origin of the account, i.e. where secrets are pinned
    account: Account
    vault: Vault
    policy: PolicyEngine
    grant: Grant | None = None  # set by the orchestrator once approval is in hand
    # What that approval unlocked. Methods read secrets from here and nowhere
    # else: `vault` itself has no way to hand one out.
    secrets: Unlocked = field(default_factory=Unlocked)
    # What this login has already sent to the site: "username", "password",
    # "totp" (value: the time step of the last code). A secret the site did
    # not accept is not sent again; wrong answers in a row lock accounts.
    sent: dict[str, int] = field(default_factory=dict)
    # For a method that asks for its own approval mid-step (an enclave-mode
    # passkey, whose approval must carry the page's challenge).
    approvals: Any = None  # ApprovalService
    agent: Any = None  # AgentInfo
    reason: str = ""
    # The boxes and the button the agent pointed out, once they were found fit on this page (auth/named_fields.py).
    named: Any = None
    # Other addresses of the site where the owner lets a code for this login be typed (approvals/links.py).
    code_origins: tuple[str, ...] = ()

    def check_code(self) -> None:
        """Raise unless the page is on an address where a code for this login may be typed."""
        where = origin_of(self.page.url)
        self.policy.check_fill(page_url=self.page.url, account_origin=where if where in self.code_origins else self.origin)

    async def held(self, box: Any, *, code: bool = False) -> Any:
        """The very element `box` (a locator) finds now, once its own document says that it is on an approved address.

        A locator looks again each time it is used, so a page that swaps itself
        for another site's between a check and the typing would get what is
        typed there. This element stays with its document: if that goes, typing
        fails.
        """
        element = await box.element_handle(timeout=5000)
        where = await element.evaluate("(el) => el.ownerDocument.defaultView?.location.origin ?? ''")
        if where != self.origin and not (code and where in self.code_origins):
            raise PermissionError(f"the page moved to {where or 'another address'} before anything was typed, so nothing was")
        return element


class AuthMethod(Protocol):
    method: Method
    challenges: frozenset[Challenge]

    def available(self, ctx: AuthContext) -> bool:
        """True if the vault holds what this method needs for ctx.account."""
        ...

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult: ...


def asks_own_approval(method: AuthMethod, ctx: AuthContext) -> bool:
    """True if `method` gets its approval inside perform() rather than before it."""
    check = getattr(method, "asks_own_approval", None)
    return bool(check and check(ctx))

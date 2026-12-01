"""Passkeys (WebAuthn) for an agent, using a software authenticator the broker owns.

Why this needs its own approach. A passkey login is a challenge-response: the
site sends a random challenge, the authenticator signs it with a private key
that never leaves it, and the *browser* tells the authenticator which origin is
asking. Your phone's or laptop's passkey cannot be used by a remote agent: the
platform demands a local biometric, and the cross-device flow (QR code, "hybrid
transport") demands Bluetooth proximity between the phone and the browser,
precisely so that it cannot be relayed.

So the agent gets a passkey of its own. Most sites let an account hold several
passkeys. We register one more, whose private key lives in the vault, and at
login time we present it through Chrome's built-in virtual authenticator
(the DevTools Protocol `WebAuthn` domain, the mechanism browser test suites
use). Properties worth having:

  * Revocable separately: delete "agent-auth" from the site's passkey list and
    the agent is out, with your own passkeys untouched.
  * Still phishing-resistant: Chrome, not us, binds the signature to the page's
    real origin. A look-alike page gets a signature that is useless elsewhere.
  * Works on macOS, Windows and Linux, in the same Chromium the daemon already
    drives. pando85/passless does this more robustly at the OS level (a virtual
    USB security key) but is Linux-only; it can be a second backend later.

The cost, stated plainly: a software key is weaker than a hardware one. Anyone
who can decrypt the vault can clone the passkey. That takes the phone, as for
passwords: the key that opens it is released only by an approval.

Lifecycle of the key material in the browser: it is injected only after
approval, only for the one ceremony, and the authenticator is removed straight
after, so the key does not sit in a browser the agent goes on to drive.

Enclave mode (opt-in, auth/enclave_passkey.py) keeps the key in an approver's
Secure Enclave instead; this method uses it whenever the account has one.

STATUS: implemented and covered by tests/test_browser_login.py against a local
page, and confirmed against webauthn.io in real Chrome. Sites whose button
wording is unusual need `passkey_button` in policy.toml.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from agent_auth.approvals.models import Method
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus
from agent_auth.auth.webauthn_bridge import WebAuthnBridge
from agent_auth.vault.base import EnclavePasskey, PasskeyCredential, Secret

# Deliberately narrow: "Add a passkey" must never match, or we would enrol instead of sign in.
# Buttons that start a passkey sign-in. Deliberately excludes registration
# wording ("add", "create", "register"): clicking those would enrol a new key.
_PASSKEY_BUTTON = re.compile(
    r"(sign in|log in|continue) with (a |your )?(passkey|security key)|use (a |your )?passkey|^\s*authenticate\s*$",
    re.I,
)
_NAME_FIELD = (
    'input[autocomplete~="username"]:visible, input[autocomplete~="webauthn"]:visible, input[type="email"]:visible, '
    'input[name="username" i]:visible, input[name="login" i]:visible, input[name="email" i]:visible, '
    'input[id*="user" i]:visible, input[id*="email" i]:visible'
)
ASSERTION_WAIT_MS = 10_000
ACCEPT_WAIT_MS = 8_000


def rp_id_matches(rp_id: str, origin: str) -> bool:
    """WebAuthn rule: the RP ID must equal the origin's host or be a parent domain of it."""
    host = (urlsplit(origin).hostname or "").lower()
    rp_id = rp_id.lower()
    return host == rp_id or host.endswith("." + rp_id)


class VirtualAuthenticator:
    """A CTAP2 platform authenticator attached to one page over CDP."""

    def __init__(self, page: Any):
        self._page = page
        self._cdp: Any = None
        self._id: str | None = None

    async def attach(self) -> None:
        self._cdp = await self._page.context.new_cdp_session(self._page)
        # enableUI=False: answer WebAuthn requests without Chrome's own dialog.
        await self._cdp.send("WebAuthn.enable", {"enableUI": False})
        result = await self._cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    # "The user was verified" is asserted to the site on the
                    # strength of the phone approval that preceded this call.
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        self._id = result["authenticatorId"]

    async def load(self, credential: PasskeyCredential) -> None:
        await self._cdp.send(
            "WebAuthn.addCredential",
            {
                "authenticatorId": self._id,
                "credential": {
                    "credentialId": credential.credential_id,
                    "isResidentCredential": True,
                    "rpId": credential.rp_id,
                    "privateKey": credential.private_key_pkcs8.reveal(),
                    "userHandle": credential.user_handle,
                    "signCount": credential.sign_count,
                },
            },
        )

    async def credentials(self) -> list[PasskeyCredential]:
        result = await self._cdp.send("WebAuthn.getCredentials", {"authenticatorId": self._id})
        return [
            PasskeyCredential(
                credential_id=c["credentialId"],
                rp_id=c.get("rpId", ""),
                user_handle=c.get("userHandle", ""),
                private_key_pkcs8=Secret(c["privateKey"]),
                sign_count=c.get("signCount", 0),
                user_name=c.get("userName", ""),
            )
            for c in result["credentials"]
        ]

    async def detach(self) -> None:
        if self._cdp is None:
            return
        try:
            if self._id:
                await self._cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": self._id})
            await self._cdp.send("WebAuthn.disable")
            await self._cdp.detach()
        finally:
            self._cdp = None
            self._id = None

    async def __aenter__(self) -> "VirtualAuthenticator":
        await self.attach()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.detach()


class PasskeyMethod:
    method = Method.PASSKEY
    challenges = frozenset({Challenge.PASSKEY})

    def available(self, ctx: AuthContext) -> bool:
        return any(rp_id_matches(rp, ctx.origin) for rp in ctx.account.passkey_rp_ids)

    def asks_own_approval(self, ctx: AuthContext) -> bool:
        """Enclave mode: the approval has to carry the page's challenge, so it comes mid-step."""
        return bool(self._enclave(ctx))

    @staticmethod
    def _enclave(ctx: AuthContext) -> list[EnclavePasskey]:
        held = getattr(ctx.vault, "enclave_passkeys", None)
        if held is None:
            return []
        return [p for p in held(ctx.origin, ctx.account.label) if rp_id_matches(p.rp_id, ctx.origin)]

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        # Same rule as for a password: act only on the exact origin the credential belongs to.
        ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)
        enclave = self._enclave(ctx)
        if enclave:
            # A key on an approver is preferred to one in the vault: choosing
            # enclave mode for a site is a statement about where its key may be.
            return await self._perform_enclave(ctx, enclave)

        creds = [c for c in ctx.secrets.passkeys if rp_id_matches(c.rp_id, ctx.origin)]
        if not creds:
            return StepResult(StepStatus.NEEDS_HUMAN, "no agent passkey enrolled for this site")

        async with VirtualAuthenticator(ctx.page) as authenticator:
            for cred in creds:
                await authenticator.load(cred)
            before = {c.credential_id: c.sign_count for c in creds}
            started_at = ctx.page.url
            # Record the counter the next signature will carry before asking
            # for it. A site rejects a passkey whose counter goes backwards (it
            # looks like a clone), so the vault must never be behind the
            # browser. Written first, a crash between "the site accepted" and
            # "we saved" cannot leave it behind; being one ahead after a
            # ceremony that never happened is harmless, counters only rise.
            for cred in creds:
                ctx.vault.bump_sign_count(cred.credential_id, cred.sign_count + 1)

            await _start_ceremony(ctx, next((c.user_name for c in creds if c.user_name), ""))

            # The authenticator's counter going up is the proof that the
            # browser actually asked it to sign. Without that, nothing happened
            # and saying "advanced" would send the login round in circles.
            used = False
            waited = 0
            while waited < ASSERTION_WAIT_MS and not used:
                await ctx.page.wait_for_timeout(250)
                waited += 250
                try:
                    now = await authenticator.credentials()
                except Exception:  # the page navigated away mid-read; look again
                    continue
                used = any(c.sign_count > before.get(c.credential_id, 0) for c in now)
                # Signature counters let a site notice a cloned authenticator,
                # so the vault has to keep up with what the browser just used.
                for after in now:
                    if after.sign_count > before.get(after.credential_id, 0):
                        ctx.vault.bump_sign_count(after.credential_id, after.sign_count)
            if used:
                await _await_acceptance(ctx, started_at)

        if not used:
            return StepResult(StepStatus.NEEDS_HUMAN, _NO_CEREMONY)
        return StepResult(StepStatus.ADVANCED, "answered passkey challenge")

    async def _perform_enclave(self, ctx: AuthContext, passkeys: list[EnclavePasskey]) -> StepResult:
        from agent_auth.auth.enclave_passkey import EnclaveRefused, answer_get

        if ctx.approvals is None:
            return StepResult(StepStatus.NEEDS_HUMAN, "this passkey is held on an approver, which was not reachable")
        started_at = ctx.page.url
        async with WebAuthnBridge(ctx.page) as bridge:
            await _start_ceremony(ctx, next((p.user_name for p in passkeys if p.user_name), ""))
            call = await bridge.next_call(ASSERTION_WAIT_MS / 1000, "get")
            if call is None:
                return StepResult(StepStatus.NEEDS_HUMAN, _NO_CEREMONY)
            try:
                await answer_get(
                    bridge,
                    call,
                    origin=ctx.origin,
                    account=ctx.account.label,
                    passkeys=passkeys,
                    approvals=ctx.approvals,
                    agent=ctx.agent,
                    reason=ctx.reason,
                )
            except EnclaveRefused as e:
                return StepResult(StepStatus.FAILED, str(e))
            # ApprovalError (denied, timed out, rejected) goes up to the
            # orchestrator, which reports it like any other refused approval.
            await _await_acceptance(ctx, started_at)
        return StepResult(StepStatus.ADVANCED, "answered passkey challenge with the approver's key")


_NO_CEREMONY = (
    "could not start a passkey sign-in on this page; if the site uses an unusual button, "
    "set passkey_button for it in policy.toml"
)


async def _start_ceremony(ctx: AuthContext, name: str) -> None:
    """Fill the account name if the page wants one, then press the passkey button."""
    # Many passkey pages want the account name first. It is not a
    # secret, and it was recorded when the passkey was enrolled.
    field = ctx.page.locator(_NAME_FIELD).first
    if name and await ctx.page.locator(_NAME_FIELD).count() > 0 and not await field.input_value():
        await field.fill(name)

    # Sites differ in how the ceremony starts. Some call
    # navigator.credentials.get() on load (conditional UI); most need a
    # click. The site's own recipe wins, then the common wordings.
    recipe = ctx.policy.for_origin(ctx.origin).passkey_button
    pattern = re.compile(rf"^\s*{re.escape(recipe)}\s*$", re.I) if recipe else _PASSKEY_BUTTON
    for role in ("button", "link"):
        target = ctx.page.get_by_role(role, name=pattern)
        if await target.count() > 0:
            await target.first.click()
            break


async def _await_acceptance(ctx: AuthContext, started_at: str) -> None:
    """Wait until the page has left the login form, or give up and let the caller look.

    The site now checks the signature and moves on, which can take seconds.
    Looking again too soon finds the same login form and signs a second time.
    """
    waited = 0
    while waited < ACCEPT_WAIT_MS:
        await ctx.page.wait_for_timeout(250)
        waited += 250
        try:
            if ctx.page.url != started_at or await ctx.page.locator(_NAME_FIELD).count() == 0:
                break
        except Exception:  # navigating right now, which is the point
            break


async def enroll(page: Any, *, wait_ms: int = 120_000) -> PasskeyCredential | None:
    """Capture a passkey the human registers for the agent.

    The human opens the site's "add a passkey" page in the visible window and
    clicks the button. The virtual authenticator answers instead of Touch ID or
    a security key, and we read the new credential back out for the vault.

    SKETCH: polls instead of subscribing to `WebAuthn.credentialAdded`, and
    leaves naming the passkey on the site ("agent-auth on <machine>") to the human.
    """
    async with VirtualAuthenticator(page) as authenticator:
        waited = 0
        while waited < wait_ms:
            found = await authenticator.credentials()
            if found:
                return found[0]
            await page.wait_for_timeout(500)
            waited += 500
    return None

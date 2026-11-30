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
who can read the vault can clone the passkey. The mitigations are the same as
for passwords: encrypted vault, per-use phone approval, and OS-user isolation.

Lifecycle of the key material in the browser: it is injected only after
approval, only for the one ceremony, and the authenticator is removed straight
after, so the key does not sit in a browser the agent goes on to drive.

STATUS: `VirtualAuthenticator` is implemented and covered by
tests/test_passkey_integration.py against a local page. `PasskeyMethod.perform`
(finding and clicking the right button on a real site) and enrolment UX are
sketches.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from agent_auth.approvals.models import Method
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus
from agent_auth.vault.base import PasskeyCredential, Secret

# Deliberately narrow: "Add a passkey" must never match, or we would enrol instead of sign in.
_PASSKEY_BUTTON = re.compile(r"(sign in|log in|continue) with (a |your )?(passkey|security key)|use (a |your )?passkey", re.I)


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

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        creds = [
            c
            for rp in ctx.account.passkey_rp_ids
            if rp_id_matches(rp, ctx.origin)
            for c in ctx.vault.passkeys(rp, ctx.account.label)
        ]
        if not creds:
            return StepResult(StepStatus.NEEDS_HUMAN, "no agent passkey enrolled for this site")

        async with VirtualAuthenticator(ctx.page) as authenticator:
            for cred in creds:
                await authenticator.load(cred)

            # SKETCH: sites differ in how the ceremony starts. Some call
            # navigator.credentials.get() on load (conditional UI), most need a
            # click. This finds the obvious button and nothing cleverer.
            button = ctx.page.get_by_role("button", name=_PASSKEY_BUTTON).first
            if await ctx.page.get_by_role("button", name=_PASSKEY_BUTTON).count() > 0:
                await button.click()
            await ctx.page.wait_for_timeout(2000)

            # Signature counters let a site notice a cloned authenticator, so
            # the vault has to keep up with what the browser just used.
            for after in await authenticator.credentials():
                ctx.vault.bump_sign_count(after.credential_id, after.sign_count)

        return StepResult(StepStatus.ADVANCED, "answered passkey challenge")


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

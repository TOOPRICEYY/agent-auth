"""Time-based one-time passwords (RFC 6238), the "authenticator app" kind of 2FA.

A TOTP code is HMAC(seed, floor(time / period)) truncated to a few digits. The
seed is a long-lived shared secret, so holding it is equivalent to holding the
second factor. That is the trade being made: the broker can answer TOTP
prompts unattended, in exchange for the seed living in the vault next to the
password. The phone approval is what keeps this from collapsing two factors
into zero.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from agent_auth.approvals.models import Method
from agent_auth.auth import detect
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus
from agent_auth.vault.base import TotpSeed

_DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """RFC 4226 HOTP with RFC 6238's choice of hash."""
    mac = hmac.new(key, struct.pack(">Q", counter), _DIGESTS[algorithm.upper()]).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


def totp(seed: TotpSeed, at: float | None = None) -> str:
    padded = seed.secret.reveal().replace(" ", "").upper()
    key = base64.b32decode(padded + "=" * (-len(padded) % 8))
    counter = int((time.time() if at is None else at) // seed.period)
    return hotp(key, counter, seed.digits, seed.algorithm)


def seconds_left(seed: TotpSeed, at: float | None = None) -> float:
    now = time.time() if at is None else at
    return seed.period - (now % seed.period)


class TotpMethod:
    method = Method.TOTP
    challenges = frozenset({Challenge.TOTP})

    def available(self, ctx: AuthContext) -> bool:
        return ctx.account.has_totp

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        seed = ctx.vault.totp(ctx.origin, ctx.account.label)
        if seed is None:
            return StepResult(StepStatus.NEEDS_HUMAN, "no TOTP seed stored for this account")
        ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

        # A code typed in the last couple of seconds of its window can expire in
        # transit. Waiting for the next window is cheaper than a failed attempt.
        if seconds_left(seed) < 3:
            await ctx.page.wait_for_timeout(3000)
            # The page had three seconds to navigate. Check again where we are
            # before a fresh code is computed and typed.
            ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

        box = ctx.page.locator(detect.ONE_TIME_CODE).first
        await box.fill(totp(seed))
        await box.press("Enter")
        await ctx.page.wait_for_timeout(1500)
        return StepResult(StepStatus.ADVANCED, "entered authenticator code")

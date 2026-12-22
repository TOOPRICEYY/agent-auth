"""Time-based one-time passwords (RFC 6238), the "authenticator app" kind of 2FA.

A TOTP code is HMAC(seed, floor(time / period)) truncated to a few digits. The
seed is a long-lived shared secret, so holding it is equivalent to holding the
second factor. There are two ways to hold it here:

  * PhoneCodeMethod: the seed is sealed so that only a phone can open it. The
    phone computes each code itself and sends that, after its own approval.
    This is how seeds imported on the phone are kept.
  * TotpMethod: an approval releases the seed's key to the broker, which
    computes the code. One approval then covers password and code, and a
    broker that has been taken over keeps the seed from then on.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import struct
import time

from agent_auth.approvals.models import Method
from agent_auth.auth import code_box, detect, settle
from agent_auth.approvals.service import REQUEST_TTL_S
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus
from agent_auth.vault.base import TotpSeed

CODE_LIFE_S = 30  # nearly every site's; a longer one only makes a second try as useless as the first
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
        seed = ctx.secrets.totp
        if seed is None:
            return StepResult(StepStatus.NEEDS_HUMAN, "no TOTP seed stored for this account")
        ctx.check_code()

        # A code typed in the last couple of seconds of its window can expire in
        # transit. Waiting for the next window is cheaper than a failed attempt.
        if (left := seconds_left(seed)) < 3:
            await asyncio.sleep(left + 0.2)
            # The page had a moment to navigate. Check again where we are
            # before a fresh code is computed and typed.
            ctx.check_code()

        # A code the site already turned down is never sent again, and there is
        # one second try at most, with the next code: a clock a little off, or a
        # code that expired on the way, is cured by that. Anything else is a
        # wrong seed, and more attempts only count against the account.
        step = int(time.time() // seed.period)
        if "totp" in ctx.sent:
            if ctx.sent.get("totp_tries", 1) >= 2:
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the site rejected two authenticator codes in a row. No more were sent. The stored seed is "
                    "probably not this account's, or this computer's clock is wrong",
                )
            if step == ctx.sent["totp"]:
                if await settle.gone(ctx.page, detect.ONE_TIME_CODE, seconds_left(seed) + 0.5):
                    return StepResult(StepStatus.ADVANCED, "waited for the site")  # it was only slow
                ctx.check_code()
                step = int(time.time() // seed.period)

        # Noted first: a page that moves on in the middle of the typing must not get the same code again.
        ctx.sent["totp_tries"] = ctx.sent.get("totp_tries", 0) + 1
        ctx.sent["totp"] = step
        await code_box.enter(ctx.page, totp(seed))
        return StepResult(StepStatus.ADVANCED, "entered authenticator code")


class PhoneCodeMethod:
    """The phone holds the seed and answers with the current code (approvals/models.py, SealedCode)."""

    method = Method.TOTP
    challenges = frozenset({Challenge.TOTP})

    def available(self, ctx: AuthContext) -> bool:
        return ctx.account.has_phone_code and not ctx.account.has_totp

    def asks_own_approval(self, ctx: AuthContext) -> bool:
        # Asked when the site wants the code and not before: one sent along
        # with the password could be stale by the time the page asks for it.
        return True

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        ctx.check_code()
        tries = ctx.sent.get("phone_code_tries", 0)
        if tries >= 2:
            return StepResult(
                StepStatus.NEEDS_HUMAN,
                "the site rejected two authenticator codes in a row. No more were asked for. The code stored on the phone is "
                "probably not this account's, or the phone's clock is wrong",
            )
        if tries:
            # The phone would answer with the same code again within its half minute, and the site has turned that one down.
            if await settle.gone(ctx.page, detect.ONE_TIME_CODE, max(0.0, ctx.sent["phone_code_at"] + CODE_LIFE_S - time.time())):
                return StepResult(StepStatus.ADVANCED, "waited for the site")  # it was only slow
            ctx.check_code()
        grant = await ctx.approvals.request(
            origin=ctx.origin,
            account=ctx.account.label,
            methods=[Method.OTP],
            agent=ctx.agent,
            reason=ctx.reason,
            wants_otp=True,
            codes=ctx.vault.phone_codes(ctx.origin, ctx.account.label),
            timeout_s=REQUEST_TTL_S,
        )
        code = grant.otp or ""
        if not (code.isascii() and code.isdigit() and 4 <= len(code) <= 10):
            return StepResult(StepStatus.FAILED, "no usable code came back from the phone")
        # The page had time to go elsewhere while the phone was asked.
        ctx.check_code()
        ctx.sent["phone_code_tries"], ctx.sent["phone_code_at"] = tries + 1, int(time.time())
        await code_box.enter(ctx.page, code)
        return StepResult(StepStatus.ADVANCED, "entered the code from the phone")

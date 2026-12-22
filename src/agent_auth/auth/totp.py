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
from agent_auth.auth.send import send
from agent_auth.vault.base import TotpSeed

ROW_MS = 2500  # how long a row of one-digit boxes gets to send itself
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
        ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

        # A code typed in the last couple of seconds of its window can expire in
        # transit. Waiting for the next window is cheaper than a failed attempt.
        if seconds_left(seed) < 3:
            await ctx.page.wait_for_timeout(3000)
            # The page had three seconds to navigate. Check again where we are
            # before a fresh code is computed and typed.
            ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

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
                await ctx.page.wait_for_timeout(int(seconds_left(seed) * 1000) + 500)
                ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)
                if await ctx.page.locator(detect.ONE_TIME_CODE).count() == 0:
                    return StepResult(StepStatus.ADVANCED, "waited for the site")  # it was only slow
                step = int(time.time() // seed.period)

        box = ctx.page.locator(detect.ONE_TIME_CODE).first
        split = await box.get_attribute("maxlength") == "1"
        if split:  # one box per digit: type, and the page moves the cursor along
            await box.press_sequentially(totp(seed))
        else:
            await box.fill(totp(seed))
        ctx.sent["totp_tries"] = ctx.sent.get("totp_tries", 0) + 1
        ctx.sent["totp"] = step
        if split:
            # Such rows nearly always send themselves on the last digit, and pressing too would send the
            # code twice. Only one that is still there after a while wants its button pressed.
            try:
                await box.wait_for(state="hidden", timeout=ROW_MS)
            except Exception:
                await send(ctx.page, box)
        else:
            await send(ctx.page, box)
        await ctx.page.wait_for_timeout(1500)
        return StepResult(StepStatus.ADVANCED, "entered authenticator code")

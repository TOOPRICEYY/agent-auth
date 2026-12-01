"""One-time codes the site sends out of band (SMS or email).

Unlike TOTP there is no seed to store: the code exists only once the site has
sent it, and it lands on the human's phone or inbox. So this method is a relay.
The approval request is marked `wants_otp`; the phone app shows a code field
next to Approve, and the code comes back inside the signed decision.

How the phone gets the code, best to worst:
  * Android: SMS User Consent API reads the one matching message after a single
    tap, with no SMS permission.
  * iOS: the keyboard offers the code from Messages as an autofill suggestion
    in our code field. iOS gives apps no way to read SMS directly.
  * Email codes: typed, or (later) read by a mailbox connector on the broker.

STUB: the page-side half is written; the phone-side capture is in
apps/mobile/src/otp/. Codes travel in clear through the relay until envelope
encryption lands, so use a relay you host yourself for OTP sites until then.
"""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth import detect
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus


class OtpMethod:
    method = Method.OTP
    challenges = frozenset({Challenge.OTP})

    def available(self, ctx: AuthContext) -> bool:
        return True  # nothing to store; needs only a paired phone

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        code = ctx.grant.otp if ctx.grant else None
        if not code:
            return StepResult(StepStatus.NEEDS_HUMAN, "no one-time code was relayed from the phone")
        if not code.isdigit() or not 4 <= len(code) <= 10:
            return StepResult(StepStatus.FAILED, "relayed code has an unexpected shape")
        ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

        box = ctx.page.locator(detect.ONE_TIME_CODE).first
        await box.fill(code)
        await box.press("Enter")
        await ctx.page.wait_for_timeout(1500)
        return StepResult(StepStatus.ADVANCED, "entered relayed one-time code")

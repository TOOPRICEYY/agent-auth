"""Type a stored username and password into the page they belong to."""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth import detect
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus


class PasswordMethod:
    method = Method.PASSWORD
    challenges = frozenset({Challenge.PASSWORD})

    def available(self, ctx: AuthContext) -> bool:
        return ctx.account.has_password

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        login = ctx.vault.password(ctx.origin, ctx.account.label)
        if login is None:
            return StepResult(StepStatus.NEEDS_HUMAN, "no stored password for this account")

        # Checked at the last possible moment, against the page as it is now,
        # because a redirect between detection and typing is the phishing case.
        ctx.policy.check_fill(page_url=ctx.page.url, account_origin=ctx.origin)

        page = ctx.page
        user_box = page.locator(detect.USERNAME).first
        pass_box = page.locator(detect.PASSWORD).first
        has_user = await page.locator(detect.USERNAME).count() > 0
        has_pass = await page.locator(detect.PASSWORD).count() > 0

        if has_user:
            await user_box.fill(login.username)
        if has_pass:
            ctx.policy.check_fill(page_url=page.url, account_origin=ctx.origin)
            await pass_box.fill(login.password.reveal())
            await pass_box.press("Enter")
        elif has_user:
            await user_box.press("Enter")  # identifier-first: password box comes next
        else:
            return StepResult(StepStatus.NEEDS_HUMAN, "could not find the login fields")

        # TODO: wait for navigation or an inline error instead of a fixed pause,
        # and return FAILED on "incorrect password" so we never retry into a lockout.
        await page.wait_for_timeout(1500)
        return StepResult(StepStatus.ADVANCED, "submitted credentials")

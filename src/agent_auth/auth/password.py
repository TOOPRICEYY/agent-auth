"""Type a stored username and password into the page they belong to."""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth import detect
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus
from agent_auth.auth.send import send


class PasswordMethod:
    method = Method.PASSWORD
    challenges = frozenset({Challenge.PASSWORD})

    def available(self, ctx: AuthContext) -> bool:
        return ctx.account.has_password

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        login = ctx.secrets.password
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
        if has_pass:
            # The name box that belongs to this password, not the first one on the page.
            has_user = await pass_box.evaluate(detect.NAME_FOR)
            user_box = page.locator("[data-agent-auth-name]").first

        if has_pass and "password" in ctx.sent:
            # The password went in once and the site is asking again. Either it
            # is slow to move on, or it said no. Give it a moment; never type
            # the same password twice, because a few wrong ones lock an account.
            if await _gone(page, detect.PASSWORD):
                return StepResult(StepStatus.ADVANCED, "waited for the site")
            return StepResult(
                StepStatus.NEEDS_HUMAN,
                "the site asked for the password again after it was entered, so it most likely rejected the "
                "stored one. It was not typed a second time, since repeated wrong passwords lock accounts. "
                "Check the stored login (`agent-auth vault add` replaces it) or sign in by hand",
            )
        if not has_pass and has_user and "username" in ctx.sent:
            # Some sites keep the name box and bring the password box in beside
            # it a moment later. Either change means the name was accepted.
            if await _moved_on(page):
                return StepResult(StepStatus.ADVANCED, "waited for the site")
            return StepResult(
                StepStatus.NEEDS_HUMAN,
                "the site did not move on after the username was entered; it may not recognise the stored one",
            )

        if has_pass and not has_user and login.username and "username" not in ctx.sent:
            # Only the password is asked for. Right where the site already knows who is signing in and
            # says so; anywhere else the name box was missed, and a password sent without it would
            # count as a failed login.
            if login.username.lower() not in (await page.inner_text("body")).lower():
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the page has a password field, but no field for the username was found, so nothing was entered",
                )
        if has_user:
            await user_box.fill(login.username)
        if has_pass:
            ctx.policy.check_fill(page_url=page.url, account_origin=ctx.origin)
            await pass_box.fill(login.password.reveal())
            ctx.sent["password"] = 1
            await send(page, pass_box)
        elif has_user:
            ctx.sent["username"] = 1
            await send(page, user_box)  # identifier-first: password box comes next
        else:
            return StepResult(StepStatus.NEEDS_HUMAN, "could not find the login fields")

        # A fixed pause, then the orchestrator looks at the page again. If the
        # same box is still there, the checks above decide; nothing is retyped.
        await page.wait_for_timeout(1500)
        return StepResult(StepStatus.ADVANCED, "submitted credentials")



SLOW_SITE_MS = 6000


async def _gone(page, selector: str) -> bool:
    """True if the field disappears within a few seconds: the site was only slow."""
    try:
        await page.locator(selector).first.wait_for(state="detached", timeout=SLOW_SITE_MS)
        return True
    except Exception:
        return False


async def _moved_on(page) -> bool:
    """After a username: True once the password box appears or the name box goes, within a few seconds."""
    waited = 0
    while waited < SLOW_SITE_MS:
        if await page.locator(detect.PASSWORD).count() > 0 or await page.locator(detect.USERNAME).count() == 0:
            return True
        await page.wait_for_timeout(200)
        waited += 200
    return False

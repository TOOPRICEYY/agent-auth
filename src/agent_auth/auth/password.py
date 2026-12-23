"""Type a stored username and password into the page they belong to."""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth import detect, settle
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus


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

        if ctx.named is not None and not ctx.sent:
            named, ctx.named = ctx.named, None  # for the first page only
            entered = await named.fill(ctx.page, login.username, login.password.reveal())
            if entered is None:
                return StepResult(StepStatus.NEEDS_HUMAN, "the boxes that were pointed out are not the same any more, so nothing was entered")
            ctx.sent.update(dict.fromkeys(entered, 1))
            return StepResult(StepStatus.ADVANCED, "submitted credentials")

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
            if await settle.gone(page, detect.PASSWORD, SLOW_SITE_MS / 1000):
                return StepResult(StepStatus.ADVANCED, "waited for the site")
            if any(k in ctx.sent for k in ("otp_tries", "totp_tries", "phone_code_tries")):
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the site took the password, but after the code it went back to its login page. The code was most likely "
                    "wrong or too late. The password was not sent again",
                )
            if await page.locator("input[autocomplete=new-password]:visible").count() or await page.locator(detect.PASSWORD).count() > 1:
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the site took the password and wants the user to choose a new one, which agent-auth does not do. It is not signed in",
                )
            if "asked" in ctx.sent:
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the site took the password, but after a later step it went back to its login page. The sign-in most likely "
                    "ran out on the way, or that answer was turned down. The stored login was taken, and it was not sent again",
                )
            if "unanswered" in ctx.sent:
                return StepResult(
                    StepStatus.NEEDS_HUMAN,
                    "the form did nothing when its button was pressed, so the login was most likely never sent. The page may have "
                    "another button for that: name its boxes and the button that signs in, and ask again",
                )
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
            await settle.type_in(await ctx.held(user_box), login.username)
        if has_pass:
            ctx.policy.check_fill(page_url=page.url, account_origin=ctx.origin)
            await settle.type_in(await ctx.held(pass_box), login.password.reveal())
            # Again, now that typing took a moment: Enter is what sends it.
            ctx.policy.check_fill(page_url=page.url, account_origin=ctx.origin)
            ctx.sent["password"] = 1
            # Returns once the site has reacted, or has had time to. If the
            # same box is still there then, the checks above decide; nothing
            # is retyped.
            if not await settle.submit(page, pass_box, detect.PASSWORD):
                ctx.sent["unanswered"] = 1
        elif has_user:
            ctx.sent["username"] = 1
            # Identifier-first: the password box comes next, on a new page or beside this one.
            await settle.submit(page, user_box, detect.USERNAME)
        else:
            return StepResult(StepStatus.NEEDS_HUMAN, "could not find the login fields")

        return StepResult(StepStatus.ADVANCED, "submitted credentials")


SLOW_SITE_MS = 6000


async def _moved_on(page) -> bool:
    """After a username: True once the password box appears or the name box goes, within a few seconds."""
    waited = 0
    while waited < SLOW_SITE_MS:
        if await page.locator(detect.PASSWORD).count() > 0 or await page.locator(detect.USERNAME).count() == 0:
            return True
        await page.wait_for_timeout(200)
        waited += 200
    return False

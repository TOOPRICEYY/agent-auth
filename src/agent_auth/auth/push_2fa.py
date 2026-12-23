"""The site's own "approve on your phone" prompt (Duo, Google, Microsoft, Okta).

There is nothing for the broker to type: the site has already pushed to the
human's own authenticator app and is waiting. So this waits with it, until the
page moves on or the owner has had long enough.

It comes right after they approved this very sign-in, so they know why their
phone buzzes, and are not asked a second time by us. Not done yet: some sites
show a number to pick or type in that app. The page has it, and the owner's
phone does not show it.
"""

from __future__ import annotations

import time

from agent_auth.approvals.models import Method
from agent_auth.auth import detect
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus

WAIT_S = 120.0
LOOK_MS = 1000


class Push2faMethod:
    method = Method.PUSH_2FA
    challenges = frozenset({Challenge.PUSH_2FA})

    def available(self, ctx: AuthContext) -> bool:
        return True

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        until = time.monotonic() + WAIT_S
        while time.monotonic() < until:
            if await detect.detect(ctx.page) is not Challenge.PUSH_2FA:
                return StepResult(StepStatus.ADVANCED, "the site's own prompt was answered")
            await ctx.page.wait_for_timeout(LOOK_MS)
        return StepResult(
            StepStatus.NEEDS_HUMAN,
            "the site wants the user to approve it in another app on their phone, and that did not happen in time. "
            "If the site shows a number to match, the user has to see its page for that",
        )

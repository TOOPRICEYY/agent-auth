"""The site's own "approve on your phone" prompt (Duo, Google, Microsoft, Okta).

There is nothing for the broker to type: the site has already pushed to the
human's own authenticator app and is waiting. All we can do is tell the human
*why* their phone is buzzing, and wait for the page to move on. That context
matters: an unexplained Duo prompt is exactly what people are trained to deny.

STUB. To implement:
  * Send an informational (not approve/deny) notice through the approval
    channel: "<agent> is signing in to <origin>; approve the <provider> prompt".
  * If the page shows a number-matching code, include it in the notice, since
    the human needs to type it into their authenticator.
  * Poll `detect()` until the challenge changes or a timeout passes.
"""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus


class Push2faMethod:
    method = Method.PUSH_2FA
    challenges = frozenset({Challenge.PUSH_2FA})

    def available(self, ctx: AuthContext) -> bool:
        return True

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        return StepResult(
            StepStatus.NEEDS_HUMAN,
            "the site sent a push prompt to the account owner's phone; waiting for them is not automated yet",
        )

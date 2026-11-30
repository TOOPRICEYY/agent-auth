"""Hand the visible browser window to the human.

The fallback for everything else: CAPTCHAs, unknown challenges, first-time
logins with nothing in the vault, and any site whose policy says "never
automate". This is upstream agent-login's original flow (sign_in, then
complete_sign_in) and it stays the safest one, because the secret goes from the
human's fingers to the site without passing through anything of ours.
"""

from __future__ import annotations

from agent_auth.approvals.models import Method
from agent_auth.auth.base import AuthContext, Challenge, StepResult, StepStatus


class HumanMethod:
    method = Method.HUMAN
    challenges = frozenset({Challenge.CAPTCHA, Challenge.UNKNOWN})

    def available(self, ctx: AuthContext) -> bool:
        return True

    async def perform(self, ctx: AuthContext, challenge: Challenge) -> StepResult:
        why = "a CAPTCHA" if challenge is Challenge.CAPTCHA else "a step that cannot be automated"
        return StepResult(
            StepStatus.NEEDS_HUMAN,
            f"the page is showing {why}. Ask the user to finish in the open window, then call complete_sign_in.",
        )

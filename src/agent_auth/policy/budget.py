"""How often the phone may be rung, across everything, kept on disk.

Each way of asking (a login, a fill, a hand-over, a hand-off) has its own
"one at a time" rule and its own pause after a Deny. None of them counted the
others, an unanswered prompt cost nothing, and a restart forgot all of it. So
something steering the agent could keep the phone buzzing: one site after
another, one kind of request after another, hoping for a tired tap on Approve.

This is one budget for all of them:

  * at most MAX_SHORT prompts in any ten minutes and MAX_LONG in any hour,
    whatever they are for;
  * a prompt nobody answered makes that site wait a moment. It is short,
    because the person may only have missed it; what limits an agent that
    keeps asking is the count above.

It lives in a file so the CLI, the daemon and a restarted daemon share it. In
same-user mode the agent can delete that file, like every other file there.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from agent_auth.files import locked, write_private

SHORT_S, MAX_SHORT = 600, 8
LONG_S, MAX_LONG = 3600, 30
# How long a request waits on the phone for its owner's answer, unless they set
# another: answer_within_s under [prompts]. Everything that waits for the phone
# waits this long and then a little more for what follows (agent_auth/waiting.py).
ANSWER_WITHIN_S, MIN_ANSWER_WITHIN_S, MAX_ANSWER_WITHIN_S = 600, 60, 1800
UNANSWERED_QUIET_S = 30  # unless the owner sets another: unanswered_wait_s under [prompts] in policy.toml


def cut_off(why: str) -> str:
    """The same refusal for a sign-in that was under way: what became of it, and what a new try means."""
    if "agent-auth's own limit" not in why:
        return why
    return (
        f"{why.replace(' Do not retry; tell the user.', '').rstrip('.')}. So the sign-in was cut off there and is not finished. "
        "Tell the user. A new try has to wait that long, and starts from the beginning"
    )


class PromptBudget:
    def __init__(self, path: Path, clock: Callable[[], float] = time.time, quiet_s: Callable[[], int] = lambda: UNANSWERED_QUIET_S,
                 max_short: int = MAX_SHORT, max_long: int = MAX_LONG, quiet_because: str = "nobody answered the last request for this site"):
        self._path = path
        self._max_short, self._max_long, self._quiet_because = max_short, max_long, quiet_because
        self._quiet_s = quiet_s  # asked each time: the owner can change it while the daemon runs
        self._clock = clock

    def _read(self) -> tuple[list[int], dict[str, int]]:
        now = int(self._clock())
        try:
            raw = json.loads(self._path.read_text())
            sent = [int(t) for t in raw.get("sent", []) if now - LONG_S < int(t) <= now + 60]
            quiet = {str(o): int(u) for o, u in raw.get("quiet", {}).items() if int(u) > now}
        except FileNotFoundError:
            return [], {}
        except (OSError, ValueError, TypeError, AttributeError):
            # Unreadable: we cannot tell what was spent, so the hour is treated as spent.
            return [now] * self._max_long, {}
        return sent, quiet

    def refusal(self, origin: str) -> str | None:
        """Why the phone must not be rung for this site now, or None."""
        now = int(self._clock())
        sent, quiet = self._read()
        if quiet.get(origin, 0) > now:
            return f"{self._quiet_because}; it can ask again in {quiet[origin] - now}s"
        recent = [t for t in sent if t > now - SHORT_S]
        if len(recent) >= self._max_short:
            return f"the phone has been asked {len(recent)} times in ten minutes, which is agent-auth's own limit; it can ask again in {SHORT_S - (now - min(recent))}s"
        if len(sent) >= self._max_long:
            return f"the phone has been asked {len(sent)} times in an hour, which is agent-auth's own limit; it can ask again in {LONG_S - (now - min(sent))}s"
        return None

    def spend(self, origin: str) -> str | None:
        """Take one prompt from the budget. Returns the refusal instead if there is none left."""
        with locked(self._path):
            why = self.refusal(origin)
            if why:
                return why
            sent, quiet = self._read()
            sent.append(int(self._clock()))
            write_private(self._path, json.dumps({"sent": sent, "quiet": quiet}))
        return None

    def refund(self) -> None:
        """Give back the latest prompt: it never reached the relay, so no phone rang."""
        with locked(self._path):
            sent, quiet = self._read()
            write_private(self._path, json.dumps({"sent": sent[:-1], "quiet": quiet}))

    def unanswered(self, origin: str) -> None:
        with locked(self._path):
            sent, quiet = self._read()
            quiet[origin] = int(self._clock()) + self._quiet_s()
            write_private(self._path, json.dumps({"sent": sent, "quiet": quiet}))

    def cut_waits(self) -> None:
        """After the wait was made shorter: sites already waiting wait no longer than the new one."""
        with locked(self._path):
            sent, quiet = self._read()
            latest = int(self._clock()) + self._quiet_s()
            write_private(self._path, json.dumps({"sent": sent, "quiet": {o: min(u, latest) for o, u in quiet.items()}}))


def spend_from(budgets: list[PromptBudget], origin: str) -> str | None:
    """Take one prompt from each, or from none. Returns the refusal of the first that has none left."""
    for i, budget in enumerate(budgets):
        if why := budget.spend(origin):
            for spent in budgets[:i]:
                spent.refund()
            return why
    return None

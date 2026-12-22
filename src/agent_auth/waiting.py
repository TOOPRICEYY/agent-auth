"""Waiting for the phone on behalf of an agent, longer than the agent's client may.

A person may take ten minutes to answer. Many MCP clients give up on a tool
after one. So a tool call holds on for a while and then answers "still
waiting"; the agent calls again with the same arguments and is back on the same
request, which nobody is asked about twice. An agent that does not come back,
or cancels its call, ends the request, so that it does not stay on the phone
to be approved for nobody.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Hashable
from dataclasses import dataclass, field

from agent_auth.policy.budget import MAX_ANSWER_WITHIN_S

# No caller of the daemon may give up before the daemon does: the longest the
# owner can let a request wait, up to four times (the login, a code the page
# asks for, "text me instead", the texted code), with the page's steps between.
LONGEST_S = 4 * MAX_ANSWER_WITHIN_S + 800.0

HOLD_S = 50.0  # under the shortest limit in common use, 60 s
# Claude Code lets a silent call to a local server run for 30 minutes, and
# after two carries on with other work meanwhile.
HOLD_FOR = {"claude-code": 25 * 60.0}
AWAY_S = 90.0  # between two calls: time for an agent to think, not to wander off


def hold_for(client: str) -> float:
    return HOLD_FOR.get(client, HOLD_S)


def client_name(session) -> str:
    """What the agent's MCP client calls itself; "" if it does not say."""
    info = getattr(getattr(session, "client_params", None), "client_info", None)
    return str(getattr(info, "name", "") or "")


def still_waiting(tool: str) -> str:
    return (
        "waiting: not finished yet; most likely the user has not answered on their phone. Call "
        f"{tool} again now with the same arguments to keep waiting. That does not ask them twice. "
        f"If you do not within {AWAY_S:.0f} seconds, the request is taken off the phone."
    )


@dataclass
class _Work:
    task: asyncio.Future
    stop: Callable[[], object]
    listeners: int = 0
    lease: asyncio.TimerHandle | None = field(default=None)


class Waits:
    """Work that outlives the calls waiting for it, one piece for each key."""

    def __init__(self):
        self._work: dict[Hashable, _Work] = {}

    async def result(self, key: Hashable, start: Callable[[], Awaitable], hold_s: float, stop: Callable[[], object] | None = None):
        """What `start()` came to, or None if it is still going after `hold_s`.

        `stop` ends the work when nobody waits for it any more; by default it is cancelled.
        """
        work = self._work.get(key)
        if work is None:
            task = asyncio.ensure_future(start())
            work = self._work[key] = _Work(task, stop or task.cancel)
            task.add_done_callback(lambda t: t.cancelled() or t.exception())  # it may end with nobody listening
        if work.lease is not None:
            work.lease.cancel()
            work.lease = None
        work.listeners += 1
        try:
            await asyncio.wait({work.task}, timeout=hold_s)
        except asyncio.CancelledError:
            if work.listeners == 1:
                self._end(key, work)
            raise
        finally:
            work.listeners -= 1
        if work.task.done():
            self._forget(key, work)
            return work.task.result()
        if work.listeners == 0:
            work.lease = asyncio.get_running_loop().call_later(AWAY_S, self._end, key, work)
        return None

    def _forget(self, key: Hashable, work: _Work) -> None:
        if self._work.get(key) is work:
            del self._work[key]

    def _end(self, key: Hashable, work: _Work) -> None:
        self._forget(key, work)
        if not work.task.done():
            work.stop()

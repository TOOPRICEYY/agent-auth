"""A person may take ten minutes to answer: who waits that long and what ends it. The same with a real phone: test_waiting.py.

Apart from that file because a test there keeps a browser open in this thread, in which no `async def test_` can run then.
"""

from __future__ import annotations

import asyncio

from agent_auth import waiting
from agent_auth.approvals.models import AgentInfo, Method
from agent_auth.policy.budget import MAX_ANSWER_WITHIN_S
from agent_auth.waiting import Waits


class Work:
    def __init__(self):
        self.started, self.go, self.ended = 0, asyncio.Event(), []

    async def run(self):
        self.started += 1
        try:
            await self.go.wait()
            return "done"
        except asyncio.CancelledError:
            self.ended.append("cancelled")
            raise


async def test_a_call_that_runs_out_is_picked_up_by_the_next_and_the_work_done_once():
    waits, w = Waits(), Work()
    assert await waits.result("k", w.run, 0.02) is None
    w.go.set()  # answered while nobody is listening
    await asyncio.sleep(0.02)
    assert await waits.result("k", w.run, 1) == "done" and w.started == 1
    assert await waits.result("k", w.run, 1) == "done" and w.started == 2  # told once; the next is a new question


async def test_nobody_coming_back_ends_the_work(monkeypatch):
    monkeypatch.setattr(waiting, "AWAY_S", 0.05)
    waits, w = Waits(), Work()
    for _ in range(4):  # each return counts
        assert await waits.result("k", w.run, 0.03) is None
    assert not w.ended
    await asyncio.sleep(0.1)
    assert w.ended == ["cancelled"] and w.started == 1


async def test_a_cancelled_call_ends_the_work_unless_another_still_waits():
    waits, w = Waits(), Work()
    one, two = (asyncio.create_task(waits.result("k", w.run, 5)) for _ in range(2))
    await asyncio.sleep(0.01)
    one.cancel()
    await asyncio.sleep(0.01)
    assert not w.ended
    two.cancel()
    await asyncio.sleep(0.01)
    assert w.ended == ["cancelled"]


def test_nobody_gives_up_before_the_longest_wait_the_owner_can_set():
    from agent_auth import daemon
    from agent_auth.approvals.agent_fill import WISH_ROOM_S

    # A fill may ask four times: for the login, for a code, whether to have one texted, and for that one.
    assert waiting.LONGEST_S > 4 * (MAX_ANSWER_WITHIN_S + WISH_ROOM_S)
    assert waiting.LONGEST_S > MAX_ANSWER_WITHIN_S + max(WISH_ROOM_S, daemon.asks.SESSION_ROOM_S, daemon.asks.PASSKEY_ROOM_S)
    assert waiting.HOLD_S < 60 and waiting.hold_for("claude-code") < 30 * 60


async def test_a_form_that_stood_open_while_the_phone_was_asked_is_loaded_again(monkeypatch):
    """Sites refuse an old form. The approval still counts: the phone is asked once."""
    from types import SimpleNamespace

    from agent_auth.auth import orchestrator as o
    from agent_auth.auth.base import Challenge, StepResult, StepStatus

    monkeypatch.setattr(o, "STALE_PAGE_S", -1)
    seen = iter([Challenge.PASSWORD, Challenge.PASSWORD, Challenge.NONE])

    async def detect(_page, **_):
        return next(seen)

    monkeypatch.setattr(o, "detect_settled", detect)
    did = []

    class Page:
        url = "https://a.example/login"

        async def reload(self, **_):
            did.append("reload")

    class Password:
        method, challenges = Method.PASSWORD, {Challenge.PASSWORD}
        available = staticmethod(lambda ctx: True)

        async def perform(self, ctx, challenge):
            did.append("password")
            return StepResult(StepStatus.ADVANCED)

    grant = SimpleNamespace(otp=None, keys={}, covers=lambda *a: True)

    class Approvals:
        find_grant = staticmethod(lambda *a: None)

        async def request(self, **_):
            did.append("asked")
            return grant

    vault = SimpleNamespace(key_requests=lambda *a: [], unlock=lambda *a: None)
    from agent_auth.policy.engine import PolicyEngine

    run = o.Orchestrator(vault=vault, policy=PolicyEngine(), approvals=Approvals(), audit=SimpleNamespace(append=lambda *a, **k: None), methods=[Password()])
    out = await run.login(session="s", page=Page(), account=SimpleNamespace(origin="https://a.example", label="work"), agent=AgentInfo(client="t", session="s"))
    assert out.status == "signed_in" and did == ["asked", "reload", "password"]

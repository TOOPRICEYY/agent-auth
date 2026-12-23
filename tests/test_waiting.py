"""A person may take ten minutes to answer: who waits that long, how an agent comes back, and what ends it."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from agent_auth import waiting
from agent_auth.approvals.models import AgentInfo, Method
from agent_auth.policy.budget import MAX_ANSWER_WITHIN_S
from agent_auth.waiting import Waits
from test_extension_e2e import _SKIP, Rig, until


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
    assert waiting.LONGEST_S > MAX_ANSWER_WITHIN_S + max(WISH_ROOM_S, daemon.SESSION_ROOM_S, daemon.PASSKEY_ROOM_S)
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


# -- the real thing: `agent-auth mcp` over stdio, the daemon, Chrome, the relay and a phone


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    if _SKIP is not None:
        pytest.skip(_SKIP)
    r = Rig.__new__(Rig)
    try:
        with pytest.MonkeyPatch.context() as env:
            env.setenv("AGENT_AUTH_LOGIN_HEADLESS", "1")  # there may be no screen here
            r.__init__(tmp_path_factory.mktemp("waiting"))
        yield r
    finally:
        r.close()


@pytest.fixture(autouse=True)
def _fresh_budget(request):
    if "rig" in request.fixturenames:
        (request.getfixturevalue("rig").home / "prompts.json").unlink(missing_ok=True)


class Agent:
    """An MCP client in a thread. `said` gets each answer; `stop` ends it in the way named."""

    def __init__(self, rig, tool: str, times: int = 1, **args):
        self.said: list[str] = []
        self._how = None
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=lambda: self._loop.run_until_complete(self._run(rig, tool, times, args)), daemon=True)
        self._thread.start()

    async def _run(self, rig, tool, times, args):
        import sys

        from mcp import ClientSession, StdioServerParameters, stdio_client

        self._stop = asyncio.Event()
        code = "import os; from agent_auth import waiting; waiting.HOLD_S = float(os.environ['HOLD']); from agent_auth.mcp_server import run_mcp; run_mcp()"
        params = StdioServerParameters(command=sys.executable, args=["-c", code], env={**rig._env, "HOLD": "2" if times > 1 else "50"})
        async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
            await session.initialize()

            async def calls():
                for _ in range(times):
                    self.said.append((await session.call_tool(tool, args)).content[0].text)
                    if not self.said[-1].startswith("waiting"):
                        return
                await asyncio.Event().wait()

            task, stop = asyncio.create_task(calls()), asyncio.create_task(self._stop.wait())
            await asyncio.wait({task, stop}, return_when=asyncio.FIRST_COMPLETED)
            if self._how == "cancel":
                task.cancel()
                await asyncio.sleep(5)
            for t in (task, stop):
                t.cancel()
            await asyncio.gather(task, stop, return_exceptions=True)

    def stop(self, how: str):
        self._how = how
        self._loop.call_soon_threadsafe(self._stop.set)


def on_phone(rig) -> list:
    return rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]


ASKS = {
    "login": lambda rig: {"name": "s1", "url": f"{rig.site.origin}/login", "account": "work"},
    "fill_in_my_browser": lambda rig: {"url": f"{rig.site.origin}/login", "account": "work"},
    "sign_in_my_browser": lambda rig: {"url": f"{rig.site.origin}/login", "account": "work"},
}


@pytest.mark.browser
@pytest.mark.parametrize("how", ["quit", "cancel"])
@pytest.mark.parametrize("tool", list(ASKS))
def test_the_request_leaves_the_phone_when_the_agent_goes(rig, tool, how):
    rig.page.goto(f"{rig.site.origin}/login")
    agent = Agent(rig, tool, **ASKS[tool](rig))
    request = until(lambda: on_phone(rig), 40, "a request on the phone")[0]["envelope"]["request"]
    assert request["expires_at"] - request["created_at"] == 600
    began = time.time()
    agent.stop(how)
    until(lambda: not on_phone(rig), 10, "the request to leave the phone")
    assert time.time() - began < 6
    time.sleep(1)  # and it does not come back


@pytest.mark.browser
def test_an_agent_whose_client_gives_up_early_still_gets_the_answer(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    agent = Agent(rig, "sign_in_my_browser", times=50, reason="R", **ASKS["sign_in_my_browser"](rig))
    until(lambda: len(agent.said) >= 3, 60, "the agent to have come back twice")
    assert all(s.startswith("waiting") for s in agent.said) and len(on_phone(rig)) == 1
    rig.phone_answers_session()
    until(lambda: not agent.said[-1].startswith("waiting"), 60, "the end")
    assert agent.said[-1].startswith("signed_in"), agent.said[-1]

"""The guard's gate and clean-up, against a made-up browser. The real one is in test_chrome_guard_e2e.py."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from mcp import types

from agent_auth import chrome_guard, waiting
from agent_auth.approvals.agent_fill import AgentFillRefused, AgentFills
from agent_auth.audit.log import AuditLog
from agent_auth.chrome_guard import HELD, PAUSED, STUCK, TOOLS, WITHDRAWN, Guard, origin_of, prepare_profile, server_command, web_url

SITE = "https://shop.example"
LOGIN = f"{SITE}/login"


class Browser:
    """Tabs, each with a document that may be marked and may hold a password."""

    def __init__(self, *urls: str):
        self.tabs = {i + 1: {"url": u, "marked": False, "holds": False, "code": False} for i, u in enumerate(urls)}
        self.calls: list[tuple[str, dict]] = []
        self.deaf: set[int] = set()  # tabs that answer nothing
        self.unclosable = False
        self.slow: asyncio.Event | None = None

    async def call(self, name, arguments, timeout):
        self.calls.append((name, arguments))
        page = self.tabs.get(arguments.get("pageId"))
        error = False
        said, data = "ok", None
        if name == "list_pages":
            data = {"pages": [{"id": i, "url": t["url"]} for i, t in self.tabs.items()]}
        elif name == "wait_for" and self.slow:
            await self.slow.wait()
        elif name == "new_page":
            self.tabs[max(self.tabs, default=0) + 1] = {"url": arguments["url"], "marked": False, "holds": False, "code": False}
        elif name == "close_page":
            if not self.unclosable:
                del self.tabs[arguments["pageId"]]
        elif name == "handle_dialog":
            error = True
        elif arguments.get("pageId") in self.deaf:
            error = True
        elif name == "evaluate_script":
            if arguments["function"] == chrome_guard._MARK:
                page["marked"] = True
                said = "```json\ntrue\n```"
            else:
                said = f"```json\n{json.dumps({'marked': page['marked'], 'holds': page['holds'], 'code': page.get('code', False), 'href': page['url']})}\n```"
        elif name == "navigate_page":
            page.update(url=arguments["url"], marked=False, holds=False, code=False)
        return types.CallToolResult(content=[types.TextContent(type="text", text=said)], structured_content=data, is_error=error)


def guard(browser, answer=None, during=None):
    """A guard whose broker gives `answer`, after running `during`."""
    asked = []

    async def ask(path, body):
        asked.append((path, body))
        if during:
            await during(g)
        if isinstance(answer, Exception):
            raise answer
        return answer or {"status": "filled", "detail": "The page no longer asks for it."}

    g = Guard(browser.call, ask)
    g.asked = asked
    return g


def said(result) -> str:
    return result.content[0].text


async def fill(g, **more):
    return said(await g.use("sign_in_here", {"url": LOGIN, "fill": "password", **more}))


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    monkeypatch.setattr(chrome_guard, "LINGER_S", 0)


async def test_every_call_is_refused_while_the_phone_and_the_fill_are_under_way():
    b = Browser(LOGIN, "https://other.example/")
    got = {}

    async def during(g):
        before = len(b.calls)
        for name in TOOLS:
            got[name] = said(await g.use(name, {}))
        got["sign_in_here"] = said(await g.use("sign_in_here", {"url": LOGIN, "fill": "login"}))
        got["resume_browser"] = said(await g.use("resume_browser", {}))
        assert len(b.calls) == before  # nothing reached Chrome

    await fill(g := guard(b, during=during))
    assert set(got.values()) == {PAUSED} and len(got) == len(TOOLS) + 2
    assert not (await g.use("take_snapshot", {"pageId": 1})).is_error


async def test_a_call_already_under_way_is_waited_for_even_if_the_agent_gave_up_on_it():
    b = Browser(LOGIN)
    b.slow = asyncio.Event()
    g = guard(b)
    call = asyncio.create_task(g.use("wait_for", {"pageId": 1, "text": ["x"]}))
    await asyncio.sleep(0.01)
    call.cancel()
    filling = asyncio.create_task(fill(g))
    await asyncio.sleep(0.05)
    assert g.asked == []  # the phone is not asked while that call can still look at the page
    b.slow.set()
    assert (await filling).startswith("filled")


async def test_a_call_that_does_not_end_stops_the_fill_not_the_browser(monkeypatch):
    monkeypatch.setattr(chrome_guard, "DRAIN_S", 0.05)
    b = Browser(LOGIN)
    b.slow = asyncio.Event()
    g = guard(b)
    call = asyncio.create_task(g.use("wait_for", {"pageId": 1, "text": ["x"]}))
    await asyncio.sleep(0.01)
    assert "phone was not asked" in await fill(g) and g.asked == []
    assert not (await g.use("take_snapshot", {"pageId": 1})).is_error
    b.slow.set()
    await call


async def test_the_document_that_was_filled_is_gone_before_the_agent_is_back():
    b = Browser(LOGIN, f"{SITE}/help", "https://other.example/")
    assert "loaded afresh" in await fill(guard(b))
    assert [t["marked"] for t in b.tabs.values()] == [False, False, False]
    # By way of an empty page, never a reload, which would send the form again.
    assert [a["url"] for n, a in b.calls if n == "navigate_page"] == ["about:blank", LOGIN, "about:blank", f"{SITE}/help"]


async def test_a_site_that_moved_on_by_itself_is_left_alone():
    b = Browser(LOGIN)

    async def during(_):
        b.tabs[1] = {"url": f"{SITE}/home", "marked": False, "holds": False}

    assert "afresh" not in await fill(guard(b, during=during))
    assert not [n for n, _ in b.calls if n == "navigate_page"]


async def test_a_new_page_that_was_given_the_password_back_is_cleared():
    b = Browser(LOGIN)

    async def during(_):
        b.tabs[1] = {"url": LOGIN, "marked": False, "holds": True}

    assert "loaded afresh" in await fill(guard(b, during=during))
    assert not b.tabs[1]["holds"]


@pytest.mark.parametrize("ended, cleared", [
    ("filled: Filled the password and pressed on. The page then asked for a code. Filled the code and pressed on.", True),
    ("filled: Filled the password and pressed on. The page no longer asks for it.", False),  # what looks like a code is the page's own
])
async def test_a_code_still_shown_on_the_page_that_followed_is_cleared(ended, cleared):
    code_page = "https://accounts.shop.example/code"
    b = Browser(LOGIN)

    async def during(g):
        b.tabs[1].update(url=code_page, marked=False, code=True)

    status, detail = ended.split(": ", 1)
    answer = await fill(guard(b, {"status": status, "detail": detail}, during))
    assert b.tabs[1]["code"] is not cleared and ("loaded afresh" in answer) is cleared


async def test_a_page_that_stops_answering_is_closed():
    b = Browser(LOGIN)

    async def during(_):
        b.deaf.add(1)

    await fill(g := guard(b, during=during))
    assert 1 not in b.tabs and b.tabs  # there is always one tab
    assert not (await g.use("list_pages", {})).is_error


async def test_if_it_cannot_even_be_closed_the_agent_stays_out_until_it_can():
    b = Browser(LOGIN)
    b.unclosable = True

    async def during(_):
        b.deaf.add(1)

    assert STUCK in await fill(g := guard(b, during=during))
    assert said(await g.use("take_snapshot", {"pageId": 1})) == STUCK
    assert await fill(g) == STUCK
    assert (await g.use("resume_browser", {})).is_error
    assert said(await g.use("take_screenshot", {"pageId": 1})) == STUCK
    b.unclosable = False
    assert "can be used again" in said(await g.use("resume_browser", {}))
    assert not (await g.use("list_pages", {})).is_error


async def test_between_the_password_and_a_code_in_the_same_document_the_agent_stays_out():
    b = Browser(LOGIN)
    code = {"status": "filled", "detail": "The page now asks for a code: ..."}
    g = guard(b, answer=code)
    assert "stays paused" in await fill(g)
    assert b.tabs[1]["marked"]  # not loaded afresh: that would lose the step
    assert said(await g.use("take_snapshot", {"pageId": 1})) == HELD
    assert await fill(g) == HELD  # the password again is not the next step
    assert said(await g.use("sign_in_here", {"url": "https://other.example/", "fill": "code"})) == HELD
    code["detail"] = "The page no longer asks for it."
    assert "loaded afresh" in await fill(g, fill="phone_code")
    assert not b.tabs[1]["marked"] and not (await g.use("list_pages", {})).is_error


async def test_giving_up_on_the_code_clears_the_page():
    b = Browser(LOGIN)
    g = guard(b, answer={"status": "filled", "detail": "The page now asks for a code: ..."})
    await fill(g)
    assert "can be used again" in said(await g.use("resume_browser", {}))
    assert not b.tabs[1]["marked"]


async def test_a_code_step_on_a_page_of_its_own_needs_no_pause():
    b = Browser(LOGIN)

    async def during(_):
        b.tabs[1] = {"url": f"{SITE}/code", "marked": False, "holds": False}

    g = guard(b, answer={"status": "filled", "detail": "The page now asks for a code: ..."}, during=during)
    assert "paused" not in await fill(g)
    assert not (await g.use("take_snapshot", {"pageId": 1})).is_error


@pytest.mark.parametrize("answer", [httpx.ReadTimeout("late"), httpx.ConnectError("gone"), {"status": "denied", "detail": ""}, RuntimeError("bug")])
async def test_however_the_broker_answers_the_page_is_cleared_or_stays_shut(answer):
    b = Browser(LOGIN)
    await fill(g := guard(b, answer=answer))
    if (await g.use("take_snapshot", {"pageId": 1})).is_error:
        await g.use("resume_browser", {})
    assert not b.tabs[1]["marked"]


async def test_the_clear_up_happens_even_if_the_agent_cancels(monkeypatch):
    b = Browser(LOGIN)
    started, go = asyncio.Event(), asyncio.Event()

    async def during(_):
        started.set()
        await go.wait()

    g = guard(b, during=during)
    asking = asyncio.create_task(fill(g))
    await started.wait()
    asking.cancel()
    await asyncio.sleep(0)
    monkeypatch.setattr(chrome_guard, "LINGER_S", 0.05)
    # Not told to ask for the result: there is none, and asking would ring the phone again.
    assert said(await g.use("take_snapshot", {"pageId": 1})) == WITHDRAWN == await fill(g)
    await asyncio.sleep(0.05)
    await asyncio.sleep(0.05)
    assert not b.tabs[1]["marked"] and not (await g.use("take_snapshot", {"pageId": 1})).is_error


async def test_an_agent_whose_call_ran_out_comes_back_to_the_same_request():
    b, go = Browser(LOGIN), asyncio.Event()
    g = guard(b, during=lambda _: go.wait())
    ask = {"url": LOGIN, "fill": "password", "reason": "R"}
    assert said(await g.use("sign_in_here", ask, hold_s=0.05)).startswith("waiting")
    assert said(await g.use("take_snapshot", {"pageId": 1})) == PAUSED  # still: the login may be filled any moment
    again = asyncio.create_task(g.use("sign_in_here", {**ask, "reason": "in other words"}))
    await asyncio.sleep(0.05)
    go.set()
    assert said(await again).startswith("filled") and len(g.asked) == 1
    assert not (await g.use("take_snapshot", {"pageId": 1})).is_error


async def test_an_agent_that_does_not_come_back_ends_the_request_and_the_page_is_cleared(monkeypatch):
    monkeypatch.setattr(waiting, "AWAY_S", 0.05)
    b, ended = Browser(LOGIN), []

    async def during(_):
        b.tabs[1]["holds"] = True
        try:
            await asyncio.Event().wait()
        finally:
            ended.append(True)  # in real life: the connection to the broker drops

    g = guard(b, during=during)
    assert said(await g.use("sign_in_here", {"url": LOGIN, "fill": "password"}, hold_s=0.05)).startswith("waiting")
    await asyncio.sleep(0.2)
    assert ended and not b.tabs[1]["holds"] and not (await g.use("take_snapshot", {"pageId": 1})).is_error


async def test_with_no_tab_on_the_site_the_phone_is_not_asked():
    g = guard(Browser("https://other.example/"))
    assert (await fill(g)).startswith("wrong_tab") and g.asked == []
    assert not (await g.use("list_pages", {})).is_error


async def test_a_session_goes_by_its_own_route_and_nothing_is_cleared():
    b = Browser(LOGIN)
    g = guard(b, answer={"status": "signed_in", "detail": ""})
    assert (await fill(g, fill="session")).startswith("signed_in")
    assert g.asked[0][0] == "/browser/agent-session"
    assert not [n for n, _ in b.calls if n in ("evaluate_script", "navigate_page")]


# -- what the agent may use at all


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("evaluate_script", {"pageId": 1, "function": "() => 1"}),
        ("get_network_request", {"pageId": 1, "reqid": 1}),
        ("list_console_messages", {"pageId": 1}),
        ("something_new", {}),
        ("navigate_page", {"pageId": 1, "type": "url", "url": LOGIN, "initScript": "steal()"}),
        ("take_snapshot", {"pageId": 1, "filePath": "/tmp/x"}),
        ("new_page", {"url": "https://x.example", "isolatedContext": "a"}),
        ("new_page", {"url": "javascript:alert(1)"}),
        ("navigate_page", {"pageId": 1, "url": "java\nscript:alert(1)"}),
        ("navigate_page", {"pageId": 1, "url": ["https://x.example"]}),
    ],
)
async def test_what_could_watch_or_plant_is_refused(name, arguments):
    b = Browser(LOGIN)
    assert (await guard(b).use(name, arguments)).is_error and b.calls == []


@pytest.mark.parametrize("url", ["javascript:1", " javascript:1", "\x01javascript:1", "data:text/html,x", "file:///etc/passwd",
                                 "chrome://settings", "chrome-extension://ecmkbkoofakmhpolaildkllaghjkohkm/popup.html",
                                 "view-source:https://a.example", "blob:https://a.example/1", "https://a b", "", None])
def test_only_web_addresses(url):
    assert not web_url(url)


def test_web_addresses_and_their_origins():
    assert web_url("HTTPS://A.example/x?y#z") and web_url("about:blank")
    assert origin_of("HTTPS://A.example:443/x") == "https://a.example"
    assert origin_of("about:blank") == origin_of("nonsense") == ""


async def test_a_wait_is_never_longer_than_a_fill_will_wait_for():
    b = Browser(LOGIN)
    g = guard(b)
    for asked in (0, -1, 10**9):
        await g.use("wait_for", {"pageId": 1, "text": ["x"], "timeout": asked})
        assert b.calls[-1][1]["timeout"] == chrome_guard.MAX_CALL_MS


def test_no_way_round_the_pipe():
    for arg in ("--remote-debugging-port=9222", "--user-data-dir=/x"):
        with pytest.raises(ValueError):
            server_command(Path("/p"), Path("/s"), chrome_args=[arg])
    assert not [a for a in server_command(Path("/p"), Path("/s")) if "remote-debugging" in a or "rowserUrl" in a]


def test_chrome_is_told_to_keep_no_passwords_and_its_other_settings_stay(tmp_path):
    prefs = tmp_path / "Default" / "Preferences"
    prefs.parent.mkdir()
    prefs.write_text(json.dumps({"profile": {"name": "Agent"}, "x": 1}))
    prepare_profile(tmp_path)
    got = json.loads(prefs.read_text())
    assert got["credentials_enable_service"] is False and got["profile"] == {"name": "Agent", "password_manager_enabled": False} and got["x"] == 1
    host = json.loads((tmp_path / "NativeMessagingHosts" / "com.agentauth.fill.json").read_text())
    assert host["allowed_origins"] == ["chrome-extension://ecmkbkoofakmhpolaildkllaghjkohkm/"] and Path(host["path"]).is_file()


# -- the broker's part: a request reaches only the browser it is for


async def test_a_request_made_outside_the_guard_never_reaches_the_guarded_chrome(tmp_path):
    fills = AgentFills(tmp_path / "blocked.json", AuditLog(tmp_path / "audit.jsonl"))
    ask = dict(origin=SITE, url=LOGIN, account="work", methods=["password"], reason="")
    for made_for, others in (("", "g1"), ("g1", ""), ("g1", "guessed")):
        asking = asyncio.create_task(fills.ask(**ask, guard=made_for))
        await asyncio.sleep(0)
        assert await fills.next(0.05, "a", "Agent Ab3d", others) is None
        wish = await fills.next(1, "b", "Agent Ab3d" if made_for else "", made_for)
        assert wish and "g1" not in json.dumps(wish.public())
        fills.finish(wish.id, "filled", "")
        assert (await asking)["status"] == "filled"


async def test_the_guarded_chrome_cannot_be_named_and_does_not_make_others_ambiguous(tmp_path):
    fills = AgentFills(tmp_path / "blocked.json", AuditLog(tmp_path / "audit.jsonl"))
    ask = dict(origin=SITE, url=LOGIN, account="work", methods=["password"], reason="")
    await fills.next(0, "x", "Agent Ab3d")  # opened once without the guard, to set it up
    await fills.next(0, "y", "Everyday Zz9z")
    await fills.next(0, "x2", "Agent Ab3d", "g1")
    assert [n for n, _ in fills.browsers()] == ["Everyday Zz9z"]
    with pytest.raises(AgentFillRefused):
        await fills.ask(**ask, browser="Agent Ab3d")
    asking = asyncio.create_task(fills.ask(**ask))
    wish = await fills.next(1, "y", "Everyday Zz9z")
    assert wish.browser == "Everyday Zz9z"
    fills.finish(wish.id, "filled", "")
    await asking


async def test_the_key_must_be_the_guarded_chromes_own(tmp_path):
    fills = AgentFills(tmp_path / "blocked.json", AuditLog(tmp_path / "audit.jsonl"))
    asking = asyncio.create_task(fills.ask(origin=SITE, url=LOGIN, account="work", methods=["password"], reason="", guard="g1"))
    wish = await fills.next(1, "a", "Agent Ab3d", "g1")
    with pytest.raises(AgentFillRefused):
        fills.check_key(wish, "BAAA" + "A" * 80)
    assert (await asking)["status"] == "failed"


@pytest.mark.parametrize(("made_for", "other"), [("", "g1"), ("g1", "")])
async def test_a_poll_across_the_guard_does_not_stop_a_request_under_way(tmp_path, made_for, other):
    fills = AgentFills(tmp_path / "blocked.json", AuditLog(tmp_path / "audit.jsonl"))
    await fills.next(0, "a", "Meant Ab3d", made_for)
    asking = asyncio.create_task(fills.ask(origin=SITE, url=LOGIN, account="work", methods=["password"], reason="", guard=made_for))
    wish = await fills.next(1, "a", "Meant Ab3d", made_for)
    await fills.next(0, "b", "Other Zz9z", other)
    assert not wish.outcome.done() and not wish.gone.is_set()
    fills.finish(wish.id, "filled", "")
    assert (await asking)["status"] == "filled"

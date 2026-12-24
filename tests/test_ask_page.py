"""agent-auth's own sign-in page: what the broker serves, lists and lets be asked. The buttons are in test_extension_ask_page.py."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest

import agent_auth
from agent_auth import PORT
from agent_auth.approvals import ask_page, handover
from agent_auth.approvals.agent_fill import AgentFills
from agent_auth.approvals.channels.base import ChannelUnavailable
from agent_auth.approvals.links import Links
from agent_auth.approvals.models import Verdict
from agent_auth.approvals.service import ApprovalService
from agent_auth.approvals.turned_away import TurnedAway
from agent_auth.policy.budget import PromptBudget, spend_from
from agent_auth.policy.engine import PolicyEngine
from conftest import both_roles, phone_decide_session
from test_browser_fill import ANYONE, BROKER_KEY, ORIGIN, Channel, _policy, extension, vault  # noqa: F401
from test_extension_passkey import CHALLENGE, RP_ID, make_passkey

NAME = "Chrome test"


@pytest.fixture
async def rig(tmp_path, monkeypatch, devices, audit, phone, vault, extension):  # noqa: F811
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    r = SimpleNamespace(verdict=Verdict.APPROVE, now=1_000_000.0)
    r.sessions = Channel(lambda signed: phone_decide_session(phone, signed, extension.pin, r.verdict))
    r.logins = Channel(lambda signed: phone.decide(signed, r.verdict))
    wishes = AgentFills(tmp_path / "agent-fill-blocked.json", audit)
    # Every Chrome known is this one: names are test_extension_two_chromes.py's business.
    monkeypatch.setattr(wishes, "_for", lambda asked: asked or "")
    monkeypatch.setattr(wishes, "check_key", lambda wish, key: None)
    monkeypatch.setattr(daemon.handing_over, "_look_at_sign_in", lambda *a: asyncio.sleep(0, daemon.handing_over._Look()))
    monkeypatch.setattr(daemon.browsing, "_ctx_for", lambda *a, **k: asyncio.sleep(0))
    budget = PromptBudget(
        tmp_path / "page.json", lambda: r.now, quiet_s=lambda: ask_page.DENY_QUIET_S, max_short=ask_page.MAX_SHORT,
        max_long=ask_page.MAX_LONG, quiet_because="the last request for this site from this page was denied",
    )

    def load(text=""):
        r.broker = SimpleNamespace(
            policy=PolicyEngine.load(_policy(tmp_path, text)), vault=vault, audit=audit, devices=devices, defaults=None,
            agent_fills=wishes, links=Links(tmp_path / "links.json", audit), page_budget=budget,
            turned_away=TurnedAway(tmp_path / "turned-away.json"),
            approvals=ApprovalService(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[r.logins], audit=audit),
            handovers=handover.Handovers(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[r.sessions],
                                         audit=audit, may_approve=ANYONE, on_never=wishes.block),
        )

    r.load, r.vault = load, vault
    load()
    monkeypatch.setattr(daemon.core, "_broker", lambda: r.broker)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=daemon.app), base_url=f"http://127.0.0.1:{PORT}",
                                 auth=both_roles()) as client:
        r.http = client

        async def sites(*urls, **kw):
            return (await client.post("/browser/page/sites", json={"urls": list(urls), **kw})).json()

        async def ask(**kw):
            body = {"url": f"{ORIGIN}/signin", "account": "work", "browser": NAME, "how": "session", "reason": "R", **kw}
            return (await client.post("/browser/page/ask", json=body)).json()

        async def ask_and_collect(**kw):
            """A press, and what the extension then does with the request it finds waiting."""
            asking = asyncio.create_task(ask(**kw))
            wish = (await client.get("/browser/agent-fill/next", params={"wait": 2, "name": NAME})).json()["wish"]
            if wish and wish["kind"] == "session":
                await client.post("/browser/session", json={"url": ORIGIN + "/", "browser": extension.ask().model_dump(), "agent_request": wish["id"]})
            elif wish:
                await client.post("/browser/passkey", json={"url": ORIGIN + "/", "agent_request": wish["id"], "challenge": CHALLENGE, "rp_id": RP_ID})
                await client.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "filled", "detail": "Done."})
            return await asking

        r.sites, r.ask, r.ask_and_collect = sites, ask, ask_and_collect
        yield r


async def test_the_page_is_the_same_for_everyone_says_nothing_and_cannot_be_framed(rig):
    async with httpx.AsyncClient(transport=rig.http._transport, base_url=f"http://127.0.0.1:{PORT}") as anyone:
        page = await anyone.get(ask_page.PATH, params={"origin": ORIGIN, "account": "work", "how": "session"})
        assert page.status_code == 200 and page.text == ask_page.HTML and "<script" not in page.text
        policy = page.headers["content-security-policy"]
        assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy and page.headers["x-frame-options"] == "DENY"
        assert "access-control-allow-origin" not in page.headers
        # Only that, and only under this computer's own name (DNS rebinding).
        assert (await anyone.get(ask_page.PATH, headers={"Host": f"evil.example:{PORT}"})).status_code == 401
        assert (await anyone.post(ask_page.PATH)).status_code == 401
        for path in ("/browser/page/sites", "/browser/page/ask"):
            assert (await anyone.post(path, json={})).status_code == 401
            # The agent's token does not open them either: a request from here says it came from a press in that Chrome.
            assert (await anyone.post(path, json={}, headers=agent_auth.auth_headers())).status_code == 401
    assert rig.sessions.delivered == []


async def test_only_open_sites_with_a_login_that_needs_no_typing_are_listed(rig):
    listed = await rig.sites(ORIGIN + "/signin", ORIGIN + "/other", "https://unknown.example/", "http://plain.example/", "about:blank")
    [site] = listed["sites"]
    assert site["origin"] == ORIGIN and {"label": "work", "how": ["session", "step"]} in site["accounts"]
    assert (await rig.sites())["sites"] == []
    rig.vault.save_passkey(ORIGIN, "work", make_passkey()[0])
    assert {"label": "work", "how": ["session", "passkey", "step"]} in (await rig.sites(ORIGIN))["sites"][0]["accounts"]


@pytest.mark.parametrize("rule, how", [
    ("agent_session = false", ["passkey", "step"]), ("agent_fill = false", ["session"]),
    ("agent_session = false\nagent_fill = false", None), ("fill_in_browser = false", None), ("blocked = true", None),
])
async def test_the_owners_rules_for_the_agent_hold_here_too(rig, rule, how):
    rig.vault.save_passkey(ORIGIN, "work", make_passkey()[0])
    rig.load(f'[site."{ORIGIN}"]\n{rule}\n')
    sites = (await rig.sites(ORIGIN))["sites"]
    assert [a["how"] for s in sites for a in s["accounts"] if a["label"] == "work"] == ([how] if how else [])
    for way in {"session", "passkey", "step"} - set(how or []):
        assert (await rig.ask(how=way)).get("status") != "signed_in"
    assert rig.sessions.delivered == [] and rig.logins.delivered == []


async def test_a_password_can_not_be_asked_for(rig):
    for how in ("fill", "password", "login", "code", "phone_code", ""):
        assert (await rig.ask(how=how))["status"] == "refused"
    assert (await rig.ask(account="nobody"))["status"] == "refused"


async def test_a_guarded_chrome_has_no_such_page(rig):
    assert (await rig.sites(ORIGIN, guard="g"))["status"] == "refused"
    assert (await rig.ask(guard="g"))["status"] == "refused"


async def test_the_phone_is_told_where_it_came_from(rig):
    await rig.ask_and_collect()
    [signed] = rig.sessions.delivered
    assert (signed.request.asked_on, signed.request.asked_by, signed.request.reason) == ("page", "agent", "[page /signin] R")
    rig.vault.save_passkey(ORIGIN, "work", make_passkey()[0])
    await rig.ask_and_collect(how="passkey")
    [signed] = rig.logins.delivered
    assert signed.request.reason.startswith("[page /signin] Asked from the agent-auth page")


async def test_the_agents_own_tool_cannot_claim_to_be_the_page(rig):
    asking = asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": ORIGIN, "account": "work", "asked_on": "page"}))
    await rig.http.get("/browser/agent-fill/next", params={"wait": 2, "name": NAME})
    assert rig.broker.agent_fills._wish.asked_on == ""
    asking.cancel()


async def test_three_in_ten_minutes_and_then_no_more(rig):
    for _ in range(ask_page.MAX_SHORT):
        await rig.ask_and_collect()
    assert len(rig.sessions.delivered) == ask_page.MAX_SHORT
    over = await rig.ask()
    assert over["status"] == "unavailable" and "3 times in ten minutes" in over["detail"]
    rig.now += 601
    await rig.ask_and_collect()
    assert len(rig.sessions.delivered) == ask_page.MAX_SHORT + 1


@pytest.mark.parametrize("how, rang, left", [("session", False, 3), ("passkey", False, 3), ("session", True, 0), ("passkey", True, 0)])
async def test_a_request_that_never_reached_the_phone_is_not_counted(rig, how, rang, left):
    rig.vault.save_passkey(ORIGIN, "work", make_passkey()[0])
    channel = rig.sessions if how == "session" else rig.logins
    delivers = channel.deliver

    async def relay_is_down(signed):
        raise ChannelUnavailable("the relay is down", may_have_rung=rang)

    channel.deliver = relay_is_down
    for _ in range(ask_page.MAX_SHORT):
        assert (await rig.ask_and_collect(how=how))["status"] == "unavailable"
    channel.deliver = delivers
    assert (rig.broker.page_budget.refusal(ORIGIN) is None) == bool(left)
    if left:
        await rig.ask_and_collect(how=how)
        assert len(channel.delivered) == 1


def test_a_prompt_comes_from_both_limits_or_neither(tmp_path):
    page, shared = PromptBudget(tmp_path / "page", max_short=2), PromptBudget(tmp_path / "shared", max_short=1)
    assert spend_from([page, shared], ORIGIN) is None
    assert "1 times" in spend_from([page, shared], ORIGIN)
    assert page.refusal(ORIGIN) is None, "the refused one was given back"


async def test_after_a_deny_the_site_is_quiet_for_ten_minutes(rig):
    rig.verdict = Verdict.DENY
    assert (await rig.ask_and_collect())["status"] == "denied"
    rig.now += 599
    again = await rig.ask()
    assert again["status"] == "unavailable" and "was denied" in again["detail"]
    assert len(rig.sessions.delivered) == 1


def test_no_advice_to_use_tools_the_reader_does_not_have():
    said = "The site did not accept the handed-over session. Some sites do that. Use fill_in_my_browser instead."
    assert ask_page.for_the_page(said) == "The site did not accept the handed-over session. Some sites do that."

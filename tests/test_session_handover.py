"""Signing the person's own Chrome in by handing over a session: what the broker checks, and what crosses."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

import agent_auth
from agent_auth import PORT, sealed
from agent_auth.approvals import handover, signing, turned_away
from agent_auth.approvals.agent_fill import AgentFills
from agent_auth.approvals.fill import FillDenied, FillRejected, FillUnavailable
from agent_auth.approvals.links import Links
from agent_auth.approvals.models import Method, SignedSessionDecision, Verdict
from agent_auth.approvals.turned_away import TurnedAway
from agent_auth.policy.engine import PolicyEngine
from conftest import both_roles, phone_decide_session
from test_browser_fill import ANYONE, BROKER_KEY, ORIGIN, Channel, Extension, _policy, extension, vault  # noqa: F401

METHODS = [Method.PASSWORD, Method.TOTP]


def ask(vault, extension, **kw) -> handover.Pending:
    return handover.build_request(
        broker_id="brk_test", key=BROKER_KEY, origin=ORIGIN, account="work", methods=METHODS,
        browser=extension.ask(), keys=vault.key_requests(ORIGIN, "work", METHODS), reason="Reading invoices.", **kw,
    )


def test_an_approval_releases_the_keys_to_the_broker_and_vouches_for_the_extension(vault, extension, phone, devices):
    pending = ask(vault, extension)
    request = pending.signed.request
    assert (request.kind, request.asked_by, request.reason) == ("browser_session", "agent", "Reading invoices.")
    answer = phone_decide_session(phone, pending.signed, extension.pin)
    grant = handover.accept(pending, answer, devices, ANYONE)
    # The broker can now unlock the login for its own browser, and only for this site and account.
    assert (grant.origin, grant.account, grant.methods) == (ORIGIN, "work", METHODS)
    opened = vault.unlock(ORIGIN, "work", METHODS, grant.keys)
    assert opened  # what the orchestrator types into the broker's own browser
    # Nothing in the answer opens with the extension's key: no secret is on its way to Chrome.
    for k in answer.decision.keys:
        with pytest.raises(sealed.OpenError):
            sealed.open_box(extension.key, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.reply_key_info(request.id, k.item))


def test_what_the_broker_refuses(vault, extension, phone, devices):
    pending = ask(vault, extension)
    good = phone_decide_session(phone, pending.signed, extension.pin)
    with pytest.raises(FillDenied):
        handover.accept(pending, phone_decide_session(phone, pending.signed, extension.pin, Verdict.DENY), devices, ANYONE)
    flipped = good.decision.model_copy(update={"request_hash": "x"})
    with pytest.raises(FillRejected, match="signature"):
        handover.accept(pending, SignedSessionDecision(decision=flipped, sig=good.sig), devices, ANYONE)
    resigned = SignedSessionDecision(decision=flipped, sig=signing.sign(phone.key, flipped.model_dump(mode="json")))
    with pytest.raises(FillRejected, match="contents"):
        handover.accept(pending, resigned, devices, ANYONE)
    bare = good.decision.model_copy(update={"browser_mac": ""})
    with pytest.raises(FillRejected, match="proof"):
        handover.accept(pending, SignedSessionDecision(decision=bare, sig=signing.sign(phone.key, bare.model_dump(mode="json"))), devices, ANYONE)
    with pytest.raises(FillRejected, match="expired"):
        handover.accept(pending, good, devices, ANYONE, now=pending.signed.request.expires_at)
    with pytest.raises(FillRejected, match="approver"):
        handover.accept(pending, good, devices, lambda d, o: False)
    # An answer for another request, even one from the same phone for the same site, does not count.
    other = ask(vault, extension)
    with pytest.raises(FillRejected, match="different request"):
        handover.accept(other, good, devices, ANYONE)


def test_the_session_is_sealed_to_the_extension_from_the_requests_own_sender_key(vault, extension):
    pending = ask(vault, extension)
    request = pending.signed.request
    cookies = handover.pick_cookies([
        {"name": "sid", "value": "abc", "domain": "example.com", "path": "/", "expires": -1, "httpOnly": True,
         "secure": True, "sameSite": "Lax", "size": 9},
        {"name": "third", "value": "x", "domain": "example.com", "path": "/", "partitionKey": "https://other.example"},
        {"name": "", "value": "nameless"},
    ])
    assert cookies == [{"name": "sid", "value": "abc", "domain": "example.com", "path": "/", "expires": -1,
                        "httpOnly": True, "secure": True, "sameSite": "Lax"}]
    box = handover.seal_session(pending, cookies, ORIGIN + "/home")
    assert box.epk == request.sender_key  # what the extension checks, under the phone's MAC
    body = json.loads(sealed.open_box(extension.key, box, sealed.session_info(request.id, ORIGIN)))
    assert body == {"v": 1, "origin": ORIGIN, "landed": ORIGIN + "/home", "cookies": cookies}
    with pytest.raises(sealed.OpenError):  # bound to this request and site
        sealed.open_box(extension.key, box, sealed.session_info(request.id, "https://bank.example"))
    with pytest.raises(sealed.OpenError):
        sealed.open_box(BROKER_KEY, box, sealed.session_info(request.id, ORIGIN))
    # The sender key is spent: one session per approval.
    with pytest.raises(FillRejected, match="already"):
        handover.seal_session(pending, cookies)
    with pytest.raises(FillRejected, match="too large"):
        handover.seal_session(ask(vault, extension), [{"name": f"c{i}", "value": "v"} for i in range(handover.MAX_COOKIES + 1)])


async def test_one_at_a_time_quiet_after_a_deny_and_never_closes_the_site(devices, audit, phone, vault, extension):
    closed, said = [], {}
    channel = Channel(lambda signed: phone_decide_session(phone, signed, extension.pin, **said))
    now = [1_800_000_000.0]
    desk = handover.Handovers(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[channel], audit=audit,
                              may_approve=ANYONE, clock=lambda: now[0], on_never=closed.append)
    args = dict(origin=ORIGIN, account="work", methods=METHODS, keys=vault.key_requests(ORIGIN, "work", METHODS))

    channel.release.clear()
    first = asyncio.create_task(desk.approve(browser=extension.ask("1111"), **args))
    await asyncio.sleep(0.01)
    with pytest.raises(FillUnavailable, match="another sign-in"):
        await desk.approve(browser=extension.ask("2222"), **args)
    assert [s.request.browser.code for s in channel.delivered] == ["1111"]
    channel.release.set()
    pending, decision, grant = await asyncio.wait_for(first, 5)
    assert decision.verdict is Verdict.APPROVE and set(grant.keys) and pending.signed.request.browser.code == "1111"

    said.update(verdict=Verdict.DENY, never=True)
    with pytest.raises(FillDenied):
        await desk.approve(browser=extension.ask(), **args)
    assert closed == [ORIGIN]
    with pytest.raises(FillDenied, match="ask again"):
        await desk.approve(browser=extension.ask(), **args)
    for methods in ([Method.OTP], [Method.SESSION], []):
        with pytest.raises(FillRejected):
            await desk.approve(browser=extension.ask(), **{**args, "methods": methods})
    events = [e["event"] for e in audit.tail(50)]
    assert "handover.requested" in events and "handover.denied" in events


async def test_a_lockout_stops_a_hand_over_even_one_already_on_the_phone(devices, audit, phone, vault, extension):
    locked = [False]
    channel = Channel(lambda signed: phone_decide_session(phone, signed, extension.pin))
    desk = handover.Handovers(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[channel], audit=audit,
                              may_approve=ANYONE, locked=lambda: locked[0])
    args = dict(origin=ORIGIN, account="work", methods=METHODS, keys=vault.key_requests(ORIGIN, "work", METHODS))

    channel.release.clear()
    waiting = asyncio.create_task(desk.approve(browser=extension.ask(), **args))
    await asyncio.sleep(0.01)
    locked[0] = True
    channel.release.set()
    with pytest.raises(FillDenied, match="locked"):
        await asyncio.wait_for(waiting, 5)  # nothing is signed in with the keys the phone released
    with pytest.raises(FillDenied, match="locked"):
        await desk.approve(browser=extension.ask(), **args)
    assert len(channel.delivered) == 1
    assert "handover.locked_out" in [e["event"] for e in audit.tail(10)]


# -- the daemon's two endpoints ---------------------------------------------------------------


@pytest.fixture
async def rig(tmp_path, monkeypatch, devices, audit, phone, vault, extension):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon
    from agent_auth.approvals import agent_fill

    monkeypatch.setattr(agent_fill, "COLLECT_S", 0.6)
    r = SimpleNamespace()
    r.channel = Channel(lambda signed: phone_decide_session(phone, signed, extension.pin))
    wishes = AgentFills(tmp_path / "agent-fill-blocked.json", audit)

    def load(text=f'[site."{ORIGIN}"]\nfill_in_browser = true\n'):
        r.broker = SimpleNamespace(
            policy=PolicyEngine.load(_policy(tmp_path, text)), vault=vault, audit=audit, devices=devices,
            agent_fills=wishes, links=Links(tmp_path / "links.json", audit), turned_away=TurnedAway(tmp_path / "turned-away.json"),
            handovers=handover.Handovers(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[r.channel],
                                         audit=audit, may_approve=ANYONE, on_never=wishes.block),
        )

    r.load = load
    load()
    monkeypatch.setattr(daemon.core, "_broker", lambda: r.broker)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=daemon.app), base_url=f"http://127.0.0.1:{PORT}",
                                 auth=both_roles()) as client:
        r.http = client
        yield r


async def test_where_the_owner_said_no_the_phone_never_rings(rig):
    ask_ = lambda **b: rig.http.post("/browser/agent-session", json={"url": f"{ORIGIN}/account", **b})  # noqa: E731
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\nagent_session = false\n')
    off = (await ask_()).json()
    assert off["status"] == "off" and "agent_session = false" in off["detail"]
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = false\n')
    assert (await ask_()).json()["status"] == "off"
    rig.load()
    assert (await ask_(account="nobody")).json()["status"] == "refused"
    assert (await ask_(url="http://example.com/")).status_code == 400
    # With nobody listening in Chrome, the agent hears that quickly.
    assert (await ask_()).json()["status"] == "unavailable"
    assert rig.channel.delivered == []


async def test_a_hand_over_names_the_waiting_request_and_its_site_or_nothing_happens(rig, extension):
    asking = asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": f"{ORIGIN}/account", "reason": "R"}))
    wish = (await rig.http.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]
    assert wish["kind"] == "session" and wish["methods"] == ["password", "totp"]
    body = {"url": f"{ORIGIN}/account", "browser": extension.ask().model_dump(), "agent_request": wish["id"]}
    # A fill cannot be claimed against a hand-over's request, nor a hand-over for another site.
    fill = {"url": f"{ORIGIN}/", "account": "work", "methods": wish["methods"], "browser": body["browser"], "agent_request": wish["id"]}
    assert (await rig.http.post("/browser/fill", json=fill)).json()["status"] == "refused"
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\n[site."https://bank.example"]\nfill_in_browser = true\n')
    assert (await rig.http.post("/browser/session", json={**body, "url": "https://bank.example/"})).json()["status"] == "refused"
    assert rig.channel.delivered == []
    asking.cancel()


@pytest.mark.parametrize("slow", [False, True])
@pytest.mark.parametrize("verdict", [Verdict.APPROVE, Verdict.DENY])
async def test_the_page_is_looked_at_before_the_phone_rings_unless_the_browser_is_slow_to_start(
    rig, extension, phone, monkeypatch, tmp_path, verdict, slow
):
    """The first start after an install can take most of a minute. That is time the person spends answering anyway."""
    from agent_auth import daemon

    started = asyncio.Event()
    rig.channel._answer = lambda signed: phone_decide_session(phone, signed, extension.pin, verdict=verdict)
    rig.channel.release.clear()

    async def ctx_for(name, *, headless):
        daemon.browsing._profile(name).mkdir(parents=True)
        if slow:
            await started.wait()
        return SimpleNamespace(pages=["page"])

    async def goto(page, url):
        raise HTTPException(502, "far enough")

    monkeypatch.setattr(daemon.handing_over, "LOOK_FIRST_S", 0.2)
    monkeypatch.setattr(daemon.browsing, "_ctx_for", ctx_for)
    monkeypatch.setattr(daemon.browsing, "_goto", goto)
    monkeypatch.setattr(daemon.browsing, "ensure_home", lambda: tmp_path / "home")
    asking = asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": f"{ORIGIN}/account", "reason": "R"}))
    wish = (await rig.http.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]
    body = {"url": f"{ORIGIN}/account", "browser": extension.ask().model_dump(), "agent_request": wish["id"]}
    collecting = asyncio.create_task(rig.http.post("/browser/session", json=body))
    if slow:
        while not rig.channel.delivered:
            await asyncio.sleep(0.01)
        rig.channel.release.set()
        if verdict is Verdict.DENY:
            assert (await collecting).json()["status"] == "denied"  # nobody waits for a browser after a no
        started.set()
        if verdict is Verdict.APPROVE:
            assert "far enough" in (await collecting).json()["detail"]
    else:
        said = (await collecting).json()
        assert said["status"] == "failed" and "far enough" in said["detail"] and "phone was not asked" in said["detail"]
        assert rig.channel.delivered == []
    await asking
    await asyncio.gather(*daemon.handing_over._tidying)
    assert list((tmp_path / "home" / "profiles").iterdir()) == []  # thrown away either way


def test_a_site_that_did_not_take_a_sign_in_is_remembered_for_a_while(tmp_path):
    now = [1000.0]
    sites = TurnedAway(tmp_path / "turned-away.json", clock=lambda: now[0])
    sites.note("https://sure.example", sure=True)
    sites.note("https://unsure.example", sure=False)
    assert "https://sure.example" in sites and "https://unsure.example" in sites and ORIGIN not in sites
    now[0] += turned_away.UNSURE_S
    assert "https://sure.example" in sites and "https://unsure.example" not in sites
    # Noted again on the way it takes because of the note: that must not put off the day it is tried again.
    sites.note("https://sure.example", sure=True)
    now[0] = 1000.0 + turned_away.SURE_S
    assert "https://sure.example" not in sites
    sites.note(ORIGIN, sure=True)
    sites.forget(ORIGIN)
    assert ORIGIN not in sites
    (tmp_path / "turned-away.json").write_text("not json")
    assert ORIGIN not in sites


async def once(rig, extension, **more):
    asking = asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": f"{ORIGIN}/account", "reason": "R"}))
    wish = (await rig.http.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]
    body = {"url": f"{ORIGIN}/account", "browser": extension.ask().model_dump(), "agent_request": wish["id"], **more}
    return asking, wish, (await rig.http.post("/browser/session", json=body)).json()


async def end(rig, asking, wish, status):
    await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": status, "detail": "x"})
    await asking


WINDOW = {"private_window": True, "window_open": True}


async def test_a_site_known_not_to_take_it_goes_on_at_once_without_the_phone(rig, extension, monkeypatch):
    from agent_auth import daemon

    tried = []

    async def no_browser(name, *, headless):
        tried.append(name)
        raise RuntimeError("no browser here")

    monkeypatch.setattr(daemon.browsing, "_ctx_for", no_browser)
    rig.broker.turned_away.note(ORIGIN, sure=True)
    asking, wish, said = await once(rig, extension, **WINDOW)
    assert said["status"] == "turned_away" and "Lately" in said["detail"]
    assert rig.channel.delivered == tried == []
    await end(rig, asking, wish, "failed")
    # Without the window to go on in, or where the owner keeps passwords out of this Chrome, our browser is tried again.
    for more, policy in (({}, ""), ({"private_window": True}, ""), (WINDOW, "agent_fill = false\n")):
        rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\n{policy}')
        before = len(tried)
        asking, wish, said = await once(rig, extension, **more)
        assert len(tried) == before + 1 and "Lately" not in said["detail"], more
        await end(rig, asking, wish, "failed")


@pytest.mark.parametrize("path, http, window_allowed, left_s", [
    ("/account", 403, True, turned_away.SURE_S),
    ("/account", 429, True, turned_away.UNSURE_S),
    ("/account", 503, True, turned_away.UNSURE_S),
    ("/account", 403, False, None),
    ("/login", 403, True, None),  # the form is on another page than the one the agent named
])
async def test_a_refusal_is_noted_only_when_the_window_goes_on_with_the_same_page(rig, extension, monkeypatch, path, http, window_allowed, left_s):
    import time
    from types import SimpleNamespace

    from agent_auth import daemon

    async def look(*a, **k):
        return SimpleNamespace(trouble="It would not have it.", status=http)

    monkeypatch.setattr(daemon.handing_over, "_look_at_sign_in", look)
    monkeypatch.setattr(daemon.browsing, "_ctx_for", lambda *a, **k: asyncio.sleep(0))
    asking, wish, said = await once(rig, extension, private_window=True, window_open=window_allowed)
    assert said["status"] == "turned_away"
    r = (await rig.http.post("/browser/agent-fill/window", json={"id": wish["id"], "url": f"{ORIGIN}{path}", "allowed": window_allowed})).json()
    assert r["status"] == "ok", r
    noted = rig.broker.turned_away._read().get(ORIGIN)
    assert (noted is None) if left_s is None else abs(noted - time.time() - left_s) < 5
    await end(rig, asking, wish, "failed")
    assert ORIGIN not in rig.broker.turned_away  # the window did not help either


@pytest.mark.parametrize("status, known", [("not_accepted", True), ("failed", False), ("unconfirmed", False)])
async def test_only_a_session_the_site_did_not_take_is_noted(rig, status, known):
    asking = asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": f"{ORIGIN}/account", "reason": "R"}))
    wish = (await rig.http.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]
    await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": status, "detail": "x"})
    await asking
    assert (ORIGIN in rig.broker.turned_away) is known

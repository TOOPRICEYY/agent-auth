"""The agent asking for a fill in the person's own Chrome: what it can start, and what stops it."""

from __future__ import annotations

import asyncio
import json
import time
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

import agent_auth
from agent_auth import PORT, native_host
from agent_auth.approvals import agent_fill, fill
from agent_auth.approvals.agent_fill import AgentFillRefused, AgentFills
from agent_auth.approvals.fill import FillDenied, FillRejected
from agent_auth.approvals.links import Links
from agent_auth.approvals.models import Method, SignedFillDecision, SignedFillRequest, Verdict
from agent_auth.approvals.turned_away import TurnedAway
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasswordLogin, Secret
from conftest import both_roles, phone_decide_fill
from test_browser_fill import ANYONE, BROKER_KEY, ORIGIN, Channel, Extension, _policy, ask, extension, vault  # noqa: F401

REASON = "Signing in to read your invoices."


def approving(phone, extension, **kw):
    return Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin, **kw))


def fills_desk(devices, audit, channel, on_never=None):
    return fill.BrowserFills(
        broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[channel], audit=audit, may_approve=ANYONE,
        on_never=on_never,
    )


# -- what the phone is told, and what it must say back ----------------------------------


def test_the_request_says_the_agent_asked_and_that_is_signed(vault, extension, phone, devices):
    signed = ask(vault, extension, asked_by="agent", reason=REASON, tab_title="Sign in")
    body = signed.request.model_dump(mode="json")
    assert (body["asked_by"], body["reason"], body["tab_title"]) == ("agent", REASON, "Sign in")
    # Relabelled as the person's own request on the way, the broker's signature no longer fits.
    assert not fill.signing.verify(
        fill.signing.public_key_b64u(BROKER_KEY), {**body, "asked_by": "person"}, signed.sig
    )
    # And an answer made for the relabelled request does not fit the real one.
    relabelled = SignedFillRequest(request={**body, "asked_by": "person"}, sig=signed.sig)
    with pytest.raises(FillRejected, match="contents"):
        fill.accept(signed, phone_decide_fill(phone, relabelled, extension.pin), devices, ANYONE)


def test_an_approval_counts_only_from_a_phone_that_showed_the_agent_asked(vault, extension, phone, devices):
    signed = ask(vault, extension, asked_by="agent", reason=REASON)
    decision = fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)
    assert decision.asked_by == "agent"
    # An app from before the agent could ask shows "You asked Chrome to fill". Its approval is not one.
    with pytest.raises(FillRejected, match="too old"):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin, old_app=True), devices, ANYONE)
    # Its Deny still is.
    with pytest.raises(FillDenied):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin, Verdict.DENY, old_app=True), devices, ANYONE)


def test_answers_to_a_persons_request_are_byte_for_byte_what_they_were(vault, extension, phone, devices):
    signed = ask(vault, extension)
    answer = phone_decide_fill(phone, signed, extension.pin)
    assert {"asked_by", "never_for_agent"}.isdisjoint(fill.wire(answer.decision))
    # Through JSON, as it arrives from the relay: the defaults pydantic fills in are not what was signed.
    arrived = SignedFillDecision.model_validate_json(json.dumps({"decision": fill.wire(answer.decision), "sig": answer.sig}))
    assert fill.accept(signed, arrived, devices, ANYONE).verdict is Verdict.APPROVE
    # A person's request answered as if the agent had asked is refused too.
    odd = answer.decision.model_copy(update={"asked_by": "agent"})
    odd.asked_by = "agent"
    signed_odd = SignedFillDecision(decision=odd, sig=fill.signing.sign(phone.key, fill.wire(odd)))
    with pytest.raises(FillRejected, match="too old"):
        fill.accept(signed, signed_odd, devices, ANYONE)


async def test_deny_and_never_closes_the_site_only_for_the_agents_own_requests(devices, audit, phone, vault, extension):
    closed = []
    channel = approving(phone, extension, verdict=Verdict.DENY, never=True)
    fills = fills_desk(devices, audit, channel, on_never=closed.append)
    args = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], keys=[])
    with pytest.raises(FillDenied):
        await fills.fill(browser=extension.ask(), asked_by="agent", reason=REASON, **args)
    assert closed == [ORIGIN]
    entry = [e for e in audit.tail(200) if e["event"] == "fill.denied"][-1]
    assert entry["asked_by"] == "agent" and entry["never_for_agent"] is True
    assert [e["asked_by"] for e in audit.tail(200) if e["event"] == "fill.requested"] == ["agent"]
    # The same flag on an answer to the person's own request closes nothing: it is not theirs to be closed out of.
    fills._cooldown.clear()
    with pytest.raises(FillDenied):
        await fills.fill(browser=extension.ask(), **args)
    assert closed == [ORIGIN]


# -- the desk between the agent and the extension -----------------------------------------


@pytest.fixture
def wishes(tmp_path, audit, monkeypatch):
    monkeypatch.setattr(agent_fill, "COLLECT_S", 0.6)
    return AgentFills(tmp_path / "agent-fill-blocked.json", audit)


WISH = dict(origin=ORIGIN, url=ORIGIN + "/", account="work", methods=["password"], reason=REASON)


async def test_with_no_extension_listening_the_agent_is_told_so_quickly(wishes):
    ended = await wishes.ask(**WISH)
    assert ended["status"] == "unavailable" and "not connected" in ended["detail"] and "reload the extension" in ended["detail"]


async def test_one_wish_at_a_time_handed_out_once_and_claimed_only_as_wished(wishes):
    asking = asyncio.create_task(wishes.ask(**WISH))
    wish = await wishes.next(2)
    assert wish.public() == {"id": wish.id, "origin": ORIGIN, "url": ORIGIN + "/", "account": "work", "methods": ["password"]}
    assert "reason" not in wish.public()  # the extension has no use for it; the phone gets it from the broker
    assert await wishes.next(0.05) is None  # not handed to a second listener
    with pytest.raises(AgentFillRefused, match="one at a time"):
        await wishes.ask(**{**WISH, "account": "spare"})
    # The fill the extension then asks for must be the one wished: same site, account and kinds.
    for other in (("nope", ORIGIN, "work", ["password"]), (wish.id, "https://evil.example", "work", ["password"]),
                  (wish.id, ORIGIN, "spare", ["password"]), (wish.id, ORIGIN, "work", ["password", "totp"])):
        with pytest.raises(AgentFillRefused):
            wishes.claim(*other)
    assert wishes.claim(wish.id, ORIGIN, "work", ["password"]) is wish
    with pytest.raises(AgentFillRefused):
        wishes.claim(wish.id, ORIGIN, "work", ["password"])  # one phone request per wish
    assert wishes.finish(wish.id, "filled", "Filled the password and submitted the form.")
    assert await asking == {"status": "filled", "detail": "Filled the password and submitted the form."}
    assert not wishes.finish(wish.id, "filled", "again")


async def test_a_deny_quiets_the_agent_on_that_site_and_never_closes_it(wishes, audit):
    asking = asyncio.create_task(wishes.ask(**WISH))
    wish = await wishes.next(2)
    wishes.finish(wish.id, "denied", "the fill was denied on the phone")
    assert (await asking)["status"] == "denied"
    with pytest.raises(AgentFillRefused, match="denied a moment ago"):
        await wishes.ask(**WISH)

    wishes.block(ORIGIN)
    with pytest.raises(AgentFillRefused, match="may not ask"):
        await wishes.ask(**WISH)
    assert wishes.blocked_sites() == [ORIGIN]
    assert wishes.unblock(ORIGIN) and not wishes.unblock(ORIGIN)
    events = [e["event"] for e in audit.tail(200)]
    assert {"agent_fill.asked", "agent_fill.ended", "agent_fill.blocked", "agent_fill.unblocked"} <= set(events)


# -- through the daemon, as the agent and the extension each see it ------------------------------


@pytest.fixture
async def rig(tmp_path, monkeypatch, devices, audit, phone, vault, extension):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    monkeypatch.setattr(agent_fill, "COLLECT_S", 0.6)
    from agent_auth import daemon

    r = SimpleNamespace(phone_says={}, tmp=tmp_path)
    r.channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin, **r.phone_says))
    r.wishes = AgentFills(tmp_path / "agent-fill-blocked.json", audit)

    def load(text=f'[site."{ORIGIN}"]\nfill_in_browser = true\n'):
        r.broker = SimpleNamespace(
            policy=PolicyEngine.load(_policy(tmp_path, text)), vault=vault, audit=audit, devices=devices,
            fills=fills_desk(devices, audit, r.channel, on_never=r.wishes.block), agent_fills=r.wishes,
            links=Links(tmp_path / "links.json", audit), turned_away=TurnedAway(tmp_path / "turned-away.json"),
        )

    r.load = load
    load()
    monkeypatch.setattr(daemon.core, "_broker", lambda: r.broker)
    transport = httpx.ASGITransport(app=daemon.app)
    async with httpx.AsyncClient(
        transport=transport, base_url=f"http://127.0.0.1:{PORT}", auth=both_roles()
    ) as client:
        r.http = client

        def agent(**body):
            return asyncio.create_task(client.post("/browser/agent-fill", json={"url": f"{ORIGIN}/login", "reason": REASON, **body}))

        async def collect():
            return (await client.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]

        async def fill_for(wish, **over):
            body = {"url": wish["url"], "account": wish["account"], "methods": wish["methods"],
                    "browser": extension.ask().model_dump(), "agent_request": wish["id"], "tab_title": "Sign in – Example"}
            return (await client.post("/browser/fill", json={**body, **over})).json()

        r.agent, r.collect, r.fill_for = agent, collect, fill_for
        yield r


async def test_the_whole_path_and_the_agent_learns_only_how_it_ended(rig):
    asking = rig.agent()
    wish = await rig.collect()
    assert wish["origin"] == ORIGIN and wish["account"] == "work" and wish["methods"] == ["password"]
    answer = await rig.fill_for(wish)
    assert answer["status"] == "approved"
    # What the phone was shown: the agent asked, in the agent's words, on the page Chrome named.
    request = rig.channel.delivered[-1].request
    assert (request.asked_by, request.reason, request.tab_title) == ("agent", f"[page /login] {REASON}", "Sign in – Example")
    # The extension can check the phone's MAC over exactly what the daemon passed on.
    assert answer["decision"]["asked_by"] == "agent"
    done = await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "filled", "detail": "Filled the password and submitted the form."})
    assert done.json()["known"] is True
    ended = (await asking).json()
    assert ended == {"status": "filled", "detail": "Filled the password and submitted the form."}
    assert "correct horse" not in json.dumps(ended) + json.dumps(wish)


async def test_the_reason_on_the_phone_is_the_agents_not_whatever_the_extension_is_sent(rig):
    asking = rig.agent()
    wish = await rig.collect()
    await rig.fill_for(wish, reason="You asked for this.", asked_by="person")  # unknown fields are simply not read
    request = rig.channel.delivered[-1].request
    assert (request.asked_by, request.reason) == ("agent", f"[page /login] {REASON}")
    asking.cancel()


async def test_where_the_owner_said_no_the_phone_never_rings(rig):
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\nagent_fill = false\n')
    off = (await rig.agent()).json()
    assert off["status"] == "off" and "agent_fill = false" in off["detail"]
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = false\n')  # nothing of this site's in Chrome at all
    assert (await rig.agent()).json()["status"] == "off"
    rig.load()
    assert (await rig.agent(account="nobody")).json()["status"] == "refused"
    assert (await rig.agent(fill="passkey")).json()["status"] == "refused"  # none stored
    rig.load("")  # and with no rules anywhere, a code may not be asked for on just any page
    assert (await rig.agent(url="https://nothing.example/", fill="phone_code")).json()["status"] == "refused"
    rig.load()
    assert (await rig.agent(fill="pin")).status_code == 400
    assert (await rig.agent(url="http://example.com/")).status_code == 400
    assert rig.channel.delivered == []
    assert await rig.collect() is None  # and nothing was left for the extension either


NEAR = "https://www.amazon.example"


@pytest.fixture
def near(rig, vault):
    vault.set_password("https://amazon.example", "work", PasswordLogin("gabriel", Secret("pw")))
    rig.load(f'[site."{NEAR}"]\nfill_in_browser = true\n')
    rig.session = lambda **body: asyncio.create_task(rig.http.post("/browser/agent-session", json={"url": f"{NEAR}/ap/signin", "reason": REASON, **body}))
    return rig


async def test_a_login_stored_under_a_neighbouring_address_never_goes_through_agent_auths_own_browser(near, extension):
    """Only the extension's private window asks to link the two. An extension without one is told what else can."""
    asking = near.session()
    wish = await near.collect()
    assert (wish["origin"], wish["account"], wish["methods"]) == (NEAR, "work", ["password"]) and "site" not in wish
    answer = (await near.http.post("/browser/session", json={"url": wish["url"], "browser": extension.ask().model_dump(), "agent_request": wish["id"]})).json()
    told = (await asking).json()
    assert answer["status"] == told["status"] == "failed"
    assert "stored for https://amazon.example" in told["detail"] and "link the two addresses" in told["detail"]
    assert near.channel.delivered == [] and near.broker.links.all() == []


async def test_in_a_guarded_chrome_a_neighbours_login_is_named_only(near):
    told = (await near.session(guard="g")).json()
    assert told["status"] == "refused" and "stored for https://amazon.example" in told["detail"]
    assert await near.collect() is None


async def test_a_request_moves_only_to_another_address_of_its_own_site_that_the_owner_left_open(near):
    asking = near.session(url="https://amazon.example/", account="work")
    near.load()  # the stored address by the defaults
    wish = await near.collect()
    assert wish["site"] == "amazon.example"

    async def move(url, wish_id=wish["id"]):
        return (await near.http.post("/browser/agent-fill/form-at", json={"id": wish_id, "url": url})).json()["status"]

    assert await move("https://amazon.example.evil.test/login") == "refused"
    assert await move(f"{NEAR}/login", "another") == "refused"
    near.load(f'[site."{NEAR}"]\nagent_fill = false\n')
    assert await move(f"{NEAR}/login") == "off"
    near.load('[site."https://amazon.example"]\nagent_fill = false\n')
    assert await move(f"{NEAR}/login") == "off"
    near.load()
    assert await move(f"{NEAR}/login") == "ok"
    assert await move("https://pay.amazon.example/login") != "ok"  # once
    assert near.broker.links.all() == [] and near.channel.delivered == []
    asking.cancel()


HOME = "https://amazon.example"


@pytest.fixture
def moved(near, extension):
    """A request for the stored address, up to where the phone is asked in the private window opened at the other one."""

    async def post(path, **body):
        return (await near.http.post(f"/browser/{path}", json=body)).json()

    async def move(wish):
        assert (await post("agent-fill/form-at", id=wish["id"], url=f"{NEAR}/login"))["status"] == "ok"
        return await window(wish)

    async def window(wish):
        took = await post("session", url=f"{NEAR}/login", browser=extension.ask().model_dump(), agent_request=wish["id"], private_window=True)
        assert took["status"] == "turned_away", took
        return await post("agent-fill/window", id=wish["id"], url=f"{NEAR}/login", allowed=True)

    near.load()
    near.post, near.move, near.window = post, move, window
    near.fill = lambda wish: near.fill_for({**wish, "methods": ["password"]}, url=f"{NEAR}/login")
    return near


async def test_no_hand_over_with_a_login_whose_own_address_is_closed_to_them(moved):
    moved.load(f'[site."{HOME}"]\nagent_session = false\n')
    for url in (f"{HOME}/", f"{NEAR}/login"):
        told = (await moved.session(url=url)).json()
        assert told["status"] == "off" and "agent_session = false" in told["detail"] and HOME in told["detail"]
    moved.broker.defaults = None
    from agent_auth import daemon

    assert daemon.asks._page_ways(NEAR) == []


async def test_a_no_after_the_move_is_for_both_addresses(moved):
    asking = moved.session(url=f"{HOME}/")
    wish = await moved.collect()
    assert (await moved.move(wish))["status"] == "ok"
    assert NEAR not in moved.broker.turned_away and HOME not in moved.broker.turned_away  # agent-auth's own browser was at neither
    moved.phone_says.update(verdict=Verdict.DENY)
    assert (await moved.fill(wish))["status"] == "denied" and (await asking).json()["status"] == "denied"
    for url in (f"{HOME}/", f"{NEAR}/login", "https://pay.amazon.example/"):
        again = (await moved.session(url=url)).json()
        assert again["status"] == "refused" and "denied a moment ago" in again["detail"]
    assert len(moved.channel.delivered) == 1


async def test_the_page_is_quiet_about_both_addresses_after_a_no(moved, tmp_path, monkeypatch):
    from agent_auth.policy.budget import PromptBudget

    monkeypatch.setattr(moved.wishes, "_for", lambda asked: "")
    moved.broker.defaults = None
    moved.broker.page_budget = budget = PromptBudget(tmp_path / "page.json", quiet_s=lambda: 600)
    asking = asyncio.create_task(moved.post("page/ask", url=f"{HOME}/", account="work", browser="C", how="session"))
    wish = await moved.collect()
    assert (await moved.move(wish))["status"] == "ok"
    moved.phone_says.update(verdict=Verdict.DENY)
    await moved.fill(wish)
    assert (await asking)["status"] == "denied" and budget.refusal(HOME) and budget.refusal(NEAR)


async def test_a_request_does_not_move_while_it_is_under_way_at_its_own_address(moved):
    asking = moved.session(url=f"{HOME}/")
    wish = await moved.collect()
    moved.wishes.claim_session(wish["id"], HOME)  # as /browser/session does before it rings the phone
    assert (await moved.post("agent-fill/form-at", id=wish["id"], url=f"{NEAR}/login"))["status"] == "refused"
    asking.cancel()


async def test_another_account_chosen_on_the_phone_after_the_move(moved, vault):
    from agent_auth.approvals import accounts

    vault.set_password(HOME, "home", PasswordLogin("other", Secret("pw2")))
    none = SimpleNamespace(unanswered=lambda _: None)
    moved.broker.approvals = moved.broker.handovers = none
    moved.broker.budget = moved.broker.defaults = None
    asking = moved.session(url=f"{HOME}/", account="work")
    wish = await moved.collect()
    assert (await moved.move(wish))["status"] == "ok"
    moved.channel.release.clear()
    filling = asyncio.create_task(moved.fill(wish))
    while not moved.channel.delivered:
        await asyncio.sleep(0.02)
    asked = moved.channel.delivered[-1].request
    under_way = moved.wishes.under_way()
    under_way.after_notice = ["password"]
    assert accounts.alternatives(moved.broker, asked.id)[1] == []  # the site's notice is no question about an account
    under_way.after_notice = None
    assert accounts.switch(moved.broker, asked.id, "home")
    again = await moved.collect()
    assert (again["origin"], again["account"]) == (HOME, "home") and not asking.done()
    filling.cancel()
    asking.cancel()


async def test_the_wrong_tab_in_front_ends_it_without_the_phone(rig):
    asking = rig.agent()
    wish = await rig.collect()
    # The extension found another site in front: it reports that and never asks for the fill.
    await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "wrong_tab", "detail": "not on that site"})
    assert (await asking).json()["status"] == "wrong_tab"
    assert rig.channel.delivered == []
    # A fill that names the agent's request for another site, or no request at all, is refused, also without the phone.
    stale = await rig.fill_for(wish)
    assert stale["status"] == "refused"
    assert rig.channel.delivered == []
    # The extension cannot report a Deny that the phone did not sign.
    assert (await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "denied"})).status_code == 400


async def test_a_request_is_for_one_chrome_and_never_for_whichever_asks_first(rig, extension):
    from agent_auth.approvals.agent_fill import key_mark

    ours = f"Agent's Chrome {key_mark(extension.ask().enc_public_key)}"

    def poll(name, wait=20):
        return asyncio.create_task(rig.http.get("/browser/agent-fill/next", params={"wait": wait, "listener": name, "name": name}))

    main, agents = poll("Chrome Main"), poll(ours)
    await asyncio.sleep(0.05)
    unclear = (await rig.agent()).json()
    assert unclear["status"] == "needs_choice" and "Chrome Main" in unclear["detail"] and ours in unclear["detail"]
    assert (await rig.agent(browser="Firefox")).json()["status"] == "needs_choice"
    asking = rig.agent(browser="agent's chrome")
    wish = (await agents).json()["wish"]
    assert not main.done()  # it was waiting first, and may have the site open too
    assert (await rig.fill_for(wish))["status"] == "approved"
    await rig.http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "filled", "detail": "Filled."})
    assert (await asking).json() == {"status": "filled", "detail": f"Filled. (In “{ours}”.)"}

    # Another Chrome's key in its place: nothing is sealed to it, and the phone does not ring.
    asking, agents = rig.agent(browser="Chrome Main"), None
    wish = (await main).json()["wish"]
    rang = len(rig.channel.delivered)
    assert (await rig.fill_for(wish))["status"] == "refused" and len(rig.channel.delivered) == rang
    assert (await asking).json()["status"] == "failed"


async def test_a_chrome_that_is_closed_still_counts_as_one_that_may_be_meant(rig, tmp_path):
    """The agent's Chrome not yet open after a restart must not hand its request to the other one."""
    for name in ("Chrome Main", "Agent Ab3d"):
        await rig.http.get("/browser/agent-fill/next", params={"wait": 0, "listener": name, "name": name})
    later = AgentFills(tmp_path / "agent-fill-blocked.json", rig.broker.audit)
    assert later.browsers() == [("Agent Ab3d", False), ("Chrome Main", False)]
    with pytest.raises(agent_fill.WhichBrowser, match="several"):
        later._for(None)
    # Renamed, it is the same one; a week unheard of, it is none.
    await later.next(0, "x", "My agent Ab3d")
    assert [n for n, _ in later.browsers()] == ["Chrome Main", "My agent Ab3d"]
    later._clock = lambda: time.time() + agent_fill.REMEMBER_S + 60
    assert later.browsers() == [] and later._for(None) == ""


async def test_a_second_chrome_showing_up_stops_a_request_that_named_none(wishes):
    await wishes.next(0, "a", "Chrome Main")
    for collected in (False, True):
        asking = asyncio.create_task(wishes.ask(**WISH))
        await asyncio.sleep(0)
        if collected:
            assert (await wishes.next(1, "a", "Chrome Main")).browser == "Chrome Main"
        wish = wishes._wish
        await wishes.next(0, "a", "Chrome Main")  # the same one again is no news
        assert not wish.outcome.done()
        assert await wishes.next(0, "b", "Agent Ab3d") is None
        ended = await asking
        assert ended["status"] == "needs_choice" and "Agent Ab3d" in ended["detail"] and "Chrome Main" in ended["detail"]
        assert wish.gone.is_set()  # which takes it off the phone
        assert wishes.forget("agent") == "Agent Ab3d"
    # One that was named is in no doubt.
    asking = asyncio.create_task(wishes.ask(**WISH, browser="Chrome Main"))
    await asyncio.sleep(0)
    wish = await wishes.next(1, "a", "Chrome Main")
    await wishes.next(0, "b", "Agent Ab3d")
    wishes.finish(wish.id, "filled", "Filled.")
    assert (await asking)["status"] == "filled"


async def test_a_chrome_with_a_new_key_leaves_no_second_name_and_an_old_one_can_be_forgotten(wishes, monkeypatch, capsys, tmp_path):
    await wishes.next(0, "a", "Chrome Main")
    await wishes.next(0, "a", "Chrome Ab3d")  # "Make a new key": the same native host says another name
    assert wishes.browsers() == [("Chrome Ab3d", True)]
    await wishes.next(0, "b", "Old Zz9z")
    monkeypatch.setattr(agent_auth, "HOME", tmp_path)
    monkeypatch.setattr(agent_auth, "ensure_home", lambda: tmp_path)
    from agent_auth import cli

    cli.main(["chrome", "list"])
    assert capsys.readouterr().out.split("\n")[:2] == ["Chrome Ab3d", "Old Zz9z"]
    cli.main(["chrome", "forget", "old"])
    assert "Forgot “Old Zz9z”" in capsys.readouterr().out
    assert wishes._for(None) == "Chrome Ab3d"  # the running broker sees it at once
    with pytest.raises(SystemExit):
        cli.main(["chrome", "forget", "old"])

    # With the broker as its own user, the list is in that user's folder: handed over, not answered from the wrong one.
    from agent_auth import separate

    class Ran(Exception):
        pass

    def execvp(_program, command):
        raise Ran(command)

    monkeypatch.setattr(separate, "load", lambda: separate.SeparateUser("nobody-here", "/opt/agent-auth/bin/agent-auth", 1))
    monkeypatch.setattr(cli.os, "execvp", execvp)
    with pytest.raises(Ran, match="nobody-here.*'chrome', 'forget', 'old'"):
        cli.main(["chrome", "forget", "old"])


async def test_a_deny_reaches_the_agent_and_never_closes_the_site_until_reopened(rig, monkeypatch, capsys):
    rig.phone_says.update(verdict=Verdict.DENY, never=True)
    asking = rig.agent()
    wish = await rig.collect()
    assert (await rig.fill_for(wish))["status"] == "denied"
    assert (await asking).json()["status"] == "denied"
    again = (await rig.agent()).json()
    assert again["status"] == "refused" and "may not ask" in again["detail"]
    assert len(rig.channel.delivered) == 1
    # The person can still fill there themselves.
    rig.phone_says.clear()
    rig.broker.fills._cooldown.clear()
    mine = await rig.http.post("/browser/fill", json={"url": f"{ORIGIN}/", "account": "work", "methods": ["password"], "browser": Extension().ask().model_dump()})
    assert mine.json()["status"] == "approved" and rig.channel.delivered[-1].request.asked_by == "person"

    # Reopened from the computer.
    from agent_auth import cli

    monkeypatch.setattr(agent_auth, "ensure_home", lambda: rig.tmp)
    cli.main(["chrome", "agent"])
    assert ORIGIN in capsys.readouterr().out
    cli.main(["chrome", "agent", "--allow", ORIGIN + "/"])
    assert "may ask" in capsys.readouterr().out and rig.wishes.blocked_sites() == []


async def test_an_old_phone_app_cannot_approve_for_the_agent(rig):
    rig.phone_says.update(old_app=True)
    asking = rig.agent()
    wish = await rig.collect()
    assert (await rig.fill_for(wish))["status"] == "rejected"
    ended = (await asking).json()
    assert ended["status"] == "rejected" and "update" in ended["detail"]


def test_the_agent_may_ask_wherever_filling_is_on_unless_the_site_says_otherwise(tmp_path):
    policy = PolicyEngine.load(_policy(tmp_path, f'[site."{ORIGIN}"]\nfill_in_browser = true\n[site."https://bank.example"]\nfill_in_browser = true\nagent_fill = false\n'))
    assert policy.for_origin(ORIGIN).agent_fill is True
    assert policy.for_origin("https://bank.example").agent_fill is False
    # Nor does a site need naming: the phone is the gate.
    assert policy.for_origin("https://other.example").fill_in_browser is True


def test_the_native_host_carries_the_wait_and_the_outcome(monkeypatch):
    calls = []

    class Http:
        def get(self, path, **kw):
            calls.append(("GET", path, kw.get("params")))
            return httpx.Response(200, json={"status": "ok", "wish": None})

        def post(self, path, **kw):
            calls.append(("POST", path, kw.get("json")))
            return httpx.Response(200, json={"status": "ok", "known": True})

    assert native_host.handle({"type": "agent_next", "name": "Chrome Ab3d"}, Http()) == {"status": "ok", "wish": None}
    native_host.handle({"type": "agent_done", "request": "w1", "status": "filled", "detail": "x" * 999}, Http())
    native_host.handle({"type": "fill", "url": ORIGIN, "account": "a", "methods": ["password"], "browser": {}, "agent_request": "w1", "tab_title": "t" * 999, "reason": "mine"}, Http())
    assert calls[0] == ("GET", "/browser/agent-fill/next", {"wait": 25, "listener": native_host.LISTENER, "name": "Chrome Ab3d", "guard": "", "version": "", "developer": ""})
    assert calls[1][2]["id"] == "w1" and len(calls[1][2]["detail"]) == 999
    sent = calls[2][2]
    assert sent["agent_request"] == "w1" and len(sent["tab_title"]) == 120 and "reason" not in sent


def test_the_apps_own_answer_to_an_agents_request_is_accepted(tmp_path):
    """protocol/testvectors: the request the broker signs for the agent, and what the phone app answers."""
    from agent_auth.approvals.devices import DeviceRegistry

    vectors = Path(__file__).parent.parent / "protocol" / "testvectors"
    broker = json.loads((vectors / "broker-v1.json").read_text())
    device = json.loads((vectors / "device-v1.json").read_text())
    registry = DeviceRegistry(tmp_path / "devices.json")
    registry.add("dev_test", "Test phone", device["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    signed = SignedFillRequest(request=broker["fill"]["agent_request"], sig=broker["fill"]["agent_sig"])
    assert signed.request.asked_by == "agent"
    answer = SignedFillDecision.model_validate(device["fill_agent"])
    decision = fill.accept(signed, answer, registry, ANYONE, now=signed.request.created_at + 10)
    assert decision.asked_by == "agent" and decision.never_for_agent is False
    # The app's answer to the person's own request carries neither field.
    assert {"asked_by", "never_for_agent"}.isdisjoint(device["fill"]["decision"])


async def test_an_extension_not_heard_from_is_reported_soon_and_one_that_may_come_back_gets_its_time(tmp_path, audit):
    now = [1000.0]
    wishes = AgentFills(tmp_path / "blocked.json", audit, clock=lambda: now[0])
    ask = lambda: wishes.ask(origin="https://a.example", url="https://a.example/", account="w", methods=["password"], reason="")  # noqa: E731
    # Just started: Chrome's extension gets time to come back.
    waiting = asyncio.create_task(ask())
    await asyncio.sleep(agent_fill.COLLECT_SILENT_S + 0.6)
    assert not waiting.done()
    waiting.cancel()
    await asyncio.gather(waiting, return_exceptions=True)
    # Silent for longer than it ever is when it is there: no need to sit out the half minute.
    now[0] += agent_fill.SILENT_S + 1
    answer = await asyncio.wait_for(ask(), agent_fill.COLLECT_SILENT_S + 2)
    assert answer["status"] == "unavailable" and "not connected" in answer["detail"]


@pytest.mark.parametrize("tool", ["sign_in_my_browser", "fill_in_my_browser"])
async def test_the_agents_tools_say_which_chrome(monkeypatch, tool):
    from agent_auth import client, mcp_server

    sent = []

    async def request(self, method, path, json):
        sent.append(json["browser"])
        return httpx.Response(200, json={"status": "filled", "detail": "ok"}, request=httpx.Request("POST", "http://x"))

    monkeypatch.setattr(client.AsyncDaemonClient, "request", request)
    monkeypatch.setattr(client, "auth_headers", dict)
    call = partial(getattr(mcp_server, tool), SimpleNamespace(session=None))
    assert await call(url=ORIGIN) == "filled: ok"
    monkeypatch.setattr(mcp_server, "MY_BROWSER", "Agent")  # AGENT_AUTH_BROWSER, set once for this agent
    await call(url=ORIGIN)
    await call(url=ORIGIN, browser="Chrome Ab3d")
    assert sent == [None, "Agent", "Chrome Ab3d"]


async def test_steps_in_the_pages_own_words_follow_one_another_in_one_request(rig):
    """Which way, then the code, then a question: each is put to the phone, and the agent hears once, at the end."""
    asking = rig.agent(fill="phone_code")
    wish = await rig.collect()

    async def step(**body):
        return (await rig.http.post("/browser/agent-fill/step", json={"id": wish["id"], "url": f"{ORIGIN}/", **body})).json()

    ways = {"kind": "ways", "choices": [{"id": "c0", "label": "Text •••12"}, {"id": "c1", "label": "E-Mail"}]}
    assert await step(ask=ways) == {"status": "ok", "methods": ["otp"]}
    rig.phone_says = {"pick": "c1"}
    assert await rig.fill_for(wish) == {"status": "picked", "picked": "c1"}
    assert await step(sent=True) == {"status": "ok", "methods": ["otp"]}
    rig.phone_says = {"otp": "482913"}
    assert (await rig.fill_for(wish))["status"] == "approved"
    # Nothing opened the way for another plain question, but the page may still want something in its own words.
    assert (await step())["status"] == "refused"
    assert (await step(ask={"kind": "question", "inputs": [{"id": "i0", "label": "First pet?"}]}))["status"] == "ok"
    rig.phone_says = {"answers": {"i0": "Rex"}}
    out = await rig.fill_for(wish)
    assert out["status"] == "approved" and out["request"]["ask"]["inputs"][0]["label"] == "First pet?"
    rig.wishes.finish(wish["id"], "filled", "done")
    assert (await asking).json()["status"] == "filled"


async def test_a_page_that_goes_on_by_itself_takes_its_question_off_the_phone(rig):
    asking = rig.agent(fill="phone_code")
    wish = await rig.collect()
    await rig.http.post("/browser/agent-fill/step", json={"id": wish["id"], "url": f"{ORIGIN}/", "ask": {"kind": "wait", "show": "47"}})
    # Said before the question got here, it is not taken for an answer: the extension says it again.
    assert not (await rig.http.post("/browser/agent-fill/moved", json={"id": wish["id"]})).json()["known"]
    rig.channel.release.clear()
    waiting = asyncio.create_task(rig.fill_for(wish))
    await asyncio.sleep(0.2)
    assert (await rig.http.post("/browser/agent-fill/moved", json={"id": wish["id"]})).json()["known"]
    assert await asyncio.wait_for(waiting, 5) == {"status": "moved_on"}
    rig.wishes.finish(wish["id"], "filled", "done")
    assert (await asking).json()["status"] == "filled"

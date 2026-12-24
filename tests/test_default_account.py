"""Which of a site's accounts a sign-in uses: the default, who may change it, and changing one request on the phone."""

from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from agent_auth import state
from agent_auth.approvals.accounts import DefaultAccounts, UnknownAccount
from agent_auth.approvals.models import SignedRequest, SignedSessionRequest
from agent_auth.audit.log import AuditLog
from agent_auth.auth.totp import totp
from agent_auth.vault.base import Account
from fakesite import SEED
from test_admin_api import App
from test_admin_mac_ops import LOGIN, MacApp, ok, refused  # noqa: F401
from test_admin_mac_ops import rig as admin  # noqa: F401
from test_extension_e2e import _SKIP, Rig, until
from test_waiting import Agent

SHOP, SIGNIN = "https://shop.example", "https://signin.shop.example"


@pytest.fixture
def stored():
    return [Account(origin=SHOP, label="home", has_password=True), Account(origin=SHOP, label="work", has_password=True),
            Account(origin=SIGNIN, label="work", has_password=True)]


@pytest.fixture
def defaults(tmp_path, stored):
    audit = AuditLog(tmp_path / "audit.jsonl")
    return DefaultAccounts(tmp_path / "defaults.json", lambda o=None: [a for a in stored if o in (None, a.origin)], audit, lambda: 1000)


def test_a_default_is_one_of_the_stored_accounts_and_every_change_says_who(defaults, stored):
    assert defaults.pick(stored[:2]) is None
    assert defaults.set(SHOP, "home", by="app", device_id="dev_1")
    assert defaults.set(SHOP, "work", by="agent")
    assert not defaults.set(SHOP, "work", by="agent")  # no change, nothing recorded
    assert defaults.all()[SHOP] == {"label": "work", "by": "agent", "device_id": "", "at": 1000, "before": "home"}
    with pytest.raises(UnknownAccount):
        defaults.set(SHOP, "nobody", by="agent")
    changes = [(e["account"], e["before"], e["by"]) for e in defaults._audit.tail(9) if e["event"] == "account.default_changed"]
    assert changes == [("home", None, "app"), ("work", "home", "agent")]


def test_the_owner_can_keep_what_the_agent_chose_and_the_agent_cannot_claim_it_back(defaults):
    defaults.set(SHOP, "home", by="app", device_id="dev_1")
    defaults.set(SHOP, "work", by="agent")
    assert not defaults.set(SHOP, "work", by="app", device_id="dev_2")
    kept = {"label": "work", "by": "app", "device_id": "dev_2", "at": 1000, "before": "home"}
    assert defaults.all()[SHOP] == kept
    assert not defaults.set(SHOP, "work", by="agent") and defaults.all()[SHOP] == kept
    assert [e["event"] for e in defaults._audit.tail(9)] == ["account.default_changed"] * 2 + ["account.default_kept"]


def test_a_default_belongs_to_the_address_its_login_is_stored_for(defaults, stored):
    defaults.set(SHOP, "work", by="app")
    # The other address has an account of the same name; it is not the default of anything.
    assert defaults.pick(stored) is stored[1]
    defaults.set(SIGNIN, "work", by="app")
    assert defaults.pick(stored) is None  # two could be meant, so neither is guessed
    del stored[1]  # removed from the vault: its default no longer counts
    assert defaults.pick([stored[0]]) is None


def test_a_file_that_cannot_be_read_means_no_default(defaults, stored):
    defaults._path.write_text('{"https://shop.example": "home"}')
    assert defaults.pick(stored) is None and defaults.set(SHOP, "home", by="app")


def test_the_apps_set_it_and_see_that_the_agent_did(admin):
    broker, api, app, _ = admin
    for label in ("home", "work"):
        ok(app.write(api, "vault.put", {"origin": SHOP, "label": label}, {"login": LOGIN}))
    assert ok(app.ask(api, "vault.defaults")) == {"defaults": []}
    out = ok(app.write(api, "vault.set_default", {"origin": SHOP, "label": "home"}))
    assert out["changed"] and out["default"]["label"] == "home" and out["default"]["device"] == "Mac mini"
    broker.defaults.set(SHOP, "work", by="agent")
    (row,) = ok(app.ask(api, "vault.defaults"))["defaults"]
    assert (row["label"], row["by"], row["before"], row["device"]) == ("work", "agent", "home", None)
    assert {a["label"]: a["default"] for a in ok(app.ask(api, "vault.list", {"brief": True}))["accounts"]} == {"home": False, "work": True}

    assert refused(app.write(api, "vault.set_default", {"origin": SHOP, "label": "nobody"})) == "not_found"
    assert refused(app.write(api, "vault.set_default", {"origin": SHOP})) == "bad_args"
    assert refused(app.ask(api, "vault.set_default", {"origin": SHOP, "label": None}))  # a write takes the approver's own signature
    assert ok(app.write(api, "vault.set_default", {"origin": SHOP, "label": None})) == {"origin": SHOP, "changed": True, "default": None}

    ok(app.write(api, "vault.set_default", {"origin": SHOP, "label": "home"}))
    ok(app.write(api, "vault.remove", {"origin": SHOP, "label": "home"}))
    assert ok(app.ask(api, "vault.defaults")) == {"defaults": []}


# -- the real thing: the daemon, a relay, a phone and a Chrome with the extension


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    if _SKIP is not None:
        pytest.skip(_SKIP)
    r = Rig.__new__(Rig)
    try:
        with pytest.MonkeyPatch.context() as env:
            env.setenv("AGENT_AUTH_LOGIN_HEADLESS", "1")
            r.__init__(tmp_path_factory.mktemp("accounts"))
        yield r
    finally:
        r.close()


@pytest.fixture
def fresh(rig):
    for name in ("prompts.json", "default-accounts.json"):
        (rig.home / name).unlink(missing_ok=True)
    rig.site.posts.clear()
    rig.context.clear_cookies()
    rig.page.goto(f"{rig.site.origin}/login")
    return rig


def on_phone(rig) -> list[dict]:
    return [w["envelope"] for w in rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]]


def the_request(rig, account: str) -> dict:
    return until(lambda: [e for e in on_phone(rig) if e["request"]["account"] == account], 40, f"a request for {account}")[0]


def post(rig, path: str, **body) -> dict:
    got: dict = {}
    threading.Thread(target=lambda: got.update(rig.daemon.post(path, json=body, timeout=120).json()), daemon=True).start()
    return got


def admin_call(rig, op: str, args: dict, phone=None) -> dict:
    app = App(phone or rig.phone, json.loads((rig.home / "broker.json").read_text())["broker_id"])
    api = SimpleNamespace(
        broker=SimpleNamespace(key=state.load_identity(rig.home)[1]),
        dispatch=lambda call, _: rig.daemon.post("/admin/call", json=call, timeout=40).json(),
    )
    app.open_session(api)
    return app.read(api.dispatch(app.call(op, args).model_dump(mode="json"), "local"), rig.broker_public)


def events(rig, name: str) -> list[dict]:
    return [e for e in map(json.loads, (rig.home / "audit.jsonl").read_text().splitlines()) if e["event"] == name]


def approve_login(rig, envelope: dict) -> None:
    signed = SignedRequest.model_validate(envelope)
    answer = rig.phone.decide(signed)
    r = rig.relay.post(f"/v1/mailboxes/{rig.mailbox}/requests/{signed.request.id}/decision", json={"envelope": answer.model_dump(mode="json")})
    assert r.status_code == 202


@pytest.mark.browser
def test_the_agent_sets_the_default_and_a_request_already_waiting_keeps_its_account(fresh):
    rig, url = fresh, f"{fresh.site.origin}/login"
    assert "several accounts" in rig.daemon.post("/browser/agent-fill", json={"url": url}).json()["detail"]
    assert rig.daemon.post("/accounts/default", json={"url": url, "account": "nobody"}).json()["status"] == "refused"
    agent = Agent(rig, "set_default_account", url=url, account="work")  # as the agent does it, through its MCP tool
    until(lambda: agent.said, 30, "the tool's answer")
    agent.stop("quit")
    assert agent.said[0].startswith("changed: “work” is now the default"), agent.said
    answer = post(rig, "/browser/agent-fill", url=url, reason="R")
    first = the_request(rig, "work")["request"]
    assert rig.daemon.post("/accounts/default", json={"url": url, "account": "spare"}).json()["status"] == "changed"
    time.sleep(1.5)
    (still,) = on_phone(rig)
    assert (still["request"]["id"], still["request"]["account"]) == (first["id"], "work")
    seen = rig.phone_answers()
    rig.phone_answers_code(seen, answer)
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and "default account, “work”" in answer["detail"], answer
    accounts = rig.daemon.get("/accounts", params={"url": url}).json()["accounts"]
    assert "work" in [a["label"] for a in accounts] and [a["label"] for a in accounts if a["default"]] == ["spare"]
    assert [(e["account"], e["by"]) for e in events(rig, "account.default_changed")][-2:] == [("work", "agent"), ("spare", "agent")]


@pytest.mark.browser
def test_the_owner_picks_another_account_for_a_fill_on_the_phone(fresh):
    rig, url = fresh, f"{fresh.site.origin}/login"
    answer = post(rig, "/browser/agent-fill", url=url, account="work", reason="R")
    first = the_request(rig, "work")["request"]
    choice = admin_call(rig, "requests.accounts", {"request_id": first["id"]})
    assert choice["data"] == {"account": "work", "others": [{"label": "spare", "default": False}]}
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "nobody"})["error"]["code"] == "not_found"
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "spare"})["ok"]
    second = the_request(rig, "spare")["request"]
    assert second["id"] != first["id"] and [e["request"]["id"] for e in on_phone(rig)] == [second["id"]]
    assert not answer and not rig.site.posts  # nothing was approved by choosing
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "spare"})["error"]["code"] == "not_found"
    seen = rig.phone_answers()
    code = until(lambda: [e for e in on_phone(rig) if e["request"]["id"] != second["id"]], 20, "the request for the code")[0]["request"]
    # Its password is in the page already: the code is this account's or nobody's.
    assert seen.request.account == "spare"
    assert admin_call(rig, "requests.accounts", {"request_id": code["id"]})["data"]["others"] == []
    rig.phone_answers(otp="123456")
    # The site turns that code down, so the owner is asked once more: for the same account, still not to be changed.
    more = until(lambda: [e for e in on_phone(rig) if e["request"]["id"] != code["id"]], 40, "the request for another code")[0]["request"]
    assert more["account"] == "spare" and admin_call(rig, "requests.accounts", {"request_id": more["id"]})["data"]["others"] == []
    if (left := 30 - time.time() % 30) < 8:  # the site takes only the code of this very half minute
        time.sleep(left)
    rig.phone_answers(otp=totp(SEED))
    until(lambda: answer, 40, "the agent's answer")
    assert "The user chose the account “spare”" in answer["detail"], answer
    assert len(json.loads((rig.home / "prompts.json").read_text())["sent"]) == 3  # the one taken back is not counted


@pytest.mark.browser
def test_the_owner_picks_another_account_for_a_hand_over(fresh):
    rig = fresh
    answer = post(rig, "/browser/agent-session", url=f"{rig.site.origin}/login", account="spare", reason="R")
    first = the_request(rig, "spare")["request"]
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "work"})["ok"]
    second = SignedSessionRequest.model_validate(the_request(rig, "work"))
    assert second.request.id != first["id"]
    rig.phone_answers_session()
    until(lambda: answer, 90, "the agent's answer")
    assert answer["status"] == "signed_in" and "The user chose the account “work”" in answer["detail"], answer


@pytest.mark.browser
def test_the_owner_picks_another_account_for_the_brokers_own_browser(fresh):
    rig = fresh
    url = f"{rig.site.origin}/login"
    assert post_now(rig, "/sessions/a1/login", url=url)["status"] == "needs_choice"
    assert admin_call(rig, "vault.set_default", {"origin": rig.site.origin, "label": "spare"})["ok"]
    answer = post(rig, "/sessions/a1/login", url=url, reason="R")
    first = the_request(rig, "spare")["request"]
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "work"})["ok"]
    approve_login(rig, the_request(rig, "work"))
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "signed_in" and "The user chose the account “work”" in answer["detail"], answer
    # Choosing for one request leaves the default as it was.
    assert json.loads((rig.home / "default-accounts.json").read_text())[rig.site.origin]["label"] == "spare"
    # Signed in already: nobody is told it is the account they asked for.
    again = post_now(rig, "/sessions/a1/login", url=f"{rig.site.origin}/home", account="spare")
    assert again["status"] == "signed_in" and "perhaps with another account than “spare”" in again["detail"], again


@pytest.mark.browser
def test_the_owner_picks_another_account_for_a_passkey(fresh):
    from test_extension_passkey import make_passkey

    rig = fresh
    for label in ("keys-a", "keys-b"):
        rig.vault.save_passkey(rig.site.origin, label, make_passkey("localhost")[0])
    rig.page.goto(f"{rig.site.origin}/passkey")
    ask = {"url": f"{rig.site.origin}/passkey", "fill": "passkey", "reason": "R"}
    assert "keys-a, keys-b" in post_now(rig, "/browser/agent-fill", **ask)["detail"]
    assert post_now(rig, "/accounts/default", url=ask["url"], account="keys-a")["status"] == "changed"
    answer = post(rig, "/browser/agent-fill", **ask)
    first = the_request(rig, "keys-a")["request"]
    # Only accounts with a passkey can take its place.
    assert admin_call(rig, "requests.accounts", {"request_id": first["id"]})["data"]["others"] == [{"label": "keys-b", "default": False}]
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "keys-b"})["ok"]
    approve_login(rig, the_request(rig, "keys-b"))
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and "The user chose the account “keys-b”" in answer["detail"], answer
    until(lambda: rig.page.title() == "asserted", 10, "the page to be signed in")


def post_now(rig, path: str, **body) -> dict:
    return rig.daemon.post(path, json=body, timeout=httpx.Timeout(60)).json()

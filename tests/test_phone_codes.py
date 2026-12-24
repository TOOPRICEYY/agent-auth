"""Authenticator seeds that only a phone can open: it computes the code, and no computer ever gets the key."""

from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import agent_auth
from agent_auth import PORT, sealed
from agent_auth.approvals import fill, signing
from agent_auth.approvals.agent_fill import AgentFills
from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.approvals.links import Links
from agent_auth.approvals.models import Method
from agent_auth.approvals.service import ApprovalService
from agent_auth.auth.orchestrator import Orchestrator
from agent_auth.auth.totp import totp as code
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasswordLogin, Secret, TotpSeed
from agent_auth.vault.import_store import import_entries, left_out
from agent_auth.vault.importers import Entry, Parsed, Skip
from agent_auth.vault.local import PHONE_CODE, InvalidVault, LocalVault
from conftest import Phone, add_approver, phone_decide_fill
from fakesite import PASSWORD, USERNAME
from test_browser_fill import ANYONE, BROKER_KEY, ORIGIN, Channel, Extension, _policy, extension  # noqa: F401
from test_browser_login import AGENT, SEED, FakeChannel, page, site  # noqa: F401

LABEL = "work"


def sealed_seed(phones: list[Phone], origin: str = ORIGIN, label: str = LABEL, seed: TotpSeed = SEED) -> dict[str, dict]:
    """What the phone sends to be stored."""
    item_id, key, nonce = "itm_" + b64u_encode(os.urandom(12)), AESGCM.generate_key(256), os.urandom(12)
    plain = {"secret": seed.secret.reveal(), "digits": seed.digits, "period": seed.period, "algorithm": seed.algorithm}
    ct = nonce + AESGCM(key).encrypt(nonce, json.dumps(plain).encode(), sealed.item_info(origin, label, item_id))
    keys = {p.device_id: sealed.seal(p.enc_public_key, key, sealed.code_key_info(origin, label, item_id)).model_dump() for p in phones}
    return {item_id: {"origin": origin, "label": label, "kind": PHONE_CODE, "created": 1, "meta": {}, "ct": b64u_encode(ct), "keys": keys}}


def answer(phone: Phone, request) -> str | None:
    """The app: opens the seed under the request's own address and account, and works out the code."""
    for c in request.codes or []:
        if c.device_id != phone.device_id:
            continue
        origin = getattr(request, "login_origin", None) or request.origin
        key = sealed.open_box(phone.enc_key, sealed.SealedBox(epk=c.epk, ct=c.ct), sealed.code_key_info(origin, request.account, c.item))
        raw = b64u_decode(c.data)
        s = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], sealed.item_info(origin, request.account, c.item)))
        return code(TotpSeed(Secret(s["secret"]), s["digits"], s["period"], s["algorithm"]), time.time())
    return None


@pytest.fixture
def vault(tmp_path, devices, phone) -> LocalVault:
    v = LocalVault(tmp_path / "vault.json", devices)
    v.set_password(ORIGIN, LABEL, PasswordLogin("gabriel", Secret("a password")))
    v.add_sealed(sealed_seed([phone]), replace=False)
    return v


# -- what is stored, and who can open it ------------------------------------------


def test_the_seeds_key_is_never_asked_for_and_a_released_vault_key_would_not_fit(vault, phone):
    (account,) = vault.accounts()
    assert account.has_phone_code and account.has_code and not account.has_totp
    assert vault.key_requests(ORIGIN, LABEL, [Method.TOTP, Method.OTP]) == []
    assert vault.ciphertexts(ORIGIN, LABEL, [Method.TOTP]) == []
    (c,) = vault.phone_codes(ORIGIN, LABEL)
    # A broker that sent the box as an ordinary vault key would get nothing back: the app opens those under another purpose.
    with pytest.raises(sealed.OpenError):
        sealed.open_box(phone.enc_key, sealed.SealedBox(epk=c.epk, ct=c.ct), sealed.vault_key_info(ORIGIN, LABEL, c.item))


def test_one_seed_per_account_whichever_way_it_is_kept(vault, phone):
    kept = vault.add_sealed(sealed_seed([phone]), replace=False)[0]
    assert (kept["totp"], kept["skipped"]) == (0, 1)
    vault.set_totp(ORIGIN, LABEL, SEED)
    assert [(a.has_totp, a.has_phone_code) for a in vault.accounts()] == [(True, False)]
    assert vault.add_sealed(sealed_seed([phone]), replace=True)[0]["totp"] == 1
    assert [(a.has_totp, a.has_phone_code) for a in vault.accounts()] == [(False, True)]
    assert vault.remove(ORIGIN, LABEL, "totp") == 1
    assert [(a.has_password, a.has_code) for a in vault.accounts()] == [(True, False)]


def test_a_key_transfer_offers_the_seed_to_phones_only(vault, phone, devices):
    other, mac = Phone("dev_new", "New phone"), Phone("dev_mac", "Mac")
    add_approver(devices, phone, other)
    add_approver(devices, phone, mac, "mac", "m1")
    kinds = lambda device: {item["kind"] for _, item in vault.missing_for(device, phone.device_id)}  # noqa: E731
    assert kinds("dev_new") == {"password", PHONE_CODE}
    assert kinds("dev_mac") == {"password"}


# -- the broker's own browser ------------------------------------------------------


async def _login(site, page, devices, audit, phone, tmp_path, respond, seed=SEED):  # noqa: F811
    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(site.origin, LABEL, PasswordLogin(USERNAME, Secret(PASSWORD)))
    vault.add_sealed(sealed_seed([phone], site.origin, seed=seed), replace=False)
    channel = FakeChannel(respond)
    approvals = ApprovalService(broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit)
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(
        session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test"
    )
    return outcome, [d.request for d in channel.delivered]


async def test_the_code_comes_from_the_phone_after_an_approval_of_its_own(site, page, devices, audit, phone, tmp_path):  # noqa: F811
    outcome, asked = await _login(site, page, devices, audit, phone, tmp_path, lambda s: phone.decide(s, otp=answer(phone, s.request)))
    assert outcome.status == "signed_in", outcome
    password, second = asked
    assert password.codes is None and not password.wants_otp  # not asked for before the site wants it
    assert second.wants_otp and second.keys == [] and [c.device_id for c in second.codes] == [phone.device_id]
    everything = json.dumps(outcome.as_dict()) + audit._path.read_text() + "".join(r.model_dump_json() for r in asked)
    assert SEED.secret.reveal() not in everything


async def test_a_wrong_seed_on_the_phone_is_tried_twice_and_never_the_same_code(site, page, devices, audit, phone, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr("agent_auth.auth.totp.CODE_LIFE_S", 2)
    wrong = TotpSeed(Secret("GEZDGNBVGY3TQOJQ"), period=2)
    outcome, asked = await _login(site, page, devices, audit, phone, tmp_path, lambda s: phone.decide(s, otp=answer(phone, s.request)), wrong)
    assert outcome.status == "needs_human" and "two authenticator codes" in outcome.detail
    codes = [form["otp"] for path, form in site.posts if path == "/login/totp"]
    assert len(codes) == 2 and codes[0] != codes[1] and len(asked) == 3


# -- the person's Chrome ------------------------------------------------------------


@pytest.fixture
def rig(tmp_path, monkeypatch, devices, audit, phone, vault, extension):  # noqa: F811
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    r = SimpleNamespace(phone=phone, vault=vault, extension=extension)
    r.channel = Channel(lambda s: phone_decide_fill(phone, s, extension.pin, otp=answer(phone, s.request)))
    r.policy = lambda text: setattr(broker, "policy", PolicyEngine.load(_policy(tmp_path, text)))
    broker = SimpleNamespace(
        policy=PolicyEngine(), vault=vault, audit=audit, devices=devices, links=Links(tmp_path / "links.json", audit),
        fills=fill.BrowserFills(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[r.channel], audit=audit, may_approve=ANYONE),
        agent_fills=AgentFills(tmp_path / "blocked.json", audit),
    )
    r.broker = broker
    monkeypatch.setattr(daemon.core, "_broker", lambda: broker)
    r.http = lambda: httpx.AsyncClient(
        transport=httpx.ASGITransport(app=daemon.app), base_url=f"http://127.0.0.1:{PORT}", headers=agent_auth.browser_headers()
    )
    return r


async def _fill(rig, methods):
    async with rig.http() as http:
        body = {"url": f"{ORIGIN}/login", "account": LABEL, "methods": methods, "browser": rig.extension.ask().model_dump()}
        return (await http.post("/browser/fill", json=body)).json()


async def test_chrome_gets_the_code_and_nothing_that_makes_another(rig):
    async with rig.http() as http:
        listed = (await http.get("/browser/accounts", params={"url": f"{ORIGIN}/login"})).json()
    assert listed["accounts"] == [{"label": LABEL, "methods": ["password", "otp"]}]
    got = await _fill(rig, ["otp"])
    assert got["status"] == "approved" and got["decision"]["keys"] == [] and got["items"] == []
    sent = got["decision"]["otp"]
    opened = sealed.open_box(rig.extension.key, sealed.SealedBox(**sent), sealed.fill_otp_info(got["request"]["id"]))
    assert opened.decode() in {code(SEED, time.time()), code(SEED, time.time() - 30)}


async def test_policy_for_authenticator_codes_covers_the_phones_and_not_texted_ones(rig):
    rig.policy(f'[site."{ORIGIN}"]\nmethods = ["password", "totp"]\n')
    assert (await _fill(rig, ["otp"]))["status"] == "approved"
    rig.policy(f'[site."{ORIGIN}"]\nmethods = ["password"]\n')
    assert (await _fill(rig, ["otp"]))["status"] == "refused"
    rig.policy(f'[site."{ORIGIN}"]\nmethods = ["password", "otp"]\n')
    await _fill(rig, ["otp"])
    assert rig.channel.delivered[-1].request.codes is None  # the owner turned authenticator codes off here; one can still be typed


async def _wish(rig, http, **body):
    """The agent asks; what the extension is then told."""
    import asyncio

    asking = asyncio.create_task(http.post("/browser/agent-fill", json={"url": f"{ORIGIN}/login", "reason": "r", **body}, headers=agent_auth.auth_headers()))
    wish = (await http.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]
    assert wish is not None, asking.done() and asking.result().text
    return asking, wish


async def _fill_wish(rig, http, wish, methods):
    body = {"url": wish["url"], "account": wish["account"], "methods": methods, "browser": rig.extension.ask().model_dump(), "agent_request": wish["id"]}
    return (await http.post("/browser/fill", json=body)).json(), rig.channel.delivered[-1].request


async def test_the_agent_asks_for_a_code_and_the_phone_works_it_out(rig):
    async with rig.http() as http:
        asking, wish = await _wish(rig, http, fill="code")
        assert (wish["account"], wish["methods"]) == (LABEL, ["otp"])
        got, request = await _fill_wish(rig, http, wish, ["otp"])
        assert got["status"] == "approved" and request.codes and request.can_text
        await http.post("/browser/agent-fill/done", json={"id": wish["id"], "status": "filled", "detail": ""})
        await asking
        # The agent read "we sent you a text" on the page: an authenticator's code is not what it wants.
        asking, wish = await _wish(rig, http, fill="phone_code")
        _, request = await _fill_wish(rig, http, wish, ["otp"])
        assert request.codes is None
        asking.cancel()


async def test_a_sign_in_asks_for_the_password_then_for_the_code(rig):
    async with rig.http() as http:
        asking, wish = await _wish(rig, http, fill="login")
        assert wish["methods"] == ["password"]
        await _fill_wish(rig, http, wish, ["password"])
        step = (await http.post("/browser/agent-fill/step", json={"id": wish["id"], "url": f"{ORIGIN}/code"})).json()
        assert step == {"status": "ok", "methods": ["otp"]}
        got, request = await _fill_wish(rig, http, wish, ["otp"])
        assert got["status"] == "approved" and request.follows and request.codes
        asking.cancel()


def test_the_seed_stays_home_when_the_site_texts_the_code(vault, extension):  # noqa: F811
    from agent_auth.approvals.models import TextOffer

    make = lambda **kw: fill.build_request(  # noqa: E731
        broker_id="b", key=BROKER_KEY, origin=ORIGIN, account=LABEL, methods=[Method.OTP], browser=extension.ask(), keys=[],
        codes=vault.phone_codes(ORIGIN, LABEL), asked_by="agent", **kw,
    ).request
    assert make(can_text=True).codes
    assert make(can_text=True, text_offer=TextOffer(button="Text me", says="")).codes is None
    assert make(texted=True).codes is None


# -- imports say what happened ----------------------------------------------------------


def _entry(origin=ORIGIN, label="new", **kw) -> Entry:
    e = Entry(origin, label)
    for k, v in kw.items():
        setattr(e, k, v)
    return e


def test_a_file_does_not_replace_the_seed_on_the_phone(vault, audit):
    counts = import_entries(vault, audit, [_entry(label=LABEL, totp=SEED)], replace=False, source="test")
    assert counts["skipped"] == 1 and counts["totp"] == 0 and vault.accounts()[0].has_phone_code


def test_an_import_that_fails_stores_nothing_and_logs_nothing(vault, audit, monkeypatch):
    before = vault.export()
    real = vault._put

    def put(origin, *a, **kw):
        if "bad" in origin:
            raise OSError("disk full")
        return real(origin, *a, **kw)

    monkeypatch.setattr(vault, "_put", put)
    login = PasswordLogin("u", Secret("p"))
    with pytest.raises(OSError):
        import_entries(vault, audit, [_entry(password=login), _entry("https://bad.example", password=login)], replace=False, source="t")
    assert vault.export() == before
    assert not [e for e in audit.tail(50) if e["event"] == "vault.imported"]


def test_everything_left_out_is_counted_even_without_an_address():
    skips = [Skip("", "no web address"), Skip("", "no web address"), Skip("https://a.example", "no web address")]
    assert left_out(Parsed("x", [], skips, [])) == [
        {"reason": "no web address", "origins": ["(no web address)", "https://a.example"], "count": 3}
    ]


def test_only_phones_may_hold_a_seed_sent_for_the_phone(phone):
    from agent_auth.admin_api.core import AdminError
    from agent_auth.admin_api.import_ops import _check

    (item,) = sealed_seed([phone]).values()
    _check(lambda origin: {phone.device_id}, {phone.device_id}, item)
    with pytest.raises(AdminError, match="phones only"):
        _check(lambda origin: {phone.device_id}, set(), item)


def test_a_vault_from_elsewhere_may_hold_these(vault, tmp_path, devices):
    other = LocalVault(tmp_path / "other.json", devices)
    other.merge_from(vault.export())
    assert other.accounts() == vault.accounts()
    bad = vault.export()
    next(iter(bad["items"].values()))["kind"] = "seed"
    with pytest.raises(InvalidVault):
        other.merge_from(bad)

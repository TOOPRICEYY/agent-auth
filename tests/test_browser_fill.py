"""Filling a login into the person's own Chrome: what the broker checks, and what it never learns."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import os
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT, native_host, sealed
from agent_auth.approvals import fill, signing
from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes, sha256_b64u
from agent_auth.approvals.fill import BrowserFills, FillDenied, FillRejected, FillUnavailable
from agent_auth.approvals.links import Links
from agent_auth.approvals.models import (
    FillBrowser,
    Method,
    SignedFillDecision,
    SignedFillRequest,
    SignedRequest,
    SignedTransferRequest,
    Verdict,
)
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasswordLogin, Secret, TotpSeed
from agent_auth.vault.local import LocalVault
from conftest import Phone, phone_decide_fill

ORIGIN = "https://example.com"
PASSWORD = "correct horse battery staple"
SEED = "JBSWY3DPEHPK3PXP"
BROKER_KEY = signing.generate_private_key()
ANYONE = lambda device, origin: True  # noqa: E731


class Extension:
    """Stands in for the Chrome extension: its own key, the secret it shares with the phone, and its checks."""

    def __init__(self):
        self.key = signing.generate_private_key()
        self.public = signing.public_key_b64u(self.key)
        self.pin = os.urandom(32)

    def ask(self, code: str = "4831") -> FillBrowser:
        return FillBrowser(enc_public_key=self.public, nonce=b64u_encode(os.urandom(16)), code=code)

    def open(self, request, decision, items) -> dict:
        """The same steps as openAnswer in chrome_extension/lib.js."""
        mac = hmac.new(self.pin, fill.mac_input(decision), hashlib.sha256).digest()
        assert hmac.compare_digest(mac, b64u_decode(decision.browser_mac)), "not written by the paired phone"
        released = {k.item: k for k in decision.keys}
        out = {}
        for item in items:
            box = released[item["item"]]
            key = sealed.open_box(
                self.key, sealed.SealedBox(epk=box.epk, ct=box.ct), sealed.fill_key_info(request.id, item["item"])
            )
            raw = b64u_decode(item["ct"])
            aad = sealed.item_info(request.origin, request.account, item["item"])
            out[item["kind"]] = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], aad))
        if decision.otp is not None:
            box = sealed.SealedBox(epk=decision.otp.epk, ct=decision.otp.ct)
            out["otp"] = sealed.open_box(self.key, box, sealed.fill_otp_info(request.id)).decode()
        return out


@pytest.fixture
def extension() -> Extension:
    return Extension()


@pytest.fixture
def vault(tmp_path, devices) -> LocalVault:
    v = LocalVault(tmp_path / "vault.json", devices)
    v.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret(PASSWORD)))
    v.set_totp(ORIGIN, "work", TotpSeed(Secret(SEED)))
    return v


def ask(vault, extension, methods=(Method.PASSWORD,), **kw) -> SignedFillRequest:
    stored = [m for m in methods if m is not Method.OTP]
    return fill.build_request(
        broker_id="brk_test",
        key=BROKER_KEY,
        origin=ORIGIN,
        account="work",
        methods=list(methods),
        browser=extension.ask(),
        keys=vault.key_requests(ORIGIN, "work", stored),
        **kw,
    )


# -- the round trip ---------------------------------------------------------------


def test_an_approved_fill_reaches_the_extension_and_nobody_else_can_read_it(devices, phone, vault, extension):
    methods = [Method.PASSWORD, Method.TOTP]
    signed = ask(vault, extension, methods)
    decision = fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)
    items = vault.ciphertexts(ORIGIN, "work", methods)

    opened = extension.open(signed.request, decision, items)
    assert opened["password"] == {"username": "gabriel", "password": PASSWORD}
    assert opened["totp"]["secret"] == SEED

    # Everything the computer handled, in one string: no secret appears in it.
    carried = signed.model_dump_json() + decision.model_dump_json() + json.dumps(items)
    assert PASSWORD not in carried and SEED not in carried
    # The broker's own key opens nothing, and neither does any other browser's.
    for outsider in (BROKER_KEY, Extension().key):
        with pytest.raises(sealed.OpenError):
            sealed.open_box(
                outsider,
                sealed.SealedBox(epk=decision.keys[0].epk, ct=decision.keys[0].ct),
                sealed.fill_key_info(signed.request.id, decision.keys[0].item),
            )


def test_only_the_owner_links_two_addresses_and_only_after_seeing_both(devices, phone, vault, extension):
    from conftest import add_approver

    elsewhere = "https://code.app.example.com"
    linking = fill.build_request(
        broker_id="brk_test", key=BROKER_KEY, origin=elsewhere, account="work", methods=[Method.PASSWORD], browser=extension.ask(),
        keys=vault.key_requests(ORIGIN, "work", [Method.PASSWORD]), login_origin=ORIGIN, link="ask",
    )
    say = lambda who=phone, **kw: phone_decide_fill(who, linking, extension.pin, **kw)  # noqa: E731
    assert fill.accept(linking, say(), devices, ANYONE).link == "all"
    with pytest.raises(FillRejected, match="link"):  # a link for codes does not release a password
        fill.accept(linking, say(link="code"), devices, ANYONE)
    with pytest.raises(FillRejected, match="too old"):
        fill.accept(linking, say(unlinkable=True), devices, ANYONE)
    # An approver the policy does not accept for the address the login is stored for does not get around that here.
    with pytest.raises(FillRejected, match="policy"):
        fill.accept(linking, say(), devices, lambda device, origin: origin != ORIGIN)
    second = Phone("dev_second", "Second phone")
    add_approver(devices, phone, second)
    coded = fill.build_request(  # a typed code needs no keys, so only the rule itself can stop the second phone
        broker_id="brk_test", key=BROKER_KEY, origin=elsewhere, account="work", methods=[Method.OTP], browser=extension.ask(),
        keys=[], login_origin=ORIGIN, link="ask",
    )
    with pytest.raises(FillRejected, match="first approver"):
        fill.accept(coded, phone_decide_fill(second, coded, extension.pin, otp="123456"), devices, ANYONE)
    assert fill.accept(coded, phone_decide_fill(phone, coded, extension.pin, otp="123456"), devices, ANYONE).link == "code"


def test_text_me_instead_is_a_signed_no_that_releases_nothing(devices, phone, vault, extension):
    from agent_auth.approvals.fill import FillTextInstead
    from agent_auth.approvals.models import TextOffer

    offered = ask(vault, extension, [Method.OTP], asked_by="agent", can_text=True)
    answer = phone_decide_fill(phone, offered, extension.pin, text_instead=True)
    assert answer.decision.keys == [] and answer.decision.otp is None and answer.decision.verdict is Verdict.DENY
    with pytest.raises(FillTextInstead):
        fill.accept(offered, answer, devices, ANYONE)
    # Where it was not offered, it is a plain no.
    plain = ask(vault, extension, [Method.OTP], asked_by="agent")
    forged = phone_decide_fill(phone, offered, extension.pin, text_instead=True).decision.model_copy(
        update={"request_id": plain.request.id, "request_hash": sha256_b64u(canonical_bytes(plain.request.model_dump(mode="json")))})
    with pytest.raises(FillDenied):
        fill.accept(plain, SignedFillDecision(decision=forged, sig=signing.sign(phone.key, fill.wire(forged))), devices, ANYONE)
    # Nor can a code be approved before there is one.
    shown = ask(vault, extension, [Method.OTP], asked_by="agent", can_text=True, text_offer=TextOffer(button="Text me", says="••12"))
    with pytest.raises(FillRejected, match="not sent a code yet"):
        fill.accept(shown, phone_decide_fill(phone, shown, extension.pin, otp="123456"), devices, ANYONE)


ASK = {"kind": "question", "says": "Who are you?", "inputs": [{"id": "i0", "label": "First pet?", "secret": True}, {"id": "i1", "label": "Memorable word"}]}
WAYS = {"kind": "ways", "choices": [{"id": "c0", "label": "Text •••12"}, {"id": "c1", "label": "E-Mail"}]}


def test_what_the_page_asks_is_answered_box_by_box_and_only_by_an_app_that_showed_it(devices, phone, vault, extension):
    signed = ask(vault, extension, [Method.OTP], asked_by="agent", ask=ASK)
    both = {"i0": "Rex", "i1": "blue horse"}
    answer = phone_decide_fill(phone, signed, extension.pin, answers=both)
    assert "Rex" not in answer.model_dump_json()
    assert {a.id for a in fill.accept(signed, answer, devices, ANYONE).answers} == {"i0", "i1"}
    for wrong in ({"answers": {"i0": "Rex"}}, {"answers": {**both, "i9": "x"}}, {"otp": "123456"}, {}):
        with pytest.raises(FillRejected, match="box"):
            fill.accept(signed, phone_decide_fill(phone, signed, extension.pin, **wrong), devices, ANYONE)
    with pytest.raises(FillRejected, match="too old"):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin, answers=both, old_app=True), devices, ANYONE)


def test_a_way_the_page_offers_is_picked_with_a_no_that_releases_nothing(devices, phone, vault, extension):
    signed = ask(vault, extension, [Method.OTP], asked_by="agent", ask=WAYS)
    answer = phone_decide_fill(phone, signed, extension.pin, pick="c1")
    assert answer.decision.verdict is Verdict.DENY and not answer.decision.keys
    with pytest.raises(fill.FillPicked) as chosen:
        fill.accept(signed, answer, devices, ANYONE)
    assert chosen.value.picked == "c1"
    with pytest.raises(FillRejected, match="did not offer"):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin, pick="c7"), devices, ANYONE)
    with pytest.raises(FillRejected, match="did not choose"):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)


def test_a_page_that_waits_for_something_elsewhere_is_told_to_go_on(devices, phone, vault, extension):
    signed = ask(vault, extension, [Method.OTP], asked_by="agent", ask={"kind": "wait", "show": "47"})
    decision = fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)
    assert decision.otp is None and decision.answers is None


def test_what_the_extension_read_is_cut_and_cleaned_or_not_asked():
    long = fill.page_ask({"kind": "ways", "says": "one\u202e\n\n" + "x" * 4000, "choices": [{"id": "c0", "label": "y" * 200}]})
    assert long["cut"] and len(long["says"]) == 3000 and long["says"].startswith("one\nx") and len(long["choices"][0]["label"]) == 120
    for bad in ({"kind": "ways"}, {"kind": "ways", "choices": [{"id": "a", "label": "x"}] * 2}, {"kind": "ways", "choices": [{"id": "a", "label": "\u200b"}]},
                {"kind": "ways", "choices": [{"id": str(i), "label": "x"} for i in range(9)]}):
        assert fill.page_ask(bad) is None


def test_a_code_typed_on_the_phone_is_sealed_to_the_extension(devices, phone, vault, extension):
    signed = ask(vault, extension, [Method.OTP])
    assert signed.request.wants_otp and signed.request.keys == []
    answer = phone_decide_fill(phone, signed, extension.pin, otp="482913")
    assert "482913" not in answer.model_dump_json()
    decision = fill.accept(signed, answer, devices, ANYONE)
    assert extension.open(signed.request, decision, [])["otp"] == "482913"
    # A fill that wanted a code and came back without one is not an approval.
    with pytest.raises(FillRejected):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)


def test_keys_released_for_one_fill_do_not_open_under_another(devices, phone, vault, extension):
    first, second = ask(vault, extension), ask(vault, extension)
    decision = fill.accept(first, phone_decide_fill(phone, first, extension.pin), devices, ANYONE)
    box = sealed.SealedBox(epk=decision.keys[0].epk, ct=decision.keys[0].ct)
    with pytest.raises(sealed.OpenError):
        sealed.open_box(extension.key, box, sealed.fill_key_info(second.request.id, decision.keys[0].item))
    # Nor as the agent's kind of release: the contexts are separate.
    with pytest.raises(sealed.OpenError):
        sealed.open_box(extension.key, box, sealed.reply_key_info(first.request.id, decision.keys[0].item))


def test_the_mac_tells_the_extension_its_own_phone_wrote_the_answer(devices, phone, vault, extension):
    """Anyone can seal to a public key. Only the phone that scanned the code knows the MAC secret."""
    signed = ask(vault, extension)
    forged = phone_decide_fill(phone, signed, os.urandom(32))  # a phone that never scanned this browser
    decision = fill.accept(signed, forged, devices, ANYONE)  # the broker cannot tell, and need not
    with pytest.raises(AssertionError):
        extension.open(signed.request, decision, vault.ciphertexts(ORIGIN, "work", [Method.PASSWORD]))
    # And the MAC covers the keys: swapping one in afterwards breaks it.
    good = fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, ANYONE)
    swapped = good.model_copy(update={"keys": decision.keys})
    with pytest.raises(AssertionError):
        extension.open(signed.request, swapped, vault.ciphertexts(ORIGIN, "work", [Method.PASSWORD]))


# -- what the broker refuses -----------------------------------------------------------


def test_only_a_paired_approver_the_site_accepts_can_answer(devices, phone, vault, extension):
    signed = ask(vault, extension)
    stranger = Phone("dev_stranger")
    with pytest.raises(FillRejected, match="unknown device"):
        fill.accept(signed, phone_decide_fill(stranger, signed, extension.pin), devices, ANYONE)
    impostor = Phone(phone.device_id)  # right id, wrong key
    with pytest.raises(FillRejected, match="signature"):
        fill.accept(signed, phone_decide_fill(impostor, signed, extension.pin, Verdict.DENY), devices, ANYONE)
    with pytest.raises(FillRejected, match="policy"):
        fill.accept(signed, phone_decide_fill(phone, signed, extension.pin), devices, lambda device, origin: False)


def test_an_answer_counts_only_for_the_request_it_names(devices, phone, vault, extension):
    signed, other = ask(vault, extension), ask(vault, extension)
    answer = phone_decide_fill(phone, signed, extension.pin)
    with pytest.raises(FillRejected, match="different request"):
        fill.accept(other, answer, devices, ANYONE)
    # Same id, different contents (another site): the hash catches it.
    moved = signed.model_copy(update={"request": signed.request.model_copy(update={"origin": "https://bank.example"})})
    with pytest.raises(FillRejected, match="contents"):
        fill.accept(moved, answer, devices, ANYONE)
    with pytest.raises(FillRejected, match="expired"):
        fill.accept(signed, answer, devices, ANYONE, now=signed.request.expires_at)


def test_a_tampered_or_incomplete_answer_is_refused(devices, phone, vault, extension):
    signed = ask(vault, extension)
    denied = phone_decide_fill(phone, signed, extension.pin, Verdict.DENY)
    with pytest.raises(FillDenied):
        fill.accept(signed, denied, devices, ANYONE)
    flipped = denied.model_copy(update={"decision": denied.decision.model_copy(update={"verdict": Verdict.APPROVE})})
    with pytest.raises(FillRejected, match="signature"):
        fill.accept(signed, flipped, devices, ANYONE)
    # An approval that releases nothing (a phone that does not hold the key).
    bare = phone_decide_fill(phone, signed, extension.pin).decision.model_copy(update={"keys": []})
    empty = SignedFillDecision(decision=bare, sig=signing.sign(phone.key, fill.wire(bare)))
    with pytest.raises(FillRejected, match="every key"):
        fill.accept(signed, empty, devices, ANYONE)


def test_a_fill_request_is_no_other_kind_of_request(vault, extension):
    """Signed by the same broker key, so the shapes themselves must keep the kinds apart."""
    body = ask(vault, extension).model_dump(mode="json")
    for other in (SignedRequest, SignedTransferRequest):
        with pytest.raises(ValueError):
            other.model_validate(body)


def test_what_the_extension_sends_is_checked_before_the_phone_rings(extension):
    good = extension.ask()
    fill.check_browser(good)
    for bad in (
        good.model_copy(update={"code": "12a4"}),
        good.model_copy(update={"code": "12345"}),
        good.model_copy(update={"nonce": "AAAA"}),
        good.model_copy(update={"enc_public_key": b64u_encode(b"\x04" + b"\x01" * 64)}),  # not on the curve
        good.model_copy(update={"enc_public_key": "!!"}),
    ):
        with pytest.raises(FillRejected):
            fill.check_browser(bad)


# -- one at a time, and no wearing the person down ------------------------------------


class Channel:
    """A relay that hands each request to `answer` and returns what it says."""

    name, signed = "fake", True

    def __init__(self, answer):
        self._answer = answer
        self.delivered = []
        self.release = asyncio.Event()
        self.release.set()

    async def deliver(self, signed):
        self.delivered.append(signed)

    async def wait(self, request_id, timeout_s, model=None):
        await self.release.wait()
        return self._answer(self.delivered[-1])

    async def cancel(self, request_id):
        pass


def desk(devices, audit, channel, clock=None) -> BrowserFills:
    extra = {"clock": clock} if clock else {}
    return BrowserFills(
        broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[channel], audit=audit, may_approve=ANYONE, **extra
    )


async def test_one_fill_at_a_time(devices, audit, phone, vault, extension):
    channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin))
    fills = desk(devices, audit, channel)
    keys = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    args = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], keys=keys)

    channel.release.clear()  # the phone has not answered yet
    first = asyncio.create_task(fills.fill(browser=extension.ask("1111"), **args))
    await asyncio.sleep(0.01)
    # Anything else that asks meanwhile is turned away without reaching the phone,
    # so the digits on the phone are always the ones for the request in Chrome.
    with pytest.raises(FillUnavailable, match="another fill"):
        await fills.fill(browser=extension.ask("2222"), **args)
    assert [s.request.browser.code for s in channel.delivered] == ["1111"]

    channel.release.set()
    signed, decision = await first
    assert decision.verdict is Verdict.APPROVE and signed.request.browser.code == "1111"
    await fills.fill(browser=extension.ask("3333"), **args)  # free again


async def test_a_fill_that_cannot_be_put_into_a_request_does_not_block_the_next(devices, audit, phone, vault, extension):
    channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin))
    fills = desk(devices, audit, channel)
    args = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], keys=vault.key_requests(ORIGIN, "work", [Method.PASSWORD]))
    with pytest.raises(ValueError):
        await fills.fill(browser=extension.ask(), link="not a word the request knows", **args)
    await fills.fill(browser=extension.ask(), **args)
    assert len(channel.delivered) == 1


async def test_a_deny_quiets_that_account_for_a_minute(devices, audit, phone, vault, extension):
    now = [1_800_000_000.0]
    channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin, Verdict.DENY, decided_at=int(now[0])))
    fills = desk(devices, audit, channel, clock=lambda: now[0])
    args = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], keys=[])
    with pytest.raises(FillDenied):
        await fills.fill(browser=extension.ask(), **args)
    with pytest.raises(FillDenied, match="ask again"):
        await fills.fill(browser=extension.ask(), **args)
    assert len(channel.delivered) == 1  # the second never rang the phone
    now[0] += fill.DENY_COOLDOWN_S
    with pytest.raises(FillDenied):
        await fills.fill(browser=extension.ask(), **args)
    assert len(channel.delivered) == 2


async def test_a_lockout_stops_a_fill_even_one_already_on_the_phone(devices, audit, phone, vault, extension):
    locked = [False]
    channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin))
    fills = BrowserFills(
        broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[channel], audit=audit, may_approve=ANYONE,
        locked=lambda: locked[0],
    )
    args = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], keys=vault.key_requests(ORIGIN, "work", [Method.PASSWORD]))

    channel.release.clear()
    waiting = asyncio.create_task(fills.fill(browser=extension.ask(), **args))
    await asyncio.sleep(0.01)
    locked[0] = True  # set from an approver app while the phone was being asked
    channel.release.set()
    with pytest.raises(FillDenied, match="locked"):
        await waiting  # the approval that came back is not passed on to Chrome
    with pytest.raises(FillDenied, match="locked"):
        await fills.fill(browser=extension.ask(), **args)
    assert len(channel.delivered) == 1  # and nothing new rings the phone


async def test_only_passwords_and_codes_can_be_filled(devices, audit, phone, extension):
    fills = desk(devices, audit, Channel(lambda signed: None))
    for methods in ([Method.PASSKEY], [Method.SESSION], [Method.PASSWORD, Method.HUMAN], []):
        with pytest.raises(FillRejected):
            await fills.fill(origin=ORIGIN, account="work", methods=methods, browser=extension.ask(), keys=[])


# -- the daemon's two endpoints ----------------------------------------------------------


@pytest.fixture
def daemon_client(tmp_path, monkeypatch, devices, audit, phone, vault, extension):
    from types import SimpleNamespace

    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    policy = PolicyEngine.load(_policy(tmp_path, f'[site."{ORIGIN}"]\nfill_in_browser = true\n'))
    channel = Channel(lambda signed: phone_decide_fill(phone, signed, extension.pin))
    broker = SimpleNamespace(
        policy=policy, vault=vault, fills=desk(devices, audit, channel), audit=audit, devices=devices,
        links=Links(tmp_path / "links.json", audit),
    )
    monkeypatch.setattr(daemon.core, "_broker", lambda: broker)
    # Every call here is one the extension makes, so the extension's token.
    client = TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}", headers=agent_auth.browser_headers())
    return client, channel


def _policy(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(text)
    return path


def test_filling_is_off_where_the_owner_turned_it_off(daemon_client, extension, tmp_path):
    client, channel = daemon_client
    from agent_auth import daemon

    daemon.core._broker().policy = PolicyEngine.load(_policy(tmp_path, '[site."https://other.example"]\nfill_in_browser = false\n'))
    browser = extension.ask().model_dump()
    listed = client.get("/browser/accounts", params={"url": "https://other.example/login"}).json()
    assert listed["enabled"] is False and listed["accounts"] == [] and "fill_in_browser" in listed["detail"]
    body = {"url": "https://other.example/login", "account": "work", "methods": ["password"], "browser": browser}
    assert client.post("/browser/fill", json=body).json()["status"] == "off"
    assert channel.delivered == []
    # Never over plain HTTP, whatever policy says.
    assert client.get("/browser/accounts", params={"url": "http://example.com/"}).status_code == 400
    assert client.post("/browser/fill", json={**body, "url": "http://example.com/"}).status_code == 400


def test_the_daemon_answers_with_sealed_boxes_and_ciphertext_only(daemon_client, extension):
    client, channel = daemon_client
    listed = client.get("/browser/accounts", params={"url": f"{ORIGIN}/login?next=/"}).json()
    assert listed["enabled"] is True
    assert listed["accounts"] == [{"label": "work", "methods": ["password", "totp", "otp"]}]

    asked = extension.ask()
    body = {"url": f"{ORIGIN}/login", "account": "work", "methods": ["password", "totp"], "browser": asked.model_dump()}
    r = client.post("/browser/fill", json=body)
    answer = r.json()
    assert answer["status"] == "approved"
    assert PASSWORD not in r.text and SEED not in r.text
    # The request the phone saw names the tab's origin and the digits Chrome is showing.
    request = channel.delivered[0].request
    assert (request.origin, request.account, request.browser.code) == (ORIGIN, "work", asked.code)
    signed = SignedFillRequest(request=answer["request"], sig="")
    decision = SignedFillDecision(decision=answer["decision"], sig="").decision
    opened = extension.open(signed.request, decision, answer["items"])
    assert opened["password"]["password"] == PASSWORD and opened["totp"]["secret"] == SEED


def test_the_daemon_refuses_what_is_not_stored_or_not_fillable(daemon_client, extension):
    client, channel = daemon_client
    base = {"url": f"{ORIGIN}/login", "account": "work", "browser": extension.ask().model_dump()}
    assert client.post("/browser/fill", json={**base, "methods": ["passkey"]}).json()["status"] == "refused"
    assert client.post("/browser/fill", json={**base, "methods": []}).json()["status"] == "refused"
    assert client.post("/browser/fill", json={**base, "account": "nobody", "methods": ["password"]}).json()["status"] == "refused"
    assert client.post("/browser/fill", json={**base, "methods": ["nonsense"]}).status_code == 400
    bad = {**base, "methods": ["password"], "browser": {**base["browser"], "code": "abcd"}}
    assert client.post("/browser/fill", json=bad).json()["status"] == "rejected"
    assert channel.delivered == []


def test_a_site_with_no_rules_may_be_filled_but_only_with_something_stored(daemon_client, extension, tmp_path):
    client, channel = daemon_client
    from agent_auth import daemon

    daemon.core._broker().policy = PolicyEngine()
    fill_in = {"account": "work", "browser": extension.ask().model_dump()}
    assert client.post("/browser/fill", json={**fill_in, "url": ORIGIN, "methods": ["password"]}).json()["status"] == "approved"
    # Any page at all could otherwise have the phone ask for a code to be typed.
    asked = len(channel.delivered)
    listed = client.get("/browser/accounts", params={"url": "https://nothing.example/"}).json()
    assert listed["enabled"] and listed["accounts"] == []
    for methods in (["otp"], ["password"]):
        assert client.post("/browser/fill", json={**fill_in, "url": "https://nothing.example/", "methods": methods}).json()["status"] == "refused"
    assert len(channel.delivered) == asked


def test_policy_must_spell_the_setting_right(tmp_path):
    with pytest.raises(ValueError, match="fill_in_browser must be true or false"):
        PolicyEngine.load(_policy(tmp_path, f'[site."{ORIGIN}"]\nfill_in_browser = "yes"\n'))
    with pytest.raises(ValueError, match="unknown site setting"):
        PolicyEngine.load(_policy(tmp_path, f'[site."{ORIGIN}"]\nfill_in_browsers = true\n'))
    assert PolicyEngine().for_origin(ORIGIN).fill_in_browser is True
    closed = PolicyEngine.load(_policy(tmp_path, f'[default]\nfill_in_browser = false\n[site."{ORIGIN}"]\nfill_in_browser = true\n'))
    assert closed.for_origin("https://anything.example").fill_in_browser is False
    assert closed.for_origin(ORIGIN).fill_in_browser is True


# -- the native messaging host -------------------------------------------------------------


def frame(message: dict) -> bytes:
    body = json.dumps(message).encode()
    return struct.pack("=I", len(body)) + body


def test_native_messages_are_length_prefixed_json():
    stream = io.BytesIO(frame({"type": "hello"}) + frame({"type": "accounts", "url": "https://x.example/"}))
    assert native_host.read_message(stream) == {"type": "hello"}
    assert native_host.read_message(stream)["type"] == "accounts"
    assert native_host.read_message(stream) is None  # Chrome closed the pipe
    with pytest.raises(ValueError, match="too large"):
        native_host.read_message(io.BytesIO(struct.pack("=I", native_host.MAX_IN + 1)))
    with pytest.raises(ValueError):
        native_host.read_message(io.BytesIO(frame({"a": 1})[:4] + b"[1, 2]" + b" " * 10))
    out = io.BytesIO()
    native_host.write_message(out, {"id": 7, "status": "ok"})
    assert native_host.read_message(io.BytesIO(out.getvalue())) == {"id": 7, "status": "ok"}


def test_the_host_relays_its_few_questions_and_nothing_else(daemon_client, extension):
    client, _ = daemon_client
    listed = native_host.handle({"type": "accounts", "url": f"{ORIGIN}/"}, client)
    assert listed["status"] == "ok" and listed["accounts"][0]["label"] == "work"
    body = {"type": "fill", "url": f"{ORIGIN}/", "account": "work", "methods": ["password"], "browser": extension.ask().model_dump()}
    assert native_host.handle(body, client)["status"] == "approved"
    assert native_host.handle({"type": "accounts", "url": "ftp://x"}, client)["status"] == "error"
    # No way through to the rest of the daemon's API.
    for other in ({"type": "grants"}, {"type": "login", "url": ORIGIN}, {"type": "../sessions"}, {}):
        assert native_host.handle(other, client) == {"status": "error", "detail": "unknown message type"}


def test_install_names_exactly_one_extension(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "aa")
    monkeypatch.setattr(native_host, "HOME", tmp_path / "aa")
    monkeypatch.setattr(native_host.sys, "platform", "linux")
    launcher = tmp_path / "aa" / "chrome-native-host"
    (tmp_path / "aa").mkdir()
    manifest = native_host.install("chrome", [native_host.EXTENSION_ID], launcher, home=tmp_path / "user")
    assert manifest == tmp_path / "user/.config/google-chrome/NativeMessagingHosts/com.agentauth.fill.json"
    written = json.loads(manifest.read_text())
    assert written["allowed_origins"] == [f"chrome-extension://{native_host.EXTENSION_ID}/"]
    assert written["type"] == "stdio" and written["path"] == str(launcher) and written["name"] == native_host.HOST_NAME
    assert os.access(launcher, os.X_OK) and "native-host" in launcher.read_text()
    # The host itself checks the caller too.
    assert native_host.allowed_origins() == {f"chrome-extension://{native_host.EXTENSION_ID}/"}
    monkeypatch.setattr(native_host.sys, "platform", "darwin")
    assert "Library/Application Support/Google/Chrome/NativeMessagingHosts" in str(native_host.manifest_dir("chrome", tmp_path))


def test_the_extension_id_follows_from_the_key_in_its_manifest():
    """The ID in the host manifest must be the one Chrome derives, or Chrome refuses the connection."""
    import base64

    manifest = json.loads((native_host.extension_dir() / "manifest.json").read_text())
    digest = hashlib.sha256(base64.b64decode(manifest["key"])).hexdigest()[:32]
    assert "".join(chr(ord("a") + int(c, 16)) for c in digest) == native_host.EXTENSION_ID
    # As little reach as possible: nothing a page can talk to, one content script, on agent-auth's own page only, and no
    # site access until the person grants it on the options page (which is what lets the agent ask at all).
    assert sorted(manifest["permissions"]) == ["activeTab", "alarms", "nativeMessaging", "scripting"]
    assert sorted(manifest["optional_host_permissions"]) == ["http://*/*", "http://127.0.0.1/*", "http://localhost/*", "https://*/*"]
    from agent_auth.approvals import ask_page

    [script] = manifest["content_scripts"]
    assert script["matches"] == [f"http://127.0.0.1{ask_page.PATH}"] and "all_frames" not in script and "world" not in script
    for absent in ("host_permissions", "externally_connectable", "web_accessible_resources"):
        assert absent not in manifest


# -- the phone's answer, as the app really builds it ------------------------------------------


def test_phone_vector_fill_is_accepted_and_opens_in_the_browser(tmp_path):
    """protocol/testvectors: the broker's request, the app's answer, and the extension's key."""
    from agent_auth.approvals.devices import DeviceRegistry

    vectors = Path(__file__).parent.parent / "protocol" / "testvectors"
    broker = json.loads((vectors / "broker-v1.json").read_text())
    device = json.loads((vectors / "device-v1.json").read_text())
    if "fill" not in device:
        pytest.skip("device-v1.json has no fill vector yet (GEN_VECTORS=1 npx vitest run in apps/mobile)")
    registry = DeviceRegistry(tmp_path / "devices.json")
    registry.add("dev_test", "Test phone", device["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    signed = SignedFillRequest(request=broker["fill"]["request"], sig=broker["fill"]["sig"])
    answer = SignedFillDecision.model_validate(device["fill"])
    decision = fill.accept(signed, answer, registry, ANYONE, now=signed.request.created_at + 10)

    browser = Extension()
    raw = b64u_decode(broker["fill"]["browser_secret"])
    browser.key = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())
    card = json.loads(b64u_decode(broker["fill"]["browser_card"].split("#", 1)[1]))
    browser.pin = b64u_decode(card["pin"])
    assert card["enc_public_key"] == signed.request.browser.enc_public_key == signing.public_key_b64u(browser.key)
    assert browser.open(signed.request, decision, broker["fill"]["items"])["password"] == broker["fill"]["login"]


def test_only_what_policy_allows_is_offered_so_what_is_offered_can_be_asked_for(daemon_client, tmp_path):
    client, _ = daemon_client
    from agent_auth import daemon

    broker = daemon.core._broker()
    broker.policy = PolicyEngine.load(
        _policy(tmp_path, f'[site."{ORIGIN}"]\nfill_in_browser = true\nmethods = ["password"]\n')
    )
    listed = client.get("/browser/accounts", params={"url": f"{ORIGIN}/login"}).json()
    # The account also holds an authenticator seed, which this site may not use.
    assert listed["accounts"] == [{"label": "work", "methods": ["password"]}]


def test_a_code_from_the_phone_is_offered_where_no_login_is_stored(daemon_client, tmp_path):
    client, _ = daemon_client
    from agent_auth import daemon

    other = "https://codes.example"
    daemon.core._broker().policy = PolicyEngine.load(_policy(tmp_path, f'[site."{other}"]\nfill_in_browser = true\n'))
    listed = client.get("/browser/accounts", params={"url": f"{other}/verify"}).json()
    assert listed["accounts"] == [{"label": "code only", "methods": ["otp"]}]

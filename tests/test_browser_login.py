"""The whole path against a real Chromium and a fake site: detect, approve, type.

Skipped when no Chromium is available (set AGENT_AUTH_TEST_CHROMIUM).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.async_api import async_playwright

from agent_auth.approvals import signing
from agent_auth.approvals.models import AgentInfo, Method, Verdict
from agent_auth.approvals.service import ApprovalService
from agent_auth.auth.base import AuthContext, Challenge
from agent_auth.auth.detect import detect
from agent_auth.auth.orchestrator import Orchestrator
from agent_auth.auth.passkey import PasskeyMethod, VirtualAuthenticator, enroll
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import Account, PasswordLogin, Secret
from agent_auth.vault.memory import MemoryVault
from conftest import chromium_path
from fakesite import PASSWORD, SEED, USERNAME, Site
from realsites import RealSite
from test_approvals import FakeChannel

pytestmark = [pytest.mark.browser, pytest.mark.skipif(chromium_path() is None, reason="no Chromium available")]
AGENT = AgentInfo(client="test", session="demo")


@pytest.fixture
def site():
    s = Site()
    yield s
    s.close()


@pytest.fixture
async def page():
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
        page = await browser.new_page()
        yield page
        await browser.close()


def rig(site, devices, audit, respond):
    vault = MemoryVault()
    vault.set_password(site.origin, "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
    vault.set_totp(site.origin, "work", SEED)
    channel = FakeChannel(respond)
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    policy = PolicyEngine()
    return vault, channel, Orchestrator(vault=vault, policy=policy, approvals=approvals, audit=audit), policy


async def test_detection(site, page):
    for path, expected in [("/login", Challenge.PASSWORD), ("/login/totp", Challenge.TOTP), ("/home", Challenge.NONE)]:
        await page.goto(site.origin + path)
        assert await detect(page) is expected


ZOOM = ('<form><input type=text name=account id=email autocomplete=off placeholder="Enter email, Zoom Mail or phone number">'
        "<button>Next</button></form>")
FRAME = '<div style="{wrap}"><iframe src="https://www.google.com/recaptcha/enterprise/{src}" style="width:{w}px;height:{h}px;border:0"></iframe></div>'
BADGE = FRAME.format(wrap="position:fixed;right:-186px;bottom:14px;width:256px", src="anchor?k=x&size=invisible&cb=1", w=256, h=60)
PUZZLE = {"src": "bframe?k=x", "w": 400, "h": 580}


@pytest.mark.parametrize("extra, expected", [
    ("", Challenge.PASSWORD),
    # Only watching: the badge, and the puzzle kept ready out of sight, in the ways it is hidden.
    (BADGE + FRAME.format(wrap="visibility:hidden;position:absolute;top:-10000px", **PUZZLE), Challenge.PASSWORD),
    (FRAME.format(wrap="opacity:0", **PUZZLE), Challenge.PASSWORD),
    (FRAME.format(wrap="", src="bframe?k=x", w=0, h=0), Challenge.PASSWORD),
    # Asking: a box to tick, and the puzzle itself, with the badge still there.
    (FRAME.format(wrap="", src="anchor?k=x&size=normal", w=304, h=78), Challenge.CAPTCHA),
    (BADGE + FRAME.format(wrap="position:absolute;top:10px", **PUZZLE), Challenge.CAPTCHA),
])
async def test_only_a_captcha_in_sight_needs_a_person(page, extra, expected):
    await page.route("**/*", lambda r: r.fulfill(body="<!doctype html>" + (ZOOM + extra if "recaptcha" not in r.request.url else ""), content_type="text/html"))
    await page.goto("https://zoom.example/signin")
    assert await detect(page) is expected


@pytest.mark.parametrize("kind", ["tel", "number", "hidden", "waking", "keys", "paste", "ebay"])
async def test_a_code_goes_into_one_box_per_digit(page, devices, audit, phone, kind):
    site = RealSite()
    try:
        _, _, orchestrator, _ = rig(site, devices, audit, lambda r: phone.decide(r))
        await page.goto(f"{site.origin}/digits/{kind}")
        assert await detect(page) is Challenge.TOTP
        account = Account(origin=site.origin, label="work", has_password=True, has_totp=True)
        outcome = await orchestrator.login(session="demo", page=page, account=account, agent=AGENT)
        assert outcome.status == "signed_in", outcome
        assert len(site.attempts()) == 1, site.posts
    finally:
        site.close()


async def test_trusting_the_device_is_not_agreed_to_for_the_owner(page, devices, audit, phone):
    site = RealSite()
    try:
        _, _, orchestrator, _ = rig(site, devices, audit, lambda r: phone.decide(r))
        await page.goto(f"{site.origin}/trusting")
        account = Account(origin=site.origin, label="work", has_password=True, has_totp=True)
        outcome = await orchestrator.login(session="demo", page=page, account=account, agent=AGENT)
        assert outcome.status == "signed_in", outcome
        (_, form), = site.posts
        assert "trust" not in form and form["terms"] == "yes"
    finally:
        site.close()


async def test_password_then_totp_with_one_approval(site, page, devices, audit, phone):
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")

    assert outcome.status == "signed_in", outcome
    assert outcome.steps == ("password:advanced", "totp:advanced")
    assert page.url.endswith("/home")
    assert len(channel.delivered) == 1  # one tap covered both factors
    assert [m.value for m in channel.delivered[0].request.methods] == ["password", "totp"]
    # Nothing secret reached the outcome the agent sees, or the audit log.
    leaked = json.dumps(outcome.as_dict()) + audit._path.read_text()
    assert PASSWORD not in leaked and SEED.secret.reveal() not in leaked


async def test_denied_means_nothing_is_typed(site, page, devices, audit, phone):
    vault, _, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed, Verdict.DENY))
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "denied"
    assert site.posts == []


async def test_look_alike_origin_gets_no_secret(site, page, devices, audit, phone):
    """Same server reached as 127.0.0.1: a different origin from the pinned localhost."""
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(f"http://127.0.0.1:{site.port}/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "needs_human"
    assert site.posts == [] and channel.delivered == []  # not even a push


async def test_already_signed_in_asks_for_nothing(site, page, devices, audit, phone):
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(site.origin + "/home")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in" and channel.delivered == []


async def test_eight_sessions_signing_in_at_once(site, page, devices, audit, phone):
    """Several agents on one computer, each at its own page of the same busy browser."""
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    account = vault.accounts()[0]

    async def one(n: int):
        context = await page.context.browser.new_context()
        own = await context.new_page()
        await own.goto(site.origin + "/login")
        return await orchestrator.login(session=f"s{n}", page=own, account=account, agent=AGENT, reason="test")

    outcomes = await asyncio.gather(*(one(n) for n in range(8)))
    assert [o.status for o in outcomes] == ["signed_in"] * 8, outcomes
    assert len(channel.delivered) == 8


# -- passkeys -----------------------------------------------------------------


async def _enroll(site, page):
    await page.goto(site.origin + "/passkey")
    await page.evaluate("setTimeout(() => document.getElementById('register').click(), 300)")
    credential = await enroll(page, wait_ms=10_000)
    assert credential is not None and credential.rp_id == "localhost"
    return credential


async def test_passkey_enrol_then_sign_in(site, page, devices, audit):
    credential = await _enroll(site, page)

    # After enrolment the authenticator is gone, so the browser alone cannot sign in.
    await page.reload()
    await page.click("#login")
    await page.wait_for_timeout(1500)
    assert await page.title() != "asserted"  # Chrome waits for an authenticator that is not there

    vault = MemoryVault()
    vault.save_passkey(site.origin, "work", credential)
    account = vault.accounts()[0]
    assert account.passkey_rp_ids == ("localhost",)
    ctx = AuthContext(session="demo", page=page, origin=site.origin, account=account, vault=vault, policy=PolicyEngine())
    ctx.secrets = vault.unlock(site.origin, "work", [Method.PASSKEY], {})
    method = PasskeyMethod()
    assert method.available(ctx)

    await page.reload()
    await method.perform(ctx, Challenge.PASSKEY)
    assert await page.title() == "asserted"
    assertion = await page.evaluate("window.assertion")

    # Check the assertion the way a real site would.
    auth_data = base64.b64decode(assertion["authData"])
    client_data = base64.b64decode(assertion["clientDataJSON"])
    private = serialization.load_der_private_key(base64.b64decode(credential.private_key_pkcs8.reveal()), None)
    private.public_key().verify(
        base64.b64decode(assertion["signature"]),
        auth_data + hashlib.sha256(client_data).digest(),
        ec.ECDSA(hashes.SHA256()),
    )
    assert json.loads(client_data)["origin"] == site.origin  # the browser, not us, states the origin
    assert auth_data[:32] == hashlib.sha256(b"localhost").digest()
    assert auth_data[32] & 0x01 and auth_data[32] & 0x04  # user present, user verified
    assert vault.sign_count(credential.credential_id) >= 1  # counter carried back to the vault


async def test_passkey_key_does_not_linger_in_the_browser(site, page):
    credential = await _enroll(site, page)
    async with VirtualAuthenticator(page) as authenticator:
        await authenticator.load(credential)
        assert len(await authenticator.credentials()) == 1
    async with VirtualAuthenticator(page) as fresh:
        assert await fresh.credentials() == []


async def test_once_grant_is_not_shared_between_overlapping_logins(site, devices, audit, phone):
    """Two sessions log in to the same account at once: each needs its own approval."""
    import asyncio

    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
        pages = [await (await browser.new_context()).new_page() for _ in range(2)]
        for p in pages:
            await p.goto(site.origin + "/login")
        outcomes = await asyncio.gather(
            *(
                orchestrator.login(session=f"s{i}", page=p, account=vault.accounts()[0], agent=AgentInfo(client="t", session=f"s{i}"))
                for i, p in enumerate(pages)
            )
        )
        await browser.close()
    assert [o.status for o in outcomes] == ["signed_in", "signed_in"]
    assert sorted(r.request.agent.session for r in channel.delivered) == ["s0", "s1"]


async def test_login_from_the_encrypted_vault(site, page, devices, audit, phone, tmp_path):
    """The real arrangement end to end: ciphertext on disk, keys released by the phone's approval."""
    from agent_auth.vault.local import LocalVault

    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(site.origin, "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
    vault.set_totp(site.origin, "work", SEED)
    on_disk = (tmp_path / "vault.json").read_text()
    assert PASSWORD not in on_disk and SEED.secret.reveal() not in on_disk

    channel = FakeChannel(lambda signed: phone.decide(signed))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")

    assert outcome.status == "signed_in", outcome
    assert page.url.endswith("/home")
    (request,) = (d.request for d in channel.delivered)
    assert len(request.keys) == 2 and request.reply_key  # password and seed, one approval
    leaked = json.dumps(outcome.as_dict()) + audit._path.read_text() + request.model_dump_json()
    assert PASSWORD not in leaked and SEED.secret.reveal() not in leaked


async def test_a_phone_that_releases_no_keys_gets_no_login(site, page, devices, audit, phone, tmp_path):
    from agent_auth.vault.local import LocalVault

    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(site.origin, "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
    phone.release = lambda request: []
    channel = FakeChannel(lambda signed: phone.decide(signed))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")
    assert outcome.status != "signed_in" and page.url.endswith("/login")


async def test_passkey_only_account_signs_in_on_a_name_and_button_page(site, page, devices, audit, phone, tmp_path):
    """Found on webauthn.io: a name box plus "Authenticate", and an account that has only a passkey."""
    from agent_auth.vault.local import LocalVault

    credential = await _enroll(site, page)
    assert credential.user_name == "gabriel"  # recorded at enrolment, typed back at sign-in
    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.save_passkey(site.origin, "work", credential)
    channel = FakeChannel(lambda signed: phone.decide(signed))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)

    await page.goto(site.origin + "/signin")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in", outcome
    assert outcome.steps == ("passkey:advanced",) and page.url.endswith("/home")
    assert [m.value for m in channel.delivered[0].request.methods] == ["passkey"]
    assert vault.export()["items"].popitem()[1]["meta"]["sign_count"] >= 1


async def test_passkey_page_with_no_recognisable_button_hands_over_instead_of_looping(site, page, devices, audit, phone):
    credential = await _enroll(site, page)
    vault = MemoryVault()
    vault.save_passkey(site.origin, "work", credential)
    channel = FakeChannel(lambda signed: phone.decide(signed))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/signin")
    await page.evaluate("document.querySelector('button').textContent = 'Proceed'")
    import agent_auth.auth.passkey as passkey_mod

    passkey_mod.ASSERTION_WAIT_MS, saved = 1500, passkey_mod.ASSERTION_WAIT_MS
    try:
        outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    finally:
        passkey_mod.ASSERTION_WAIT_MS = saved
    assert outcome.status == "needs_human" and "passkey_button" in outcome.detail
    assert len(channel.delivered) == 1  # asked once, not once per retry

    # The site's recipe fixes it.
    from agent_auth.policy.engine import SitePolicy

    orchestrator.policy = PolicyEngine(sites={site.origin: SitePolicy(passkey_button="Proceed")})
    await page.goto(site.origin + "/signin")
    await page.evaluate("document.querySelector('button').textContent = 'Proceed'")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in", outcome


# -- pages that are slow to show what they are --------------------------------


async def test_page_that_draws_its_login_late_is_not_taken_for_signed_in(site, page, devices, audit, phone):
    """Found live: a look taken before the page drew itself said "already signed in"."""
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(site.origin + "/app", wait_until="domcontentloaded")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in" and outcome.steps, outcome
    assert page.url.endswith("/home") and len(channel.delivered) == 1


async def test_page_that_stays_blank_goes_to_the_human(site, page, devices, audit, phone, monkeypatch):
    import agent_auth.auth.detect as detect_mod

    monkeypatch.setattr(detect_mod, "SETTLE_MS", 900)
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(site.origin + "/blank")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "needs_human", outcome
    assert channel.delivered == []


async def test_passkey_is_presented_once_when_the_site_is_slow_to_accept_it(site, page, devices, audit, phone):
    """Found live: three signatures for one sign-in, because the form was still showing."""
    credential = await _enroll(site, page)
    vault = MemoryVault()
    vault.save_passkey(site.origin, "work", credential)
    channel = FakeChannel(lambda signed: phone.decide(signed))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/signin?slow=1")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in", outcome
    assert outcome.steps == ("passkey:advanced",) and page.url.endswith("/home")
    assert vault.accounts()[0] and len(channel.delivered) == 1


async def test_a_rejected_password_is_typed_once_and_then_it_stops(site, page, devices, audit, phone):
    # A stored password with a typo. Before this was guarded, the login typed
    # it again on every look at the page: six wrong passwords in one go, which
    # is how accounts get locked.
    vault, channel, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    vault.set_password(site.origin, "work", PasswordLogin(USERNAME, Secret(PASSWORD + "x")))
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")

    assert outcome.status == "needs_human", outcome
    assert "rejected" in outcome.detail and "not typed a second time" in outcome.detail
    assert outcome.steps == ("password:advanced", "password:needs_human")
    assert [path for path, _ in site.posts] == ["/login"]  # the site saw it exactly once
    assert len(channel.delivered) == 1  # and the phone was not asked again for it


async def test_a_wrong_authenticator_seed_gets_one_second_try_and_no_more(site, page, devices, audit, phone):
    from agent_auth.vault.base import TotpSeed

    vault, _, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    vault.set_totp(site.origin, "work", TotpSeed(Secret("GEZDGNBVGY3TQOJQ"), period=2))  # not this account's seed
    await page.goto(site.origin + "/login")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")

    assert outcome.status == "needs_human", outcome
    assert "two authenticator codes" in outcome.detail
    codes = [form["otp"] for path, form in site.posts if path == "/login/totp"]
    assert len(codes) == 2 and codes[0] != codes[1]  # the second try was a new code, never the same one again


async def test_a_password_box_that_arrives_late_beside_the_name_is_still_filled(site, page, devices, audit, phone):
    vault, _, orchestrator, _ = rig(site, devices, audit, lambda signed: phone.decide(signed))
    await page.goto(site.origin + "/reveal")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT, reason="test")

    assert outcome.status == "signed_in", outcome
    logins = [form for path, form in site.posts if path == "/login"]
    assert logins == [{"username": USERNAME, "password": PASSWORD}]  # one submission, with both

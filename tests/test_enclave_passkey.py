"""Enclave mode: the agent's passkey lives on the approver, which signs each challenge.

The approver here is conftest.EnclavePhone, a Python stand-in that follows the
same rules as the apps. The browser half runs in real Chromium against the
fake site, and every result is checked the way a site would check it.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.async_api import async_playwright

from agent_auth import webauthn as wa
from agent_auth.approvals import signing
from agent_auth.approvals.models import (
    AgentInfo,
    GrantScope,
    Method,
    SignedDecision,
    Verdict,
    WebAuthnOp,
    WebAuthnRequest,
    WebAuthnResult,
)
from agent_auth.approvals.service import ApprovalRejected, ApprovalService
from agent_auth.auth.base import AuthContext, Challenge, StepStatus
from agent_auth.auth.enclave_passkey import enrol
from agent_auth.auth.passkey import PasskeyMethod
from agent_auth.auth.orchestrator import Orchestrator
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import EnclavePasskey
from agent_auth.vault.local import LocalVault, validate
from conftest import EnclavePhone, Phone, add_approver, chromium_path
from fakesite import Site
from test_approvals import FakeChannel

AGENT = AgentInfo(client="test", session="demo")
browser = pytest.mark.skipif(chromium_path() is None, reason="no Chromium available")


@pytest.fixture
def phone() -> EnclavePhone:
    return EnclavePhone()


# -- byte formats -------------------------------------------------------------------


def test_client_data_is_what_chrome_writes():
    challenge = wa.b64u(bytes(range(32)))
    assert wa.client_data_json("webauthn.get", challenge, "https://github.com") == (
        b'{"type":"webauthn.get","challenge":"' + challenge.encode() + b'","origin":"https://github.com","crossOrigin":false}'
    )
    for bad in ("", "short", "not base64url!" * 4):
        with pytest.raises(wa.WebAuthnError):
            wa.client_data_json("webauthn.get", bad, "https://github.com")


def test_registration_data_round_trips():
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    data = wa.auth_data("github.com", wa.UP | wa.UV | wa.AT, 0, wa.attested_credential(b"\x07" * 32, point))
    parsed = wa.parse_auth_data(data)
    assert parsed.credential_id == b"\x07" * 32 and parsed.public_point == point and parsed.counter == 0
    wa.check_auth_data(parsed, "github.com", creating=True)
    with pytest.raises(wa.WebAuthnError):
        wa.check_auth_data(parsed, "evil.example", creating=True)
    with pytest.raises(wa.WebAuthnError):
        wa.check_auth_data(parsed, "github.com", creating=False)
    with pytest.raises(wa.WebAuthnError):
        wa.check_auth_data(wa.parse_auth_data(wa.auth_data("github.com", wa.UP)), "github.com", creating=False)
    # "none" attestation: the three keys in CTAP2 canonical order.
    obj = wa.attestation_object(data)
    assert obj.startswith(b"\xa3cfmtdnonegattStmt\xa0hauthDataX") or obj.startswith(b"\xa3cfmtdnonegattStmt\xa0hauthDataY")


def test_requests_without_a_ceremony_serialise_as_before(phone, devices, audit):
    """Older approver apps hash requests and sign decisions without the new field: it must be absent, not null."""
    service = ApprovalService(broker_id="b", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)
    signed = service.build_request(origin="https://x.example", account="a", methods=[Method.PASSWORD], agent=AGENT)
    assert "webauthn" not in signed.model_dump(mode="json")["request"]
    assert "webauthn" not in json.loads(signed.model_dump_json())["request"]
    decision = phone.decide(signed).decision
    assert "webauthn" not in decision.model_dump(mode="json")


# -- what the broker accepts --------------------------------------------------------


def _ceremony(service, holder="dev_test", op=WebAuthnOp.GET):
    data = wa.client_data_json("webauthn.get" if op is WebAuthnOp.GET else "webauthn.create", wa.b64u(bytes(32)), "https://x.example")
    return service.build_request(
        origin="https://x.example",
        account="a",
        methods=[Method.PASSKEY],
        agent=AGENT,
        max_ttl_s=3600,
        webauthn=WebAuthnRequest(op=op, device_id=holder, rp_id="x.example", client_data_json=wa.b64u(data)),
    )


def test_ceremony_requests_offer_no_standing_grant(devices, audit, phone):
    service = ApprovalService(broker_id="b", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)
    signed = _ceremony(service, op=WebAuthnOp.CREATE)
    assert signed.request.max_ttl_s == 0 and signed.request.keys == []
    with pytest.raises(ApprovalRejected):
        service.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=900))


def test_only_the_holder_can_approve_a_ceremony(tmp_path, audit):
    from agent_auth.approvals.devices import DeviceRegistry

    holder, other = EnclavePhone("dev_holder"), EnclavePhone("dev_other")
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add(holder.device_id, holder.name, holder.public_key, holder.enc_public_key)
    add_approver(devices, holder, other)  # a second approver counts once an existing one signs for it
    service = ApprovalService(broker_id="b", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)

    signed = _ceremony(service, holder="dev_holder", op=WebAuthnOp.CREATE)
    # Another approver signs an approval and even attaches a result of its own making.
    forged = Phone.decide(other, signed)
    fake = WebAuthnResult(credential_id="AAAA", authenticator_data="AAAA")
    decision = forged.decision.model_copy(update={"webauthn": fake})
    with pytest.raises(ApprovalRejected, match="holds this passkey"):
        service.accept(signed, SignedDecision(decision=decision, sig=signing.sign(other.key, decision.model_dump(mode="json"))))


def test_an_approval_without_the_result_is_refused(devices, audit, phone):
    service = ApprovalService(broker_id="b", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)
    signed = _ceremony(service, op=WebAuthnOp.CREATE)
    with pytest.raises(ApprovalRejected, match="without the passkey result"):
        service.accept(signed, Phone.decide(phone, signed))  # an app that does not know enclave mode


def test_a_result_nobody_asked_for_is_refused(devices, audit, phone):
    service = ApprovalService(broker_id="b", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)
    signed = service.build_request(origin="https://x.example", account="a", methods=[Method.PASSWORD], agent=AGENT)
    decision = phone.decide(signed).decision.model_copy(
        update={"webauthn": WebAuthnResult(credential_id="AAAA", authenticator_data="AAAA")}
    )
    with pytest.raises(ApprovalRejected, match="nobody asked for"):
        service.accept(signed, SignedDecision(decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json"))))


# -- the vault records only public facts ---------------------------------------------


def test_vault_keeps_no_secret_for_an_enclave_passkey(tmp_path, devices):
    vault = LocalVault(tmp_path / "vault.json", devices)
    passkey = EnclavePasskey(
        credential_id=wa.b64u(b"c" * 32), rp_id="x.example", user_handle=wa.b64u(b"u"), holder="dev_test",
        public_key=wa.b64u(b"\x04" + b"p" * 64), user_name="gabriel",
    )
    vault.save_enclave_passkey("https://x.example", "work", passkey)
    data = validate(vault.export())
    (item,) = data["items"].values()
    assert item["ct"] == "" and item["keys"] == {} and item["kind"] == "enclave_passkey"
    assert vault.enclave_passkeys("https://x.example", "work") == [passkey]
    assert vault.accounts()[0].passkey_rp_ids == ("x.example",)
    assert vault.key_requests("https://x.example", "work", [Method.PASSKEY]) == []  # nothing for a phone to release
    item["keys"]["dev_test"] = {"epk": "AA", "ct": "AA"}
    with pytest.raises(ValueError):
        validate(data)
    assert vault.remove("https://x.example", "work", "passkey") == 1


# -- in a real browser ---------------------------------------------------------------


@pytest.fixture
def site():
    s = Site()
    yield s
    s.close()


@pytest.fixture
async def page():
    async with async_playwright() as pw:
        b = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
        page = await b.new_page()
        yield page
        await b.close()


def _rig(tmp_path, devices, audit, phone, respond=None):
    vault = LocalVault(tmp_path / "vault.json", devices)
    channel = FakeChannel(respond or (lambda signed: phone.decide(signed)))
    approvals = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
    )
    return vault, channel, approvals


async def _enrol(site, page, vault, approvals, audit, phone):
    await page.goto(site.origin + "/passkey")
    await page.evaluate("setTimeout(() => document.getElementById('register').click(), 300)")
    passkey = await enrol(
        page, origin=site.origin, account="work", holder=phone.device_id, existing=[],
        approvals=approvals, audit=audit, wait_s=10,
    )
    assert passkey is not None
    vault.save_enclave_passkey(site.origin, "work", passkey)
    return passkey


@browser
async def test_enrol_then_sign_in_with_the_key_on_the_approver(site, page, tmp_path, devices, audit, phone):
    vault, channel, approvals = _rig(tmp_path, devices, audit, phone)
    passkey = await _enrol(site, page, vault, approvals, audit, phone)

    # What the site received at registration: a credential it can verify and store.
    assert await page.title() == "registered"
    reg = await page.evaluate("window.registration")
    assert reg["isCredential"] and reg["id"] == passkey.credential_id
    assert reg["json"]["response"]["publicKeyAlgorithm"] == -7
    spki = serialization.load_der_public_key(base64.b64decode(reg["publicKey"]))
    client_data = json.loads(base64.b64decode(reg["clientDataJSON"]))
    assert client_data["type"] == "webauthn.create" and client_data["origin"] == site.origin
    create_request = channel.delivered[0].request
    assert create_request.webauthn.op is WebAuthnOp.CREATE and create_request.webauthn.user_name == "gabriel"
    assert passkey.user_name == "gabriel" and passkey.rp_id == "localhost"

    # Nothing secret was stored on this computer.
    (item,) = vault.export()["items"].values()
    assert item["ct"] == "" and item["keys"] == {}

    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)
    await page.goto(site.origin + "/signin")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "signed_in", outcome
    assert outcome.steps == ("passkey:advanced",) and page.url.endswith("/home")

    get_request = channel.delivered[-1].request
    assert get_request.webauthn.op is WebAuthnOp.GET and get_request.max_ttl_s == 0
    assert get_request.webauthn.credential_ids == [passkey.credential_id]
    assert get_request.keys == []


@browser
async def test_signature_verifies_as_a_site_would_check_it(site, page, tmp_path, devices, audit, phone):
    vault, _, approvals = _rig(tmp_path, devices, audit, phone)
    await _enrol(site, page, vault, approvals, audit, phone)
    reg = await page.evaluate("window.registration")
    public = serialization.load_der_public_key(base64.b64decode(reg["publicKey"]))

    # The bare passkey page has no login wall for the orchestrator to find, so drive the method itself.
    await page.goto(site.origin + "/passkey")
    ctx = AuthContext(
        session="demo", page=page, origin=site.origin, account=vault.accounts()[0], vault=vault,
        policy=PolicyEngine(), approvals=approvals, agent=AGENT,
    )
    method = PasskeyMethod()
    assert method.asks_own_approval(ctx)
    result = await method.perform(ctx, Challenge.PASSKEY)
    assert result.status is StepStatus.ADVANCED, result
    assert await page.title() == "asserted"
    assertion = await page.evaluate("window.assertion")
    auth_data = base64.b64decode(assertion["authData"])
    client_data = base64.b64decode(assertion["clientDataJSON"])
    public.verify(
        base64.b64decode(assertion["signature"]), auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
    )
    assert json.loads(client_data) == {
        "type": "webauthn.get",
        "challenge": wa.b64u(b"0123456789abcdef0123456789abcdef"),
        "origin": site.origin,
        "crossOrigin": False,
    }
    assert auth_data[:32] == hashlib.sha256(b"localhost").digest() and auth_data[32] == wa.UP | wa.UV
    assert assertion["isCredential"] and base64.b64decode(assertion["userHandle"]) == bytes([1, 2, 3, 4])
    assert assertion["json"]["response"]["signature"] == wa.b64u(base64.b64decode(assertion["signature"]))

    # And afterwards the page has the browser's own WebAuthn back.
    assert "native code" in await page.evaluate("navigator.credentials.get.toString()")


@browser
async def test_a_deny_on_the_approver_signs_nothing(site, page, tmp_path, devices, audit, phone):
    vault, _, approvals = _rig(tmp_path, devices, audit, phone)
    await _enrol(site, page, vault, approvals, audit, phone)
    orchestrator = Orchestrator(
        vault=vault, policy=PolicyEngine(),
        approvals=ApprovalService(
            broker_id="brk_test", key=signing.generate_private_key(), devices=devices,
            channels=[FakeChannel(lambda signed: phone.decide(signed, Verdict.DENY))], audit=audit,
        ),
        audit=audit,
    )
    await page.goto(site.origin + "/signin")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "denied", outcome
    assert await page.title() == "error:NotAllowedError" and page.url.endswith("/signin")


@browser
async def test_the_approver_refuses_a_ceremony_for_another_origin(site, page, tmp_path, devices, audit, phone):
    """A broker that lies about the origin in clientDataJSON gets no signature."""
    vault, _, approvals = _rig(tmp_path, devices, audit, phone)
    await _enrol(site, page, vault, approvals, audit, phone)

    def tamper(signed):
        request = signed.request
        lie = wa.client_data_json("webauthn.get", wa.b64u(bytes(32)), "https://bank.example")
        request = request.model_copy(update={"webauthn": request.webauthn.model_copy(update={"client_data_json": wa.b64u(lie)})})
        return phone.decide(type(signed)(request=request, sig=signing.sign(approvals._key, request.model_dump(mode="json"))))

    lying = ApprovalService(broker_id="brk_test", key=approvals._key, devices=devices, channels=[], audit=audit)
    lying._channels = [FakeChannel(tamper)]
    orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=lying, audit=audit)
    await page.goto(site.origin + "/signin")
    outcome = await orchestrator.login(session="demo", page=page, account=vault.accounts()[0], agent=AGENT)
    assert outcome.status == "denied" and phone.refusals and not page.url.endswith("/home")


@browser
async def test_a_page_on_another_origin_cannot_use_the_passkey(site, page, tmp_path, devices, audit, phone):
    vault, channel, approvals = _rig(tmp_path, devices, audit, phone)
    passkey = await _enrol(site, page, vault, approvals, audit, phone)
    asked = len(channel.delivered)
    other = site.origin.replace("localhost", "127.0.0.1")
    from agent_auth.auth.enclave_passkey import EnclaveRefused, answer_get
    from agent_auth.auth.webauthn_bridge import WebAuthnBridge

    await page.goto(other + "/passkey")
    async with WebAuthnBridge(page) as bridge:
        await page.evaluate("setTimeout(() => document.getElementById('login').click(), 100)")
        call = await bridge.next_call(5, "get")
        assert call is not None and call.origin == other
        with pytest.raises(EnclaveRefused):
            await answer_get(
                bridge, call, origin=site.origin, account="work", passkeys=[passkey],
                approvals=approvals, agent=AGENT, reason="",
            )
    await page.wait_for_timeout(200)
    assert await page.title() == "error:NotAllowedError"
    assert len(channel.delivered) == asked  # the approver was never asked


@browser
async def test_a_request_the_page_withdrew_is_skipped(site, page):
    """A page that cancels one request and starts another gets the new one answered, not the old."""
    from agent_auth.auth.webauthn_bridge import WebAuthnBridge

    await page.goto(site.origin + "/passkey")
    async with WebAuthnBridge(page) as bridge:
        await page.evaluate(
            """() => {
              const c = new AbortController();
              const opts = (signal) => ({signal, publicKey: {challenge: new Uint8Array(32), rpId: "localhost"}});
              navigator.credentials.get(opts(c.signal)).catch(() => {});
              c.abort();
              navigator.credentials.get(opts(undefined)).catch(() => {});
            }"""
        )
        await page.wait_for_timeout(200)
        call = await bridge.next_call(2, "get")
        assert call is not None and call.id == 2

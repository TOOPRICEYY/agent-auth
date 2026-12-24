"""A passkey for a page in the person's own Chrome: the broker signs, the phone approves, the key stays here."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import agent_auth
from agent_auth import PORT
from agent_auth.approvals.agent_fill import AgentFills
from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.approvals.models import Verdict
from agent_auth.approvals.service import ApprovalService
from agent_auth.auth.webauthn import WebAuthnError, assertion, credential_id_b64u
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasskeyCredential, Secret
from conftest import both_roles
from test_browser_fill import ANYONE, BROKER_KEY, ORIGIN, Channel, _policy, extension, vault  # noqa: F401

RP_ID = "example.com"
CHALLENGE = b64u_encode(bytes(range(32)))


def make_passkey(rp_id: str = RP_ID) -> tuple[PasskeyCredential, ec.EllipticCurvePublicKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    credential = PasskeyCredential(
        credential_id=base64.b64encode(b"\x01" * 16).decode(),
        rp_id=rp_id,
        user_handle=base64.b64encode(b"user-1").decode(),
        private_key_pkcs8=Secret(base64.b64encode(pkcs8).decode()),
        sign_count=4,
    )
    return credential, key.public_key()


def verify(public: ec.EllipticCurvePublicKey, signed: dict) -> None:
    data = b64u_decode(signed["authenticatorData"]) + hashlib.sha256(b64u_decode(signed["clientDataJSON"])).digest()
    public.verify(b64u_decode(signed["signature"]), data, ec.ECDSA(hashes.SHA256()))


# -- the assertion itself ---------------------------------------------------------------


def test_the_assertion_names_the_approved_origin_and_relying_party_and_verifies():
    credential, public = make_passkey()
    signed = assertion(credential, origin=ORIGIN, rp_id=RP_ID, challenge_b64u=CHALLENGE, sign_count=5)
    verify(public, signed)
    client = json.loads(b64u_decode(signed["clientDataJSON"]))
    assert client == {"type": "webauthn.get", "challenge": CHALLENGE, "origin": ORIGIN, "crossOrigin": False}
    auth = b64u_decode(signed["authenticatorData"])
    assert auth[:32] == hashlib.sha256(RP_ID.encode()).digest()
    assert auth[32] == 0x05  # user present and verified: the phone's approval
    assert struct.unpack(">I", auth[33:37]) == (5,) and len(auth) == 37
    assert signed["id"] == credential_id_b64u(credential) == b64u_encode(b"\x01" * 16)
    assert b64u_decode(signed["userHandle"]) == b"user-1"


def test_the_assertion_refuses_another_site_and_a_strange_challenge():
    credential, _ = make_passkey()
    with pytest.raises(WebAuthnError, match="another site"):
        assertion(credential, origin="https://evil.example", rp_id="evil.example", challenge_b64u=CHALLENGE, sign_count=1)
    for challenge in ("not base64!", b64u_encode(b"short")):
        with pytest.raises(WebAuthnError):
            assertion(credential, origin=ORIGIN, rp_id=RP_ID, challenge_b64u=challenge, sign_count=1)


# -- the daemon: the extension brings the page's question -----------------------------------


@pytest.fixture
async def rig(tmp_path, monkeypatch, devices, audit, phone, vault):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon
    from agent_auth.approvals import agent_fill

    monkeypatch.setattr(agent_fill, "COLLECT_S", 0.6)
    credential, public = make_passkey()
    vault.save_passkey(ORIGIN, "work", credential)
    r = SimpleNamespace(public=public, credential=credential, verdict=Verdict.APPROVE)
    r.channel = Channel(lambda signed: phone.decide(signed, r.verdict))
    wishes = AgentFills(tmp_path / "agent-fill-blocked.json", audit)
    approvals = ApprovalService(broker_id="brk_test", key=BROKER_KEY, devices=devices, channels=[r.channel], audit=audit)

    def load(text=f'[site."{ORIGIN}"]\nfill_in_browser = true\n'):
        r.broker = SimpleNamespace(
            policy=PolicyEngine.load(_policy(tmp_path, text)), vault=vault, audit=audit, devices=devices,
            agent_fills=wishes, approvals=approvals,
        )

    r.load = load
    load()
    monkeypatch.setattr(daemon.core, "_broker", lambda: r.broker)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=daemon.app), base_url=f"http://127.0.0.1:{PORT}",
                                 auth=both_roles()) as client:
        r.http = client

        async def wish(**body):
            r.asking = asyncio.create_task(
                client.post("/browser/agent-fill", json={"url": f"{ORIGIN}/signin", "fill": "passkey", "reason": "R", **body})
            )
            return (await client.get("/browser/agent-fill/next", params={"wait": 2})).json()["wish"]

        async def page_asks(wish_id, **body):
            ask = {"url": f"{ORIGIN}/signin", "agent_request": wish_id, "challenge": CHALLENGE, "rp_id": RP_ID, **body}
            return (await client.post("/browser/passkey", json=ask)).json()

        r.wish, r.page_asks = wish, page_asks
        yield r


async def test_the_phone_approves_and_the_page_gets_a_signature_for_its_own_site(rig, audit, vault):
    wish = await rig.wish()
    assert (wish["kind"], wish["account"], wish["methods"]) == ("passkey", "work", ["passkey"])
    answer = await rig.page_asks(wish["id"], allow=[credential_id_b64u(rig.credential)], tab_title="Sign in")
    assert answer["status"] == "approved", answer
    verify(rig.public, answer["credential"])
    assert json.loads(b64u_decode(answer["credential"]["clientDataJSON"]))["origin"] == ORIGIN
    # What the phone was shown: an ordinary passkey sign-in, said to be the agent's, in the person's Chrome.
    [signed] = rig.channel.delivered
    assert [m.value for m in signed.request.methods] == ["passkey"] and signed.request.max_ttl_s == 0
    assert signed.request.agent.client == "chrome-extension" and "Asked by the agent" in signed.request.reason
    # The count moved on in the vault before the signature left.
    assert struct.unpack(">I", b64u_decode(answer["credential"]["authenticatorData"])[33:37]) == (5,)
    assert [e for e in audit.tail(200) if e["event"] == "passkey.signed"][-1]["asked_by"] == "agent"
    # The private key is nowhere in what crossed.
    assert rig.credential.private_key_pkcs8.reveal() not in json.dumps(answer)
    # One approval, one signature: the same request cannot be claimed again.
    assert (await rig.page_asks(wish["id"]))["status"] == "refused"
    rig.asking.cancel()


async def test_a_page_asking_for_another_sites_passkey_never_reaches_the_phone(rig):
    wish = await rig.wish()
    answer = await rig.page_asks(wish["id"], rp_id="evil.example")
    assert answer["status"] == "rejected" and rig.channel.delivered == []
    ended = (await rig.asking).json()
    assert ended["status"] == "rejected"


async def test_a_page_wanting_a_passkey_the_agent_does_not_hold_gets_nothing(rig):
    wish = await rig.wish()
    answer = await rig.page_asks(wish["id"], allow=[b64u_encode(b"someone else's")])
    assert answer["status"] == "refused" and "credential" not in answer
    assert (await rig.asking).json()["status"] == "refused"


async def test_a_deny_on_the_phone_signs_nothing(rig):
    rig.verdict = Verdict.DENY
    wish = await rig.wish()
    answer = await rig.page_asks(wish["id"])
    assert answer["status"] == "denied" and "credential" not in answer
    assert (await rig.asking).json()["status"] == "denied"


async def test_where_the_owner_said_no_or_nothing_is_stored_the_phone_never_rings(rig):
    ask = lambda **b: rig.http.post("/browser/agent-fill", json={"url": f"{ORIGIN}/", "fill": "passkey", **b})  # noqa: E731
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\nagent_fill = false\n')
    assert (await ask()).json()["status"] == "off"
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\nmethods = ["password"]\n')
    assert "passkeys" in (await ask()).json()["detail"]
    rig.load()
    assert (await ask(account="nobody")).json()["status"] == "refused"
    # A question for a request nobody made is refused too.
    assert (await rig.page_asks("made-up"))["status"] == "refused"
    assert rig.channel.delivered == []


async def test_the_sites_own_passkey_button_wording_goes_to_chrome_with_the_request(rig):
    rig.load(f'[site."{ORIGIN}"]\nfill_in_browser = true\npasskey_button = "Proceed"\n')
    wish = await rig.wish()
    assert wish["kind"] == "passkey" and wish["button"] == "Proceed"
    rig.asking.cancel()
    rig.load()
    await asyncio.sleep(0)

"""Cross-language vectors: what the phone (TypeScript) signs, the broker (Python) accepts.

protocol/testvectors/broker-v1.json is written by protocol/gen.py and checked by
the app's tests; device-v1.json is written by the app's tests and checked here.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_auth.approvals import signing
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals.canonical import b64u_decode, canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import GrantScope, SignedDecision, SignedRequest
from agent_auth.approvals.service import ApprovalService

VECTORS = Path(__file__).parent.parent / "protocol" / "testvectors"
broker = json.loads((VECTORS / "broker-v1.json").read_text())
device = json.loads((VECTORS / "device-v1.json").read_text())


def test_broker_vector_is_self_consistent():
    assert canonical_bytes(broker["request"]).decode() == broker["canonical"]
    assert sha256_b64u(broker["canonical"].encode()) == broker["request_hash"]
    assert signing.verify(broker["broker_public_key"], broker["request"], broker["sig"])


def test_phone_signature_verifies_in_python():
    assert signing.verify(device["device_public_key"], device["decision"], device["sig"])
    assert device["decision"]["request_hash"] == broker["request_hash"]


def _key(name: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b64u_decode(broker[name]), "big"), ec.SECP256R1())


def test_phone_released_key_opens_in_python():
    """The phone opened a box Python sealed and re-sealed it; Python opens that."""
    (released,) = device["decision"]["keys"]
    box = sealed.SealedBox(epk=released["epk"], ct=released["ct"])
    info = sealed.reply_key_info(broker["request"]["id"], released["item"])
    assert sealed.open_box(_key("reply_secret"), box, info) == b64u_decode(broker["item_key"])


def test_broker_accepts_the_phone_decision(tmp_path, audit):
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add("dev_test", "Test phone", device["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    svc = ApprovalService(
        broker_id="brk_test",
        key=signing.generate_private_key(),
        devices=devices,
        channels=[],
        audit=audit,
        clock=lambda: broker["request"]["created_at"] + 20,
    )
    # The vector's request was built outside this service, so hand it the reply key.
    svc._reply_keys[broker["request"]["id"]] = _key("reply_secret")
    grant = svc.accept(
        SignedRequest(request=broker["request"], sig=broker["sig"]),
        SignedDecision(decision=device["decision"], sig=device["sig"]),
    )
    assert grant.scope is GrantScope.TIMED
    assert grant.expires_at == broker["request"]["created_at"] + 20 + 900
    assert grant.keys == {"itm_test": b64u_decode(broker["item_key"])}
    assert broker["item_key"] not in repr(grant) and "itm_test" not in repr(grant)


def test_phone_passkey_signature_verifies_and_is_accepted(tmp_path, audit):
    """Enclave mode: the phone's sign-in result passes the broker's checks and a site's."""
    from agent_auth import webauthn as wa

    vectors = broker["webauthn"]
    answer = json.loads((VECTORS / "device-webauthn-v1.json").read_text())
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add("dev_test", "Test phone", answer["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    svc = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit,
        clock=lambda: vectors["get"]["request"]["created_at"] + 20,
    )
    grant = svc.accept(
        SignedRequest(request=vectors["get"]["request"], sig=vectors["get"]["sig"]),
        SignedDecision(decision=answer["decision"], sig=answer["sig"]),
    )
    result = grant.webauthn
    assert result.authenticator_data == vectors["get"]["authenticator_data"]
    auth = wa.unb64u(result.authenticator_data)
    wa.check_auth_data(wa.parse_auth_data(auth), "github.com", creating=False)
    client_data = wa.unb64u(vectors["get"]["request"]["webauthn"]["client_data_json"])
    wa.verify_assertion(wa.unb64u(vectors["passkey_public_key"]), auth, client_data, wa.unb64u(result.signature))


def test_created_passkey_vector_parses():
    from agent_auth import webauthn as wa

    vectors = broker["webauthn"]
    parsed = wa.parse_auth_data(wa.unb64u(vectors["create"]["authenticator_data"]))
    wa.check_auth_data(parsed, "github.com", creating=True)
    assert wa.b64u(parsed.credential_id) == vectors["credential_id"]
    assert wa.b64u(parsed.public_point) == vectors["passkey_public_key"]

"""Cross-language vectors: what the phone (TypeScript) signs, the broker (Python) accepts.

protocol/testvectors/broker-v1.json is written by protocol/gen.py and checked by
the app's tests; device-v1.json is written by the app's tests and checked here.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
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


def test_broker_accepts_the_phone_decision(tmp_path, audit):
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add("dev_test", "Test phone", device["device_public_key"])
    svc = ApprovalService(
        broker_id="brk_test",
        key=signing.generate_private_key(),
        devices=devices,
        channels=[],
        audit=audit,
        clock=lambda: broker["request"]["created_at"] + 20,
    )
    grant = svc.accept(
        SignedRequest(request=broker["request"], sig=broker["sig"]),
        SignedDecision(decision=device["decision"], sig=device["sig"]),
    )
    assert grant.scope is GrantScope.TIMED
    assert grant.expires_at == broker["request"]["created_at"] + 20 + 900

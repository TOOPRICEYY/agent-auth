"""Cross-language: admin calls the app (TypeScript) builds, the broker (Python) accepts."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.admin_api import admin_for
from agent_auth.admin_api.core import AdminAPI, ReadSession
from agent_auth.admin_api.models import SignedAdminResult
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_decode
from agent_auth.state import load_broker

VECTORS = Path(__file__).parent.parent / "protocol" / "testvectors"
broker_v = json.loads((VECTORS / "broker-admin-v1.json").read_text())
device_v = json.loads((VECTORS / "device-admin-v1.json").read_text())


def _key(b64: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b64u_decode(b64), "big"), ec.SECP256R1())


def _api(tmp_path) -> AdminAPI:
    (tmp_path / "broker_transport_key.pem").write_bytes(signing.private_key_to_pem(_key(broker_v["transport_secret"])))
    broker = load_broker(tmp_path)
    broker.broker_id = "brk_test"
    broker.devices.add("dev_test", "Test phone", device_v["device_public_key"], device_v["device_public_key"])
    api = admin_for(broker)
    api.clock = lambda: device_v["now"]
    return api


def _open(api, out: dict, secret: str) -> dict:
    signed = SignedAdminResult.model_validate(out)
    assert signing.verify(signing.public_key_b64u(api.broker.key), signed.result.model_dump(mode="json"), signed.sig)
    box = sealed.SealedBox(epk=signed.result.box.epk, ct=signed.result.box.ct)
    return json.loads(sealed.open_box(_key(secret), box, sealed.admin_result_info(signed.result.call_id)))


def test_transport_key_matches(tmp_path):
    assert _api(tmp_path).transport_key == broker_v["transport_public_key"]


def test_phone_session_open_is_accepted(tmp_path):
    api = _api(tmp_path)
    out = _open(api, api.dispatch(device_v["session_open"], "relay"), device_v["reply_secret"])
    assert out["ok"], out
    assert out["data"]["transport_key"] == broker_v["transport_public_key"]


def test_phone_sealed_write_is_accepted(tmp_path):
    api = _api(tmp_path)
    out = _open(api, api.dispatch(device_v["write"], "relay"), device_v["reply_secret"])
    assert out["ok"], out
    assert api.broker.devices.get("dev_test").label == "work – “Gabriel”"


def test_phone_session_read_is_accepted(tmp_path):
    api = _api(tmp_path)
    api.sessions["SESSION"] = ReadSession("SESSION", "dev_test", device_v["read_public_key"], device_v["now"] + 600)
    out = _open(api, api.dispatch(device_v["read"], "relay"), device_v["read_secret"])
    assert out["ok"] and out["data"]["devices"][0]["device_id"] == "dev_test"

"""Imports the phone reads from a password manager and encrypts itself (admin_api/import_ops.py).

The items come from the app's own code (protocol/testvectors/device-import-v1.json,
written by apps/mobile/src/__tests__/import.test.ts), so these tests also pin
the two languages to each other.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_auth import sealed, state
from agent_auth.admin_api import admin_for
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.approvals.models import Method
from agent_auth.policy.engine import PolicyEngine, SitePolicy, origin_of
from agent_auth.vault.base import PasswordLogin, Secret, TotpSeed
from conftest import Phone
from test_admin_mac_ops import MacApp, ok, refused

VECTOR = json.loads((Path(__file__).parent.parent / "protocol" / "testvectors" / "device-import-v1.json").read_text())
SITE, LABEL = "https://github.com", "gábe “work”"
ALL = [Method.PASSWORD, Method.TOTP, Method.PASSKEY]


def _key(b64: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b64u_decode(b64), "big"), ec.SECP256R1())


def _phone(device_id: str, name: str) -> Phone:
    phone = Phone(device_id, name)
    keys = VECTOR["devices"][device_id]
    phone.key, phone.enc_key = _key(keys["sign"]), _key(keys["enc"])
    phone.public_key, phone.enc_public_key = signing.public_key_b64u(phone.key), signing.public_key_b64u(phone.enc_key)
    return phone


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.setattr("agent_auth.sync.admin.sync_quietly", lambda home: None)
    broker = state.load_broker(tmp_path)
    phone, mac = _phone("dev_phone", "iPhone"), _phone("dev_mac", "Mac mini")
    broker.devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    signed = VECTOR["mac_record"]  # the phone's own signature for the Mac, made in TypeScript
    broker.devices.add(mac.device_id, mac.name, mac.public_key, mac.enc_public_key, "mac", signed["machine_id"])
    broker.devices.endorse(mac.device_id, "dev_phone", signed["endorsed_at"], signed["endorsement_sig"])
    api = admin_for(broker)
    app = MacApp(phone, broker.broker_id)
    app.open_session(api)
    return broker, api, app, phone, mac


def items() -> dict:
    return copy.deepcopy(VECTOR["items"])


def send(api, app, what: dict, **args) -> dict:
    return app.write(api, "vault.import_sealed", {"items": what, "source": "Passwords", **args})


def open_all(broker, device: Phone, origin=SITE, label=LABEL):
    keys = {
        w.item: sealed.open_box(device.enc_key, sealed.SealedBox(epk=w.epk, ct=w.ct), sealed.vault_key_info(origin, label, w.item))
        for w in broker.vault.key_requests(origin, label, ALL)
        if w.device_id == device.device_id
    }
    return broker.vault.unlock(origin, label, ALL, keys)


def test_what_the_phone_sealed_is_stored_and_opens_for_each_approver(rig):
    broker, api, app, phone, mac = rig
    assert ok(send(api, app, items()))["counts"] == {"password": 1, "totp": 1, "passkey": 1, "skipped": 0}
    for device in (phone, mac):
        out = open_all(broker, device)
        assert (out.password.username, out.password.password.reveal()) == (LABEL, 'p"w\\ü😀')
        assert out.totp is None  # no approval gives the computer the authenticator seed
        (passkey,) = out.passkeys
        assert passkey.rp_id == "github.com" and passkey.user_name == LABEL
        # Byte for byte the PKCS#8 this side writes, and the site's key.
        import base64

        der = base64.b64decode(passkey.private_key_pkcs8.reveal())
        key = serialization.load_der_private_key(der, password=None)
        assert key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) == der
        point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        assert b64u_encode(point) == VECTOR["site_public_key"]


def test_the_authenticator_seed_opens_on_the_phone_alone(rig):
    broker, api, app, phone, mac = rig
    ok(send(api, app, items()))
    (c,) = broker.vault.phone_codes(SITE, LABEL)
    assert c.device_id == phone.device_id
    # Sealed by the app's code, opened with this side's: the two agree on the purpose and the context.
    key = sealed.open_box(phone.enc_key, sealed.SealedBox(epk=c.epk, ct=c.ct), sealed.code_key_info(SITE, LABEL, c.item))
    raw = b64u_decode(c.data)
    seed = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], sealed.item_info(SITE, LABEL, c.item)))
    assert seed == {"secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "digits": 6, "period": 30, "algorithm": "SHA1"}


def test_a_seed_for_the_phone_is_not_taken_with_a_macs_key_on_it(rig):
    broker, api, app, _, mac = rig
    bad = items()
    seed = next(v for v in bad.values() if v["kind"] == "phone_totp")
    seed["keys"]["dev_mac"] = next(iter(seed["keys"].values()))
    assert refused(send(api, app, bad)) == "bad_args" and broker.vault.export()["items"] == {}


def test_codes_saved_the_older_way_can_be_taken_back_by_the_phone(rig):
    broker, api, app, phone, mac = rig
    broker.vault.set_totp(SITE, LABEL, TotpSeed(Secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")))
    got = ok(app.ask(api, "vault.saved_codes", {}))
    (row,) = got["codes"]
    assert (row["origin"], row["account"], got["total"], got["more"]) == (SITE, LABEL, 1, False)
    sealed.open_box(phone.enc_key, sealed.SealedBox(epk=row["epk"], ct=row["ct"]), sealed.vault_key_info(SITE, LABEL, row["item"]))
    new = {i: v for i, v in items().items() if v["kind"] == "phone_totp"}
    assert ok(send(api, app, new, replace=True))["counts"]["totp"] == 1
    assert ok(app.ask(api, "vault.saved_codes", {}))["codes"] == []
    (account,) = broker.vault.accounts()
    assert account.has_phone_code and not account.has_totp and row["item"] not in broker.vault.export()["items"]


def test_nothing_readable_is_kept_or_logged(rig):
    broker, api, app, *_ = rig
    ok(send(api, app, items()))
    on_disk = "".join(p.read_text() for p in broker.home.glob("*.json*"))
    assert "GEZDGNBV" not in on_disk and 'p\\"w' not in on_disk
    entry = [e for e in broker.audit.tail(5) if e["event"] == "vault.imported"][-1]
    assert entry["origin"] == SITE and entry["kinds"] == ["passkey", "password", "totp"] and entry["source"] == "Passwords, from iPhone"


def test_sending_the_same_items_again_changes_nothing(rig):
    broker, api, app, *_ = rig
    ok(send(api, app, items(), replace=True))
    before = broker.vault.export()
    assert ok(send(api, app, items(), replace=True))["counts"]["password"] == 1
    assert broker.vault.export() == before


def test_existing_logins_are_kept_unless_replaced(rig):
    broker, api, app, phone, _ = rig
    broker.vault.set_password(SITE, LABEL, PasswordLogin("old", Secret("old-password")))
    assert ok(send(api, app, items()))["counts"] == {"password": 0, "totp": 1, "passkey": 1, "skipped": 1}
    assert open_all(broker, phone).password.password.reveal() == "old-password"
    only = {i: v for i, v in items().items() if v["kind"] == "password"}
    assert ok(send(api, app, only, replace=True))["counts"]["password"] == 1
    assert open_all(broker, phone).password.password.reveal() == 'p"w\\ü😀'


def test_a_passkey_already_here_is_not_stored_twice(rig):
    broker, api, app, *_ = rig
    ok(send(api, app, items()))
    again = {("itm_" + "z" * 16): v for v in items().values() if v["kind"] == "passkey"}
    assert ok(send(api, app, again))["counts"] == {"password": 0, "totp": 0, "passkey": 0, "skipped": 1}
    assert len(broker.vault.export()["items"]) == 3


def test_targets_carry_what_the_phone_needs_to_check_each_approver(rig):
    broker, api, app, *_ = rig
    ok(send(api, app, items()))
    out = ok(app.ask(api, "vault.import_targets", {"origins": [SITE, "https://new.example"]}))
    mac = next(a for a in out["approvers"] if a["device_id"] == "dev_mac")
    assert {k: mac[k] for k in mac if k != "label"} == {k: v for k, v in VECTOR["mac_record"].items() if k != "label"}
    assert out["sites"][SITE]["stored"] == [{"label": LABEL, "kinds": ["passkey", "password", "totp"]}]
    assert out["sites"]["https://new.example"] == {"approvers": ["dev_mac", "dev_phone"], "blocked": False, "stored": []}


def test_policy_decides_who_a_site_goes_to(rig):
    broker, api, app, *_ = rig
    broker.policy.replace_with(PolicyEngine(sites={SITE: SitePolicy(approvers=frozenset({"phone"}))}))
    assert ok(app.ask(api, "vault.import_targets", {"origins": [SITE]}))["sites"][SITE]["approvers"] == ["dev_phone"]
    assert refused(send(api, app, items())) == "approvers_changed"
    assert broker.vault.export()["items"] == {}


@pytest.mark.parametrize(
    "change",
    [
        lambda i: i.update(origin="https://GitHub.com"),
        lambda i: i.update(origin="http://github.com"),
        lambda i: i.update(origin="https://github.com/login"),
        lambda i: i.update(label=""),
        lambda i: i.update(label="a\x1b[31m"),
        lambda i: i.update(kind="enclave_passkey"),
        lambda i: i.update(ct="not base64url!"),
        lambda i: i.update(extra="x"),
        lambda i: i.update(keys={}),
        lambda i: i.update(keys={"dev_stranger": next(iter(i["keys"].values()))}),
        lambda i: i.update(meta={"rp_id": "github.com"}),
    ],
)
def test_a_malformed_item_stores_nothing_at_all(rig, change):
    broker, api, app, *_ = rig
    bad = items()
    change(next(v for v in bad.values() if v["kind"] == "password"))
    refused(send(api, app, bad))
    assert broker.vault.export()["items"] == {}


@pytest.mark.parametrize("meta", [{"rp_id": "evil.example"}, {"rp_id": ""}, {"credential_id": "***"}, {"sign_count": -1}])
def test_a_passkey_for_another_site_is_refused(rig, meta):
    broker, api, app, *_ = rig
    bad = items()
    next(v for v in bad.values() if v["kind"] == "passkey")["meta"].update(meta)
    refused(send(api, app, bad))
    assert broker.vault.export()["items"] == {}


def test_a_read_session_cannot_import(rig):
    _, api, app, *_ = rig
    refused(app.ask(api, "vault.import_sealed", {"items": items()}))


def test_an_item_id_cannot_be_reused_for_something_else(rig):
    broker, api, app, *_ = rig
    ok(send(api, app, items()))
    other = items()
    next(iter(other.values()))["ct"] = "A" * 60
    assert refused(send(api, app, other)) == "bad_args"


def test_both_languages_write_the_same_origins():
    for url, origin in VECTOR["origins"].items():
        assert origin_of(url if "://" in url else "https://" + url) == origin, url

"""Key transfer: a second phone gains the vault keys, and only a phone can give them."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing, transfer
from agent_auth.approvals.canonical import b64u_decode, canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import (
    AgentInfo,
    Decision,
    Method,
    ReleasedKey,
    SignedDecision,
    SignedRequest,
    SignedTransferDecision,
    SignedTransferRequest,
    TransferDecision,
    Verdict,
)
from agent_auth.vault.base import PasswordLogin, Secret, TotpSeed
from agent_auth.vault.local import LocalVault
from conftest import Phone
from test_approvals import service

ORIGIN = "https://example.com"
VECTORS = Path(__file__).parent.parent / "protocol" / "testvectors"


def answer(phone: Phone, signed: SignedTransferRequest, *, to_key: str | None = None, verdict=Verdict.APPROVE):
    """What the old phone does: open each key and re-seal it to the scanned phone's key."""
    request = signed.request
    keys = []
    if verdict is Verdict.APPROVE:
        for item in request.items:
            info = sealed.vault_key_info(item.origin, item.account, item.item)
            try:
                key = sealed.open_box(phone.enc_key, sealed.SealedBox(epk=item.epk, ct=item.ct), info)
            except sealed.OpenError:
                continue  # a phone that does not hold this key has nothing to pass on
            box = sealed.seal(to_key or request.new_device.enc_public_key, key, info)
            keys.append(ReleasedKey(item=item.item, epk=box.epk, ct=box.ct))
    decision = TransferDecision(
        kind="key_transfer",
        request_id=request.id,
        request_hash=sha256_b64u(canonical_bytes(request.model_dump(mode="json"))),
        verdict=verdict,
        device_id=phone.device_id,
        decided_at=int(time.time()),
        keys=keys,
    )
    return SignedTransferDecision(decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json")))


@pytest.fixture
def setup(tmp_path, devices, phone):
    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("pw-1")))
    vault.set_totp(ORIGIN, "work", TotpSeed(Secret("JBSWY3DPEHPK3PXP")))
    new = Phone("dev_new", "New phone")
    devices.add(new.device_id, new.name, new.public_key, new.enc_public_key)
    key = signing.generate_private_key()

    def request():
        return transfer.build_request(
            broker_id="brk_test",
            key=key,
            holder=devices.get(phone.device_id),
            new=devices.get(new.device_id),
            items=vault.missing_for(new.device_id, phone.device_id),
        )

    return vault, new, request


def test_a_new_phone_cannot_unlock_older_items_until_they_are_transferred(setup, devices, audit):
    vault, new, _ = setup
    keys = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    assert [k.device_id for k in keys] == ["dev_test"]
    svc = service(devices, audit)
    signed = svc.build_request(
        origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"), keys=keys
    )
    from agent_auth.approvals.service import ApprovalRejected

    with pytest.raises(ApprovalRejected, match="did not release"):
        svc.accept(signed, new.decide(signed))


def test_after_transfer_the_new_phone_unlocks_everything(setup, devices, audit, phone):
    vault, new, request = setup
    signed = request()
    assert len(signed.request.items) == 2
    assert vault.add_keys(new.device_id, transfer.accept(signed, answer(phone, signed), devices)) == 2
    assert vault.missing_for(new.device_id, phone.device_id) == []

    svc = service(devices, audit)
    methods = [Method.PASSWORD, Method.TOTP]
    for approver in (new, phone):  # the old phone still works too
        login = svc.build_request(
            origin=ORIGIN,
            account="work",
            methods=methods,
            agent=AgentInfo(client="t", session="s"),
            keys=vault.key_requests(ORIGIN, "work", methods),
        )
        grant = svc.accept(login, approver.decide(login))
        assert vault.unlock(ORIGIN, "work", methods, grant.keys).password.password.reveal() == "pw-1"


def test_the_broker_never_holds_a_key_during_transfer(setup, devices, phone):
    """It carries boxes both ways and can open none of them, even with every key it owns."""
    vault, new, request = setup
    signed = request()
    reply = answer(phone, signed)
    wire = signed.model_dump_json() + reply.model_dump_json()
    assert "pw-1" not in wire and "JBSWY3DPEHPK3PXP" not in wire
    for k in reply.decision.keys:
        item = next(i for i in signed.request.items if i.item == k.item)
        info = sealed.vault_key_info(item.origin, item.account, item.item)
        with pytest.raises(sealed.OpenError):
            sealed.open_box(signing.generate_private_key(), sealed.SealedBox(epk=k.epk, ct=k.ct), info)
        assert len(sealed.open_box(new.enc_key, sealed.SealedBox(epk=k.epk, ct=k.ct), info)) == 32


def test_answers_that_fail_checks_are_rejected(setup, devices, phone):
    vault, new, request = setup
    signed = request()

    with pytest.raises(transfer.TransferRejected, match="phone that was asked"):
        transfer.accept(signed, answer(new, signed), devices)  # the new phone answering for itself

    stranger = Phone("dev_stranger")
    with pytest.raises(transfer.TransferRejected):
        transfer.accept(signed, answer(stranger, signed), devices)

    forged = answer(phone, signed)
    forged.decision.keys[0].ct = forged.decision.keys[1].ct
    with pytest.raises(transfer.TransferRejected, match="signature"):
        transfer.accept(signed, forged, devices)

    with pytest.raises(transfer.TransferRejected, match="different request|match"):
        transfer.accept(request(), answer(phone, signed), devices)

    with pytest.raises(transfer.TransferRejected, match="expired"):
        transfer.accept(signed, answer(phone, signed), devices, now=signed.request.expires_at)

    with pytest.raises(transfer.TransferDenied):
        transfer.accept(signed, answer(phone, signed, verdict=Verdict.DENY), devices)
    assert vault.missing_for(new.device_id, phone.device_id) != []  # nothing was stored by any of these


def test_keys_for_items_that_were_not_asked_about_are_ignored(setup, devices, phone):
    _, _, request = setup
    signed = request()
    reply = answer(phone, signed)
    reply.decision.keys.append(ReleasedKey(item="itm_not_requested", epk="a", ct="b"))
    reply.sig = signing.sign(phone.key, reply.decision.model_dump(mode="json"))
    assert set(transfer.accept(signed, reply, devices)) == {i.item for i in signed.request.items}


def test_a_transfer_and_a_login_cannot_be_mistaken_for_each_other(setup, devices, phone, audit):
    _, _, request = setup
    signed = request()
    reply = answer(phone, signed)
    for model, data in [
        (SignedRequest, signed.model_dump(mode="json")),
        (SignedDecision, reply.model_dump(mode="json")),
    ]:
        with pytest.raises(ValueError):
            model.model_validate(data)
    login = Decision(request_id="r", request_hash="h", verdict=Verdict.APPROVE, device_id="d", decided_at=1)
    with pytest.raises(ValueError):  # no `kind`, so not a transfer answer
        TransferDecision.model_validate(login.model_dump(mode="json"))


# -- cross-language: the TypeScript phone answers the Python broker's request ------


def test_phone_vector_transfer_is_accepted_and_opens_on_the_new_device(tmp_path):
    broker = json.loads((VECTORS / "broker-v1.json").read_text())
    device = json.loads((VECTORS / "device-v1.json").read_text())
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add("dev_test", "Test phone", device["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    t = broker["transfer"]
    assert signing.verify(broker["broker_public_key"], t["request"], t["sig"])
    boxes = transfer.accept(
        SignedTransferRequest(request=t["request"], sig=t["sig"]),
        SignedTransferDecision.model_validate(device["transfer"]),
        devices,
        now=t["request"]["created_at"] + 10,
    )
    new_key = ec.derive_private_key(int.from_bytes(b64u_decode(t["new_device_secret"]), "big"), ec.SECP256R1())
    info = sealed.vault_key_info(broker["request"]["origin"], broker["request"]["account"], "itm_test")
    assert sealed.open_box(new_key, sealed.SealedBox(**boxes["itm_test"]), info) == b64u_decode(broker["item_key"])

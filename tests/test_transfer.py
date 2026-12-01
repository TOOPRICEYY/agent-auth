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

from agent_auth.approvals.devices import Device, endorsement
from agent_auth.approvals.models import SignedEndorsement
from test_approvals import service

ORIGIN = "https://example.com"
VECTORS = Path(__file__).parent.parent / "protocol" / "testvectors"


def answer(
    phone: Phone,
    signed: SignedTransferRequest,
    *,
    to_key: str | None = None,
    verdict=Verdict.APPROVE,
    scanned: Phone | None = None,
    scanned_kind: str = "phone",
    scanned_machine: str = "",
):
    """What the old phone does: open each key and re-seal it to the scanned phone's key.

    With `scanned`, it also signs for that device as its camera read it.
    """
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
    vouch = None
    if scanned is not None and verdict is Verdict.APPROVE:
        card = Device(
            scanned.device_id, scanned.name, scanned.public_key, 0, scanned.enc_public_key, scanned_kind, scanned_machine
        )
        body = endorsement(card, phone.device_id, int(time.time()))
        vouch = SignedEndorsement(endorsement=body, sig=signing.sign(phone.key, body))
    return SignedTransferDecision(
        decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json")), endorsement=vouch
    )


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
            new=devices.known(new.device_id),
            items=vault.missing_for(new.device_id, phone.device_id),
        )

    return vault, new, request


def test_a_new_phone_cannot_unlock_older_items_until_they_are_transferred(setup, devices, audit, phone):
    vault, new, request = setup
    keys = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    assert [k.device_id for k in keys] == ["dev_test"]
    svc = service(devices, audit)

    def login():
        return svc.build_request(
            origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"), keys=keys
        )

    from agent_auth.approvals.service import ApprovalRejected

    signed = login()
    with pytest.raises(ApprovalRejected, match="unknown device"):  # paired, but nobody has signed for it
        svc.accept(signed, new.decide(signed))
    transfer_request = request()
    assert transfer.endorse(transfer_request, answer(phone, transfer_request, scanned=new), devices).device_id == "dev_new"
    signed = login()
    with pytest.raises(ApprovalRejected, match="did not release"):  # an approver now, but without the keys
        svc.accept(signed, new.decide(signed))


def test_after_transfer_the_new_phone_unlocks_everything(setup, devices, audit, phone):
    vault, new, request = setup
    signed = request()
    assert len(signed.request.items) == 2
    reply = answer(phone, signed, scanned=new)
    boxes = transfer.accept(signed, reply, devices)
    assert devices.get(new.device_id) is None and [d.device_id for d in devices.pending()] == ["dev_new"]
    assert transfer.endorse(signed, reply, devices).endorser_id == phone.device_id
    assert vault.add_keys(new.device_id, boxes) == 2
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


def test_a_paired_device_does_not_count_until_an_approver_signs_for_what_it_scanned(setup, devices, phone, tmp_path):
    vault, new, request = setup
    signed = request()

    # An older app: approves, signs nothing for the device.
    assert transfer.endorse(signed, answer(phone, signed), devices) is None
    assert devices.get("dev_new") is None

    # The phone scanned a device whose key, kind or computer differs from what was paired.
    for lie in (
        {"scanned": Phone("dev_new", "New phone")},  # same id, other keys
        {"scanned": new, "scanned_kind": "mac"},
        {"scanned": new, "scanned_machine": "abc"},
    ):
        with pytest.raises(transfer.TransferRejected, match="pair it again"):
            transfer.endorse(signed, answer(phone, signed, **lie), devices)

    # A signature by someone who is not an approver, attached to the right answer.
    reply = answer(phone, signed, scanned=new)
    stranger = Phone("dev_stranger")
    body = endorsement(devices.known("dev_new"), stranger.device_id, 1)
    reply.endorsement = SignedEndorsement(endorsement=body, sig=signing.sign(stranger.key, body))
    with pytest.raises(transfer.TransferRejected, match="different device"):
        transfer.endorse(signed, reply, devices)
    assert devices.get("dev_new") is None

    # New secrets are sealed only to approvers that count.
    vault.set_password("https://later.example", "work", PasswordLogin("u", Secret("p")))
    assert {k.device_id for k in vault.key_requests("https://later.example", "work", [Method.PASSWORD])} == {"dev_test"}

    assert transfer.endorse(signed, answer(phone, signed, scanned=new), devices).device_id == "dev_new"
    assert devices.get("dev_new") is not None


def test_writing_the_device_file_by_hand_adds_no_approver(setup, devices, phone, tmp_path):
    """The attack this exists for: something that can write devices.json adds its own key."""
    vault, new, request = setup
    path = tmp_path / "devices.json"
    rows = json.loads(path.read_text())
    mine = Phone("dev_evil", "Totally your phone")
    rows.append({**rows[0], "device_id": mine.device_id, "name": mine.name, "public_key": mine.public_key,
                 "enc_public_key": mine.enc_public_key, "root": False})
    path.write_text(json.dumps(rows))
    assert devices.get("dev_evil") is None
    vault.set_password("https://later.example", "work", PasswordLogin("u", Secret("p")))
    assert "dev_evil" not in {k.device_id for k in vault.key_requests("https://later.example", "work", [Method.PASSWORD])}

    # Copying a real signature onto it does not help: the signature names the other device's keys.
    signed = request()
    transfer.endorse(signed, answer(phone, signed, scanned=new), devices)
    rows = json.loads(path.read_text())
    good = next(r for r in rows if r["device_id"] == "dev_new")
    rows.append({**good, "device_id": "dev_evil2", "public_key": mine.public_key, "enc_public_key": mine.enc_public_key})
    path.write_text(json.dumps(rows))
    assert devices.get("dev_evil2") is None and devices.get("dev_new") is not None

    # Claiming to be a second first approver stops everything, loudly.
    from agent_auth.approvals.devices import RegistryCorrupt

    rows[-1]["root"] = True
    path.write_text(json.dumps(rows))
    with pytest.raises(RegistryCorrupt, match="more than one"):
        devices.list()


def test_removing_and_migrating(tmp_path, phone):
    from conftest import add_approver

    devices = DeviceRegistry(tmp_path / "d.json")
    second, third = Phone("dev_two", "Two"), Phone("dev_three", "Three")
    add_approver(devices, phone, phone)
    add_approver(devices, phone, second)
    add_approver(devices, second, third)  # signed for by the second, which the first signed for
    assert {d.device_id for d in devices.list()} == {"dev_test", "dev_two", "dev_three"}

    # Removing the middle one: it approves nothing, the one it signed for still counts.
    assert devices.remove("dev_two")
    assert {d.device_id for d in devices.list()} == {"dev_test", "dev_three"}
    # A removed approver cannot sign anyone in.
    fourth = Phone("dev_four", "Four")
    devices.add(fourth.device_id, fourth.name, fourth.public_key, fourth.enc_public_key)
    body = endorsement(devices.known("dev_four"), "dev_two", 5)
    with pytest.raises(ValueError, match="not an approver"):
        devices.endorse("dev_four", "dev_two", 5, signing.sign(second.key, body))

    # A file from before signatures: the earliest pairing becomes the first approver, the rest wait.
    old = tmp_path / "old.json"
    old.write_text(json.dumps([
        {"device_id": "b", "name": "B", "public_key": second.public_key, "paired_at": 20, "enc_public_key": "e"},
        {"device_id": "a", "name": "A", "public_key": phone.public_key, "paired_at": 10, "enc_public_key": "e"},
    ]))
    legacy = DeviceRegistry(old)
    assert [d.device_id for d in legacy.list()] == ["a"] and [d.device_id for d in legacy.pending()] == ["b"]


def test_pairing_again_keeps_standing_and_cannot_hand_the_root_to_a_waiting_device(tmp_path, phone):
    """Review finding: re-pairing the root used to clear its flag, and the
    next read promoted whichever record was oldest, even an unconfirmed one."""
    devices = DeviceRegistry(tmp_path / "d.json")
    waiting = Phone("dev_waiting", "Never confirmed")
    devices.add(waiting.device_id, waiting.name, waiting.public_key, waiting.enc_public_key)  # becomes root: first
    devices.remove(waiting.device_id)
    devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)  # the real first approver
    devices.add(waiting.device_id, waiting.name, waiting.public_key, waiting.enc_public_key)  # waits

    again = devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    assert again.root and [d.device_id for d in devices.list()] == [phone.device_id]
    assert [d.device_id for d in devices.pending()] == ["dev_waiting"]
    with pytest.raises(ValueError, match="different keys"):
        devices.add(phone.device_id, phone.name, Phone().public_key, phone.enc_public_key)
    assert devices.get(phone.device_id).public_key == phone.public_key

    # A newer file whose root flag was cleared is not re-promoted: nothing counts.
    path = tmp_path / "d.json"
    rows = json.loads(path.read_text())
    for row in rows:
        row["root"] = False
    path.write_text(json.dumps(rows))
    assert devices.list() == []


def test_removing_two_signers_in_a_row_keeps_the_device_they_vouched_for(tmp_path, phone):
    """Review finding: root -> A -> B -> C; removing B then A deleted A, cutting C off."""
    from conftest import add_approver

    devices = DeviceRegistry(tmp_path / "d.json")
    a, b, c = Phone("dev_a"), Phone("dev_b"), Phone("dev_c")
    add_approver(devices, phone, phone)
    add_approver(devices, phone, a)
    add_approver(devices, a, b)
    add_approver(devices, b, c)
    assert devices.remove("dev_b") and devices.remove("dev_a")
    assert {d.device_id for d in devices.list()} == {"dev_test", "dev_c"}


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
    # The same answer carries the phone's signature for the device it scanned.
    card = json.loads(b64u_decode(t["new_device_card"].split("#", 1)[1]))
    devices.add(card["device_id"], card["name"], card["public_key"], card["enc_public_key"], card["kind"], card["machine_id"])
    assert devices.get("dev_new") is None
    endorsed = transfer.endorse(
        SignedTransferRequest(request=t["request"], sig=t["sig"]),
        SignedTransferDecision.model_validate(device["transfer"]),
        devices,
    )
    assert endorsed.endorser_id == "dev_test" and devices.get("dev_new") is not None
    new_key = ec.derive_private_key(int.from_bytes(b64u_decode(t["new_device_secret"]), "big"), ec.SECP256R1())
    info = sealed.vault_key_info(broker["request"]["origin"], broker["request"]["account"], "itm_test")
    assert sealed.open_box(new_key, sealed.SealedBox(**boxes["itm_test"]), info) == b64u_decode(broker["item_key"])


# -- the command a person runs: `agent-auth devices --grant` ----------------------


@pytest.fixture
def grant(tmp_path, monkeypatch, phone):
    """Run admin.grant_keys against a stand-in relay on which `phone` answers."""
    from agent_auth import admin, state
    from agent_auth.approvals.channels import relay

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(admin, "ensure_home", lambda: home)
    monkeypatch.setattr(admin, "_sync", lambda home: None)
    state.save_relay_config(home, {"base_url": "http://relay.invalid", "mailbox_id": "m", "broker_token": "t"})
    registry = DeviceRegistry(home / "devices.json")
    registry.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    new = Phone("dev_new", "New Mac")
    registry.add(new.device_id, new.name, new.public_key, new.enc_public_key, "mac", "elsewhere")
    behaviour = {"scanned": new, "scanned_kind": "mac", "scanned_machine": "elsewhere"}

    class Channel:
        def __init__(self, *args):
            self.sent = None

        async def deliver(self, signed):
            self.sent = signed

        async def wait(self, request_id, timeout_s, model):
            return answer(phone, self.sent, **behaviour)

        async def cancel(self, request_id):
            pass

    monkeypatch.setattr(relay, "RelayChannel", Channel)
    return home, registry, new, behaviour, admin


def test_grant_makes_a_waiting_device_an_approver_even_with_an_empty_vault(grant, capsys):
    home, registry, new, _, admin = grant
    assert admin.devices() == 0
    assert "NOT AN APPROVER YET" in capsys.readouterr().out
    assert admin.grant_keys("dev_new") == 0
    assert "now an approver" in capsys.readouterr().out
    assert registry.get("dev_new").endorser_id == "dev_test"
    assert admin.devices() == 0
    out = capsys.readouterr().out
    assert "confirmed by dev_test" in out and "NOT AN APPROVER" not in out


def test_grant_stores_no_keys_when_the_phone_did_not_sign_for_the_device(grant, capsys):
    home, registry, new, behaviour, admin = grant
    from agent_auth.vault.local import LocalVault

    vault = LocalVault(home / "vault.json", registry)
    vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("pw-1")))

    behaviour.clear()  # an app from before endorsements: re-seals the keys, signs nothing more
    assert admin.grant_keys("dev_new") == 1
    assert "Update the agent-auth app" in capsys.readouterr().out
    behaviour.update(scanned=new, scanned_kind="phone")  # scanned something the computer recorded differently
    assert admin.grant_keys("dev_new") == 1
    assert registry.get("dev_new") is None
    assert [k.device_id for k in vault.key_requests(ORIGIN, "work", [Method.PASSWORD])] == ["dev_test"]

    behaviour.update(scanned=new, scanned_kind="mac", scanned_machine="elsewhere")
    assert admin.grant_keys("dev_new") == 0
    assert {k.device_id for k in vault.key_requests(ORIGIN, "work", [Method.PASSWORD])} == {"dev_test", "dev_new"}

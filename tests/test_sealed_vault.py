"""The vault's promise: this computer stores secrets it cannot read without the phone."""

from __future__ import annotations

import json

import pytest

from agent_auth import sealed
from agent_auth.admin import parse_totp
from agent_auth.approvals import signing
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import AgentInfo, Method, SealedText
from agent_auth.approvals.service import ApprovalRejected
from agent_auth.vault.base import PasskeyCredential, PasswordLogin, Secret, TotpSeed, VaultLocked
from agent_auth.vault.local import LocalVault, NoDevice, merge
from conftest import Phone
from test_approvals import service

ORIGIN = "https://example.com"
AGENT = AgentInfo(client="test", session="demo")
PASSWORD = "correct horse battery staple"
SEED = "JBSWY3DPEHPK3PXP"


@pytest.fixture
def vault(tmp_path, devices) -> LocalVault:
    v = LocalVault(tmp_path / "vault.json", devices)
    v.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret(PASSWORD)))
    v.set_totp(ORIGIN, "work", TotpSeed(Secret(SEED)))
    return v


def approve(svc, phone, vault, methods, origin=ORIGIN, account="work", **decide):
    """One full round: broker asks with the wrapped keys, phone answers, broker opens."""
    signed = svc.build_request(
        origin=origin, account=account, methods=methods, agent=AGENT, keys=vault.key_requests(origin, account, methods)
    )
    return signed, svc.accept(signed, phone.decide(signed, **decide))


# -- sealed boxes --------------------------------------------------------------


def test_box_opens_only_with_the_right_key_and_context():
    key, other = signing.generate_private_key(), signing.generate_private_key()
    info = sealed.vault_key_info(ORIGIN, "work", "itm_1")
    box = sealed.seal(signing.public_key_b64u(key), b"k" * 32, info)
    assert sealed.open_box(key, box, info) == b"k" * 32
    for wrong_key, wrong_info in [
        (other, info),
        (key, sealed.vault_key_info("https://bank.example", "work", "itm_1")),
        (key, sealed.vault_key_info(ORIGIN, "personal", "itm_1")),
        (key, sealed.reply_key_info("itm_1", "itm_1")),
    ]:
        with pytest.raises(sealed.OpenError):
            sealed.open_box(wrong_key, box, wrong_info)


def test_tampered_or_malformed_boxes_fail_closed():
    key = signing.generate_private_key()
    box = sealed.seal(signing.public_key_b64u(key), b"secret", b"ctx")
    flipped = box.ct[:-2] + ("AA" if not box.ct.endswith("AA") else "BB")
    for bad in [
        sealed.SealedBox(epk=box.epk, ct=flipped),
        sealed.SealedBox(epk="AAAA", ct=box.ct),  # not a curve point
        sealed.SealedBox(epk=box.epk, ct=""),
    ]:
        with pytest.raises(sealed.OpenError):
            sealed.open_box(key, bad, b"ctx")


def test_two_seals_of_the_same_thing_differ():
    pub = signing.public_key_b64u(signing.generate_private_key())
    assert sealed.seal(pub, b"x", b"ctx") != sealed.seal(pub, b"x", b"ctx")


# -- the vault file ------------------------------------------------------------


def test_nothing_secret_is_readable_on_disk(vault, tmp_path):
    raw = (tmp_path / "vault.json").read_text()
    for secret in (PASSWORD, SEED, "gabriel"):
        assert secret not in raw
    assert (tmp_path / "vault.json").stat().st_mode & 0o777 == 0o600
    (account,) = vault.accounts()
    assert (account.origin, account.label, account.has_password, account.has_totp) == (ORIGIN, "work", True, True)


def test_without_released_keys_the_vault_stays_locked(vault):
    with pytest.raises(VaultLocked):
        vault.unlock(ORIGIN, "work", [Method.PASSWORD], {})
    (wrapped,) = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    with pytest.raises(VaultLocked):
        vault.unlock(ORIGIN, "work", [Method.PASSWORD], {wrapped.item: b"\0" * 32})


def test_nothing_can_be_stored_before_a_phone_is_paired(tmp_path):
    empty = LocalVault(tmp_path / "v.json", DeviceRegistry(tmp_path / "none.json"))
    with pytest.raises(NoDevice):
        empty.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p")))
    assert not (tmp_path / "v.json").exists()


def test_approval_releases_exactly_the_keys_asked_for(vault, devices, audit, phone):
    svc = service(devices, audit)
    _, grant = approve(svc, phone, vault, [Method.PASSWORD])
    unlocked = vault.unlock(ORIGIN, "work", [Method.PASSWORD], grant.keys)
    assert unlocked.password.username == "gabriel" and unlocked.password.password.reveal() == PASSWORD
    assert unlocked.totp is None
    # The password's key does not open the authenticator seed.
    with pytest.raises(VaultLocked):
        vault.unlock(ORIGIN, "work", [Method.TOTP], grant.keys)
    assert PASSWORD not in repr(unlocked) and PASSWORD not in audit._path.read_text()

    _, both = approve(svc, phone, vault, [Method.PASSWORD, Method.TOTP])
    assert vault.unlock(ORIGIN, "work", [Method.PASSWORD, Method.TOTP], both.keys).totp.secret.reveal() == SEED


def test_a_lying_broker_cannot_get_another_sites_key(vault, devices, audit, phone):
    """Show the user one site, attach the key for another: the phone's box does not open.

    This is the check that survives a fully compromised computer. The phone
    derives the context from what it displays, not from what the broker says
    the key is for.
    """
    vault.set_password("https://bank.example", "work", PasswordLogin("g", Secret("bank-pw")))
    svc = service(devices, audit)
    signed = svc.build_request(
        origin=ORIGIN,
        account="work",
        methods=[Method.PASSWORD],
        agent=AGENT,
        keys=vault.key_requests("https://bank.example", "work", [Method.PASSWORD]),
    )
    with pytest.raises(sealed.OpenError):
        phone.decide(signed)


def test_approval_without_the_needed_keys_is_rejected(vault, devices, audit, phone):
    svc = service(devices, audit)
    signed = svc.build_request(
        origin=ORIGIN,
        account="work",
        methods=[Method.PASSWORD],
        agent=AGENT,
        keys=vault.key_requests(ORIGIN, "work", [Method.PASSWORD]),
    )
    phone.release = lambda request: []  # a phone that approves but releases nothing
    with pytest.raises(ApprovalRejected, match="did not release"):
        svc.accept(signed, phone.decide(signed))


def test_released_keys_are_bound_to_their_request(vault, devices, audit, phone):
    """A reply captured from one request cannot be opened by, or replayed into, another."""
    svc = service(devices, audit)
    keys = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    first = svc.build_request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT, keys=keys)
    second = svc.build_request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT, keys=keys)
    assert first.request.reply_key != second.request.reply_key
    answer = phone.decide(first)
    with pytest.raises(ApprovalRejected):
        svc.accept(second, answer)
    # Even the right reply key fails under the other request's context.
    released = answer.decision.keys[0]
    with pytest.raises(sealed.OpenError):
        sealed.open_box(
            svc._reply_keys[first.request.id],
            sealed.SealedBox(epk=released.epk, ct=released.ct),
            sealed.reply_key_info(second.request.id, released.item),
        )


def test_the_relay_cannot_read_a_one_time_code(devices, audit, phone):
    svc = service(devices, audit)
    signed = svc.build_request(origin=ORIGIN, account="work", methods=[Method.OTP], agent=AGENT, wants_otp=True)
    answer = phone.decide(signed, otp="482913")
    assert isinstance(answer.decision.otp, SealedText)
    assert "482913" not in answer.model_dump_json()
    assert svc.accept(signed, answer).otp == "482913"


def test_a_once_only_approval_leaves_no_keys_behind(vault, devices, audit, phone):
    svc = service(devices, audit)
    signed, grant = approve(svc, phone, vault, [Method.PASSWORD])
    assert grant.keys and svc._grants == [] and signed.request.id not in svc._reply_keys


def test_every_paired_phone_can_unlock(tmp_path, devices, audit, phone):
    second = Phone("dev_two", "Second phone")
    devices.add(second.device_id, second.name, second.public_key, second.enc_public_key)
    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret(PASSWORD)))
    svc = service(devices, audit)
    for approver in (phone, second):
        _, grant = approve(svc, approver, vault, [Method.PASSWORD])
        assert vault.unlock(ORIGIN, "work", [Method.PASSWORD], grant.keys).password.password.reveal() == PASSWORD


# -- replacing, removing, merging ----------------------------------------------


def test_replacing_a_password_retires_the_old_item(vault, devices, audit, phone):
    (old,) = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("new-password")))
    (new,) = vault.key_requests(ORIGIN, "work", [Method.PASSWORD])
    assert new.item != old.item and old.item in vault.export()["deleted"]
    _, grant = approve(service(devices, audit), phone, vault, [Method.PASSWORD])
    assert vault.unlock(ORIGIN, "work", [Method.PASSWORD], grant.keys).password.password.reveal() == "new-password"


def test_remove(vault):
    assert vault.remove(ORIGIN, "work", "totp") == 1
    assert vault.accounts()[0].has_totp is False
    assert vault.remove(ORIGIN, "work") == 1 and vault.accounts() == []


def test_merge_is_order_free_and_deletion_wins(tmp_path, devices):
    a = LocalVault(tmp_path / "a.json", devices)
    b = LocalVault(tmp_path / "b.json", devices)
    a.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p1")))
    b.merge_from(a.export())  # b now has a's item
    b.set_totp(ORIGIN, "work", TotpSeed(Secret(SEED)))  # b adds one
    a.set_password("https://other.example", "home", PasswordLogin("u", Secret("p2")))  # a adds one
    b.remove(ORIGIN, "work", "password")  # b deletes the shared one

    ab, ba = merge(a.export(), b.export()), merge(b.export(), a.export())
    assert ab == ba == merge(ab, ba)
    kinds = sorted((i["origin"], i["kind"]) for i in ab["items"].values())
    assert kinds == [(ORIGIN, "totp"), ("https://other.example", "password")]


def test_merge_keeps_every_phones_key_and_the_higher_passkey_counter(tmp_path, devices):
    a = LocalVault(tmp_path / "a.json", devices)
    a.save_passkey(ORIGIN, "work", PasskeyCredential("cred", "example.com", "uh", Secret("pk"), sign_count=3))
    theirs = json.loads(json.dumps(a.export()))
    (item,) = theirs["items"].values()
    item["keys"]["dev_two"] = {"epk": "x", "ct": "y"}
    item["meta"]["sign_count"] = 9
    a.bump_sign_count("cred", 5)
    (merged,) = merge(a.export(), theirs)["items"].values()
    assert set(merged["keys"]) == {"dev_test", "dev_two"} and merged["meta"]["sign_count"] == 9


# -- the CLI's seed parser -----------------------------------------------------


def test_parse_totp_accepts_seeds_and_otpauth_links():
    assert parse_totp("jbsw y3dp-ehpk 3pxp").secret.reveal() == SEED
    seed = parse_totp(f"otpauth://totp/GitHub:me?secret={SEED}&digits=8&period=60&algorithm=SHA256&issuer=GitHub")
    assert (seed.secret.reveal(), seed.digits, seed.period, seed.algorithm) == (SEED, 8, 60, "SHA256")


@pytest.mark.parametrize(
    "text", ["", "not base32 !!", "ABCD", f"otpauth://hotp/x?secret={SEED}", "otpauth://totp/x?issuer=y"]
)
def test_parse_totp_rejects_everything_else(text):
    with pytest.raises(ValueError):
        parse_totp(text)


def test_a_standing_grant_is_not_reused_once_its_secret_was_replaced(vault, devices, audit, phone):
    svc = service(devices, audit)
    signed = svc.build_request(
        origin=ORIGIN,
        account="work",
        methods=[Method.PASSWORD],
        agent=AGENT,
        max_ttl_s=3600,
        keys=vault.key_requests(ORIGIN, "work", [Method.PASSWORD]),
    )
    from agent_auth.approvals.models import GrantScope

    svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=3600))
    current = lambda: {k.item for k in vault.key_requests(ORIGIN, "work", [Method.PASSWORD])}  # noqa: E731
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD, current()) is not None
    vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("rotated")))
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD, current()) is None  # so the login asks the phone again

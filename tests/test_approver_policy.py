"""Which approvers a site accepts: phones, Macs, and approvers on the agent's own computer."""

from __future__ import annotations

import pytest

from agent_auth import machine, pairing
from agent_auth.approvals.models import AgentInfo, Method, Verdict
from agent_auth.approvals.service import ApprovalRejected
from agent_auth.approvals import transfer, signing
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasswordLogin, Secret
from agent_auth.vault.local import LocalVault, NoDevice
from conftest import Phone
from test_approvals import service

HERE, ELSEWHERE = "machine-here", "machine-elsewhere"
SITE, STRICT, LOOSE = "https://example.com", "https://payroll.example", "https://staging.example"
AGENT = AgentInfo(client="t", session="s")


@pytest.fixture
def policy(tmp_path) -> PolicyEngine:
    path = tmp_path / "policy.toml"
    path.write_text(
        f'[site."{STRICT}"]\napprovers = ["phone"]\n\n[site."{LOOSE}"]\nsame_machine = true\n'
    )
    engine = PolicyEngine.load(path)
    engine._machine = HERE
    return engine


@pytest.fixture
def macs(devices):
    local, remote = Phone("mac_local", "This Mac"), Phone("mac_remote", "MacBook")
    devices.add(local.device_id, local.name, local.public_key, local.enc_public_key, "mac", HERE)
    devices.add(remote.device_id, remote.name, remote.public_key, remote.enc_public_key, "mac", ELSEWHERE)
    return local, remote


def holders(vault, origin):
    return {k.device_id for k in vault.key_requests(origin, "work", [Method.PASSWORD])}


def test_defaults_require_a_separate_device(policy, devices, macs):
    phone, local, remote = devices.get("dev_test"), devices.get("mac_local"), devices.get("mac_remote")
    assert policy.may_approve(phone, SITE) and policy.may_approve(remote, SITE)
    assert not policy.may_approve(local, SITE)  # same computer as the agent: off unless opted in
    assert policy.may_approve(local, LOOSE)
    assert policy.may_approve(phone, STRICT) and not policy.may_approve(remote, STRICT)


def test_keys_are_sealed_only_to_approvers_the_site_accepts(tmp_path, policy, devices, macs):
    """The strong form of the rule: an approver that is not accepted never holds the key at all."""
    vault = LocalVault(tmp_path / "vault.json", devices, policy.may_approve)
    for origin in (SITE, STRICT, LOOSE):
        vault.set_password(origin, "work", PasswordLogin("u", Secret("p")))
    assert holders(vault, SITE) == {"dev_test", "mac_remote"}
    assert holders(vault, STRICT) == {"dev_test"}
    assert holders(vault, LOOSE) == {"dev_test", "mac_local", "mac_remote"}


def test_a_decision_from_an_approver_the_site_does_not_accept_is_refused(tmp_path, policy, devices, macs, audit):
    local, remote = macs
    vault = LocalVault(tmp_path / "vault.json", devices)  # sealed to everyone, to isolate the broker's check
    vault.set_password(SITE, "work", PasswordLogin("u", Secret("p")))
    svc = service(devices, audit)
    svc._may_approve = policy.may_approve

    def ask():
        return svc.build_request(
            origin=SITE, account="work", methods=[Method.PASSWORD], agent=AGENT,
            keys=vault.key_requests(SITE, "work", [Method.PASSWORD]),
        )

    signed = ask()
    with pytest.raises(ApprovalRejected, match="does not accept this approver"):
        svc.accept(signed, local.decide(signed))
    signed = ask()
    with pytest.raises(ApprovalRejected, match="does not accept this approver"):
        svc.accept(signed, local.decide(signed, Verdict.DENY))  # cannot lock the site out either
    signed = ask()
    assert svc.accept(signed, remote.decide(signed)).device_id == "mac_remote"


def test_key_transfer_skips_sites_the_new_approver_is_not_accepted_for(tmp_path, policy, devices):
    vault = LocalVault(tmp_path / "vault.json", devices, policy.may_approve)
    for origin in (SITE, STRICT):
        vault.set_password(origin, "work", PasswordLogin("u", Secret("p")))
    mac = Phone("mac_remote", "MacBook")
    devices.add(mac.device_id, mac.name, mac.public_key, mac.enc_public_key, "mac", ELSEWHERE)
    missing = vault.missing_for("mac_remote", "dev_test")
    assert [item["origin"] for _, item in missing] == [SITE]
    request = transfer.build_request(
        broker_id="b", key=signing.generate_private_key(), holder=devices.get("dev_test"),
        new=devices.get("mac_remote"), items=missing,
    )
    assert {i.origin for i in request.request.items} == {SITE}


def test_nothing_is_stored_if_no_paired_approver_is_accepted(tmp_path, policy, devices, macs):
    devices.remove("dev_test")
    vault = LocalVault(tmp_path / "vault.json", devices, policy.may_approve)
    with pytest.raises(NoDevice, match="accepts none"):
        vault.set_password(STRICT, "work", PasswordLogin("u", Secret("p")))


def test_policy_file_rejects_bad_approver_settings(tmp_path):
    for body in ('approvers = ["tablet"]', "approvers = []", 'same_machine = "yes"'):
        path = tmp_path / "p.toml"
        path.write_text(f"[default]\n{body}\n")
        with pytest.raises(ValueError):
            PolicyEngine.load(path)


def test_pairing_proof_covers_kind_and_machine():
    device = dict(device_id="d", name="Mac", public_key="pk", enc_public_key="ek")
    given = pairing.proof("c2VjcmV0", **device, kind="mac", machine_id=HERE)
    assert pairing.verify_proof("c2VjcmV0", **device, kind="mac", machine_id=HERE, given=given)
    # A relay cannot relabel a Mac as a phone, or move it to another machine.
    assert not pairing.verify_proof("c2VjcmV0", **device, kind="phone", machine_id=HERE, given=given)
    assert not pairing.verify_proof("c2VjcmV0", **device, kind="mac", machine_id=ELSEWHERE, given=given)


def test_unknown_device_kinds_cannot_be_registered(devices):
    with pytest.raises(ValueError):
        devices.add("d", "x", "pk", "ek", "toaster")


def test_machine_fingerprint_is_stable_and_hides_the_raw_id():
    raw = "ABCDEF12-3456-7890-ABCD-EF1234567890"
    assert machine.fingerprint(raw) == machine.fingerprint(raw.lower() + "\n")
    assert raw.lower() not in machine.fingerprint(raw) and len(machine.fingerprint(raw)) == 32
    assert machine.fingerprint("") == ""
    offer = pairing.PairingOffer("r", "m", "t", "b", "p", "s", broker_machine="abc")
    assert pairing.PairingOffer.from_uri(offer.to_uri()).broker_machine == "abc"


def test_site_override_keeps_the_default_passkey_button(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text(
        '[default]\npasskey_button = "Proceed"\n\n'
        '[site."https://a.example"]\napproval = "grant"\n\n'
        '[site."https://b.example"]\npasskey_button = "Go"\n'
    )
    engine = PolicyEngine.load(path)
    assert engine.for_origin("https://a.example").passkey_button == "Proceed"
    assert engine.for_origin("https://b.example").passkey_button == "Go"
    assert engine.for_origin("https://c.example").passkey_button == "Proceed"


@pytest.mark.parametrize(
    "text",
    [
        '[sites."https://a.example"]\napprovers = ["phone"]\n',  # table name one letter off
        '[site."https://a.example"]\naprovers = ["phone"]\n',  # misspelt rule
        '[default]\nsame_device = false\n',
    ],
)
def test_a_misspelt_rule_is_an_error_not_a_silent_no_op(tmp_path, text):
    path = tmp_path / "policy.toml"
    path.write_text(text)
    with pytest.raises(ValueError, match="unknown"):
        PolicyEngine.load(path)

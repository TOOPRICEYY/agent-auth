from __future__ import annotations

import pytest

from agent_auth import pairing
from agent_auth.approvals.canonical import canonical_bytes
from agent_auth.approvals.models import Method
from agent_auth.audit.log import AuditLog
from agent_auth.auth.passkey import rp_id_matches
from agent_auth.policy.engine import ApprovalMode, PolicyEngine, origin_of, parse_ttl


@pytest.mark.parametrize(
    "url, origin",
    [
        ("https://GitHub.com/login?x=1", "https://github.com"),
        ("https://github.com:443/", "https://github.com"),
        ("https://example.com:8443/a", "https://example.com:8443"),
        ("http://localhost:3000/", "http://localhost:3000"),
        ("https://gıthub.com/", "https://xn--gthub-n4a.com"),  # dotless i look-alike shows as punycode
    ],
)
def test_origin_of(url, origin):
    assert origin_of(url) == origin


@pytest.mark.parametrize("url", ["javascript:alert(1)", "file:///etc/passwd", "github.com/login", "about:blank"])
def test_origin_of_rejects_non_web(url):
    with pytest.raises(ValueError):
        origin_of(url)


@pytest.mark.parametrize(
    "page",
    [
        "https://github.com.evil.example/login",  # look-alike subdomain trick
        "https://evil.example/github.com",
        "http://github.com/login",  # downgrade
        "https://gist.github.com/",  # sibling origin: not the same thing
    ],
)
def test_fill_refused_off_origin(page):
    with pytest.raises(PermissionError):
        PolicyEngine().check_fill(page_url=page, account_origin="https://github.com")


def test_fill_allowed_on_origin():
    PolicyEngine().check_fill(page_url="https://github.com/session", account_origin="https://github.com")


def test_fill_refused_on_plain_http_even_if_pinned_there():
    with pytest.raises(PermissionError, match="insecure"):
        PolicyEngine().check_fill(page_url="http://intranet.example/", account_origin="http://intranet.example")


def test_policy_file(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text(
        """
[default]
max_grant_ttl = "15m"

[site."https://github.com/"]
approval = "grant"
max_grant_ttl = "100h"

[site."https://mybank.example"]
methods = ["human"]
"""
    )
    engine = PolicyEngine.load(path)
    assert engine.default.approval is ApprovalMode.ALWAYS and engine.default.grant_ttl_s() == 0
    gh = engine.for_origin("https://github.com")
    assert gh.grant_ttl_s() == 8 * 3600  # clamped to the ceiling
    bank = engine.for_origin("https://mybank.example")
    assert not bank.allows(Method.PASSWORD) and bank.allows(Method.HUMAN)
    assert engine.for_origin("https://other.example") is engine.default


def test_parse_ttl():
    assert (parse_ttl("90s"), parse_ttl("15m"), parse_ttl("8h"), parse_ttl(5)) == (90, 900, 28800, 5)
    with pytest.raises(ValueError):
        parse_ttl("soon")


def test_rp_id_matching():
    assert rp_id_matches("github.com", "https://github.com")
    assert rp_id_matches("example.com", "https://login.example.com")
    assert not rp_id_matches("example.com", "https://notexample.com")
    assert not rp_id_matches("login.example.com", "https://example.com")


def test_audit_chain_detects_edits(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(4):
        log.append("event", n=i)
    assert log.verify() == (True, 4)
    assert AuditLog(path).append("event", n=4)["prev"] != "0" * 64  # resumes the chain after restart
    assert AuditLog(path).verify() == (True, 5)

    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace('"n":1', '"n":9')
    path.write_text("\n".join(lines) + "\n")
    assert AuditLog(path).verify() == (False, 2)

    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    assert AuditLog(path).verify()[0] is False


def test_audit_chain_survives_two_writers(tmp_path):
    """The daemon and the CLI each hold their own AuditLog on the same file."""
    path = tmp_path / "audit.jsonl"
    daemon, cli = AuditLog(path), AuditLog(path)
    daemon.append("login.signed_in")
    cli.append("device.paired")
    daemon.append("login.signed_in")
    cli.append("device.removed")
    assert daemon.verify() == (True, 4)
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_canonical_form():
    assert canonical_bytes({"b": 1, "a": [True, None, "é"]}) == '{"a":[true,null,"é"],"b":1}'.encode()
    with pytest.raises(ValueError):
        canonical_bytes({"a": 1.5})


def test_pairing_offer_roundtrip_and_proof():
    offer = pairing.PairingOffer(
        relay="https://relay.example",
        mailbox="mbx_1",
        device_token="rd_x",
        broker_id="brk_1",
        broker_pub="BPUB",
        secret=pairing.new_secret(),
    )
    assert pairing.PairingOffer.from_uri(offer.to_uri()) == offer
    fields = dict(device_id="dev_1", name="Pixel", public_key="PUB", enc_public_key="ENC")
    good = pairing.proof(offer.secret, **fields)
    assert pairing.verify_proof(offer.secret, **fields, given=good)
    # The relay swapping in its own key cannot produce a matching proof.
    assert not pairing.verify_proof(offer.secret, **{**fields, "public_key": "ATTACKER"}, given=good)
    assert not pairing.verify_proof(offer.secret, **{**fields, "enc_public_key": "ATTACKER"}, given=good)
    assert not pairing.verify_proof(pairing.new_secret(), **fields, given=good)


def test_a_running_daemon_follows_relay_json_without_a_restart(tmp_path):
    from agent_auth import state

    home = tmp_path / "home"
    home.mkdir()
    broker = state.load_broker(home)
    assert broker.approvals._channels == []  # not paired yet

    state.save_relay_config(home, {"base_url": "https://r.example", "mailbox_id": "mbx_1", "broker_token": "rb_1"})
    first = broker.approvals._channels
    assert [c.name for c in first] == ["relay"] and first[0]._mailbox == "mbx_1"
    assert broker.approvals._channels[0] is first[0]  # unchanged file, same connection

    state.save_relay_config(home, {"base_url": "https://r.example", "mailbox_id": "mbx_22", "broker_token": "rb_2"})
    assert broker.approvals._channels[0]._mailbox == "mbx_22"  # paired again against a new mailbox

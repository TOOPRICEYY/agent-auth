"""Vault sync between two machines: who may sync, and what a sync can and cannot do."""

from __future__ import annotations

import copy
import json
import time

import pytest
from fastapi.testclient import TestClient

from agent_auth.approvals import signing
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import AgentInfo, Method
from agent_auth.sync import client, messages, peers as peers_mod, tailnet
from agent_auth.sync.server import create_app
from agent_auth.vault.base import PasswordLogin, Secret
from agent_auth.vault.local import InvalidVault, LocalVault, validate
from test_approvals import service

ORIGIN = "https://example.com"
ADDR_A, ADDR_B = "100.64.0.1:19877", "100.64.0.2:19877"


class Machine:
    def __init__(self, home, phone, address):
        home.mkdir()
        self.home, self.address = home, address
        self.devices = DeviceRegistry(home / "devices.json")
        self.devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
        self.vault = LocalVault(home / "vault.json", self.devices)
        self.identity = peers_mod.load_identity(home)
        self.peers = peers_mod.PeerRegistry(home / "peers.json")

    def http(self, source="100.64.0.9"):
        """A client whose requests land on this machine's listener, arriving from `source`."""
        return TestClient(create_app(self.home, "100.64.0.1"), client=(source, 40000))


@pytest.fixture
def a(tmp_path, phone):
    return Machine(tmp_path / "a", phone, ADDR_A)


@pytest.fixture
def b(tmp_path, phone):
    return Machine(tmp_path / "b", phone, ADDR_B)


def link(a: Machine, b: Machine) -> None:
    invite = peers_mod.open_invite(a.home, a.identity, a.address)
    client.join(b.home, invite.to_code(), b.address, http=a.http())


# -- the tailnet rule ------------------------------------------------------------


def test_tailnet_addresses():
    assert tailnet.is_tailnet("100.64.0.1") and tailnet.is_tailnet("100.127.255.254")
    assert tailnet.is_tailnet("fd7a:115c:a1e0::1")
    for outside in ("192.168.1.10", "10.0.0.1", "100.63.255.255", "100.128.0.0", "8.8.8.8", "127.0.0.1", "nonsense"):
        assert not tailnet.is_tailnet(outside)
    assert tailnet.dialable("100.64.0.1:19877") and not tailnet.dialable("192.168.1.10:19877")
    assert not tailnet.dialable("evil.example:19877") and not tailnet.dialable("100.64.0.1")


def test_never_binds_outside_the_tailnet(monkeypatch):
    monkeypatch.setenv("AGENT_AUTH_SYNC_BIND", "0.0.0.0")
    with pytest.raises(tailnet.NoTailnet):
        tailnet.bind_address()
    monkeypatch.setenv("AGENT_AUTH_SYNC_BIND", "100.64.0.1")
    assert tailnet.bind_address() == "100.64.0.1"


def test_requests_from_outside_the_tailnet_are_refused(a):
    assert a.http("192.168.1.50").get("/healthz").status_code == 403
    assert a.http("127.0.0.1").get("/healthz").status_code == 403  # loopback only if bound to loopback
    assert a.http("100.64.0.9").get("/healthz").status_code == 200


# -- linking two machines --------------------------------------------------------


def test_invite_and_join_exchange_keys(a, b):
    link(a, b)
    assert a.peers.get(b.identity.node_id).public_key == b.identity.public_key
    assert a.peers.get(b.identity.node_id).address == ADDR_B
    assert b.peers.get(a.identity.node_id).public_key == a.identity.public_key
    assert not (a.home / "sync_invite.json").exists()  # spent


def test_an_invite_works_once(a, b, tmp_path, phone):
    invite = peers_mod.open_invite(a.home, a.identity, a.address)
    client.join(b.home, invite.to_code(), b.address, http=a.http())
    c = Machine(tmp_path / "c", phone, "100.64.0.3:19877")
    with pytest.raises(ValueError, match="refused"):
        client.join(c.home, invite.to_code(), c.address, http=a.http())
    assert a.peers.get(c.identity.node_id) is None


def test_join_without_the_code_is_refused_and_guessing_closes_the_invite(a, b):
    invite = peers_mod.open_invite(a.home, a.identity, a.address)
    forged = peers_mod.Invite(invite.address, invite.node_id, invite.name, invite.public_key, "guess")
    for _ in range(peers_mod.INVITE_MAX_FAILURES):
        with pytest.raises(ValueError, match="refused"):
            client.join(b.home, forged.to_code(), b.address, http=a.http())
    assert a.peers.list() == [] and b.peers.list() == []
    with pytest.raises(ValueError, match="refused"):  # the real code no longer works either
        client.join(b.home, invite.to_code(), b.address, http=a.http())


def test_an_expired_invite_is_refused(a, b, monkeypatch):
    invite = peers_mod.open_invite(a.home, a.identity, a.address)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + peers_mod.INVITE_TTL_S + 1)
    with pytest.raises(ValueError, match="expired"):
        client.join(b.home, invite.to_code(), b.address, http=a.http())


def test_the_secret_is_not_stored_or_sent(a, b):
    invite = peers_mod.open_invite(a.home, a.identity, a.address)
    assert invite.secret not in (a.home / "sync_invite.json").read_text()
    sent = []
    http = a.http()
    real_post = http.post
    http.post = lambda url, **kw: sent.append(json.dumps(kw["json"])) or real_post(url, **kw)
    client.join(b.home, invite.to_code(), b.address, http=http)
    assert sent and invite.secret not in sent[0]


def test_join_refuses_an_invite_pointing_off_the_tailnet(a, b):
    bad = peers_mod.Invite("203.0.113.5:19877", a.identity.node_id, "x", a.identity.public_key, "s")
    with pytest.raises(ValueError, match="outside the tailnet"):
        client.join(b.home, bad.to_code(), b.address, http=a.http())


# -- syncing ---------------------------------------------------------------------


def test_sync_leaves_both_machines_with_the_union(a, b):
    link(a, b)
    a.vault.set_password(ORIGIN, "work", PasswordLogin("u", Secret("from-a")))
    b.vault.set_password("https://other.example", "home", PasswordLogin("u", Secret("from-b")))
    result = client.sync_with(b.home, b.peers.list()[0], http=a.http())
    assert result.ok, result
    assert a.vault.export() == b.vault.export()
    assert {x.origin for x in a.vault.accounts()} == {ORIGIN, "https://other.example"}


def test_a_deletion_travels_and_is_not_undone(a, b):
    link(a, b)
    a.vault.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p")))
    peer_a = b.peers.list()[0]
    client.sync_with(b.home, peer_a, http=a.http())
    stale = b.vault.export()  # a copy from before the delete
    a.vault.remove(ORIGIN, "work")
    client.sync_with(b.home, peer_a, http=a.http())
    assert a.vault.accounts() == [] and b.vault.accounts() == []
    b.vault.merge_from(stale)  # an old copy turning up later changes nothing
    assert b.vault.accounts() == []


def test_a_secret_added_on_one_machine_unlocks_on_the_other(a, b, phone, audit):
    link(a, b)
    a.vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("s3cret")))
    client.sync_with(b.home, b.peers.list()[0], http=a.http())
    svc = service(b.devices, audit)
    methods = [Method.PASSWORD]
    signed = svc.build_request(
        origin=ORIGIN,
        account="work",
        methods=methods,
        agent=AgentInfo(client="t", session="s"),
        keys=b.vault.key_requests(ORIGIN, "work", methods),
    )
    grant = svc.accept(signed, phone.decide(signed))
    assert b.vault.unlock(ORIGIN, "work", methods, grant.keys).password.password.reveal() == "s3cret"


def test_nothing_readable_crosses_the_wire(a, b):
    link(a, b)
    a.vault.set_password(ORIGIN, "work", PasswordLogin("gabriel", Secret("s3cret-on-the-wire")))
    seen = []
    http = a.http()
    real_post = http.post

    def spy(url, **kw):
        response = real_post(url, **kw)
        seen.append(json.dumps(kw["json"]) + response.text)
        return response

    http.post = spy
    b.vault.set_password(ORIGIN, "b", PasswordLogin("other-user", Secret("another-secret")))
    assert client.sync_with(b.home, b.peers.list()[0], http=http).ok
    assert not any(s in seen[0] for s in ("s3cret-on-the-wire", "another-secret", "gabriel", "other-user"))


# -- who may sync ----------------------------------------------------------------


def exchange(a: Machine, envelope: dict):
    return a.http().post("/v1/sync", json=envelope)


def test_a_tailnet_node_that_was_never_invited_is_ignored(a, b):
    a.vault.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p")))
    before = a.vault.export()
    wipe = {"v": 1, "items": {}, "deleted": {i: 1 for i in before["items"]}}
    envelope = messages.seal(b.identity.key, sender=b.identity.node_id, recipient=a.identity.node_id, vault=wipe)
    r = exchange(a, envelope)
    assert r.status_code == 403 and "known peer" in r.json()["detail"]
    assert a.vault.export() == before


def test_tampered_misaddressed_stale_and_replayed_messages_are_refused(a, b, tmp_path, phone):
    link(a, b)
    me, to = b.identity.node_id, a.identity.node_id
    good = messages.seal(b.identity.key, sender=me, recipient=to, vault=b.vault.export())

    tampered = copy.deepcopy(good)
    tampered["msg"]["vault"]["deleted"]["itm_aaaaaaaaaaaa"] = 1
    assert "signature" in exchange(a, tampered).json()["detail"]

    other_key = messages.seal(signing.generate_private_key(), sender=me, recipient=to, vault=b.vault.export())
    assert "signature" in exchange(a, other_key).json()["detail"]

    elsewhere = messages.seal(b.identity.key, sender=me, recipient="syn_someone_else", vault=b.vault.export())
    assert "another machine" in exchange(a, elsewhere).json()["detail"]

    old = messages.seal(b.identity.key, sender=me, recipient=to, vault=b.vault.export())
    old["msg"]["ts"] -= messages.MAX_SKEW_S + 5
    old["sig"] = signing.sign(b.identity.key, old["msg"])
    assert "too old" in exchange(a, old).json()["detail"]

    listener = a.http()  # one listener, so its replay memory persists across the two posts
    assert listener.post("/v1/sync", json=good).status_code == 200
    assert "already seen" in listener.post("/v1/sync", json=good).json()["detail"]

    for junk in ({}, {"msg": "x", "sig": 1}, {"msg": {"from": 5}, "sig": "x"}):
        assert exchange(a, junk).status_code == 403


def test_a_malformed_vault_from_a_real_peer_changes_nothing(a, b):
    link(a, b)
    a.vault.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p")))
    before = a.vault.export()
    bad = {"v": 1, "items": {"itm_aaaaaaaaaaaa": {"origin": ORIGIN}}, "deleted": {}}
    envelope = messages.seal(b.identity.key, sender=b.identity.node_id, recipient=a.identity.node_id, vault=bad)
    assert exchange(a, envelope).status_code == 403
    assert a.vault.export() == before


def test_an_answer_must_come_from_the_peer_asked_and_match_the_request(a, b, tmp_path, phone):
    link(a, b)
    c = Machine(tmp_path / "c", phone, "100.64.0.3:19877")
    b.peers.add(c.identity.node_id, "c", c.identity.public_key, c.address)
    c.peers.add(b.identity.node_id, "b", b.identity.public_key, b.address)
    # b asks a, but the connection lands on c (a wrong address, or a hostile tailnet node).
    result = client.sync_with(b.home, b.peers.get(a.identity.node_id), http=c.http())
    assert not result.ok


def test_removing_a_peer_ends_sync(a, b):
    link(a, b)
    a.peers.remove(b.identity.node_id)
    result = client.sync_with(b.home, b.peers.list()[0], http=a.http())
    assert not result.ok and "known peer" in result.detail


# -- shape checks ----------------------------------------------------------------


def test_validate_accepts_real_vaults_and_rejects_bad_shapes(a):
    a.vault.set_password(ORIGIN, "work", PasswordLogin("u", Secret("p")))
    good = a.vault.export()
    assert validate(copy.deepcopy(good)) == good
    (item_id,) = good["items"]

    def broken(change):
        data = copy.deepcopy(good)
        change(data)
        return data

    cases = [
        lambda d: d.update(v=2),
        lambda d: d.update(items=[]),
        lambda d: d["items"].update({"../../etc": d["items"][item_id]}),
        lambda d: d["items"][item_id].update(kind="note"),
        lambda d: d["items"][item_id].update(extra=1),
        lambda d: d["items"][item_id].update(created=1.5),
        lambda d: d["items"][item_id]["meta"].update(sign_count=True),
        lambda d: d["items"][item_id]["keys"].update({"dev": {"epk": "a"}}),
        lambda d: d["deleted"].update({item_id: "yesterday"}),
    ]
    for change in cases:
        with pytest.raises(InvalidVault):
            validate(broken(change))

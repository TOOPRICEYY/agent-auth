"""The calling side of sync: join a peer, and exchange vaults with peers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.audit.log import AuditLog
from agent_auth.sync import PORT, messages, peers as peers_mod, tailnet
from agent_auth.vault.local import InvalidVault, LocalVault


def _http() -> httpx.Client:
    # trust_env=False: never route vault traffic through a proxy named in the
    # environment. No redirects: a peer cannot bounce us to another address.
    return httpx.Client(timeout=20.0, trust_env=False, follow_redirects=False)


def join(home: Path, code: str, my_address: str | None = None, *, http: httpx.Client | None = None) -> peers_mod.Peer:
    invite = peers_mod.Invite.from_code(code)
    if not tailnet.dialable(invite.address):
        raise ValueError("the invite points outside the tailnet; refusing to connect")
    identity = peers_mod.load_identity(home)
    if invite.node_id == identity.node_id:
        raise ValueError("that invite was made on this machine; run `sync join` on the other one")
    my_address = my_address or f"{tailnet.bind_address()}:{PORT}"
    me = {"node_id": identity.node_id, "name": identity.name, "public_key": identity.public_key, "address": my_address}
    proof = peers_mod.join_proof(invite.secret, inviter=invite.node_id, **me)
    with http or _http() as client:
        r = client.post(f"http://{invite.address}/v1/join", json={**me, "proof": proof})
    if r.status_code != 200:
        raise ValueError(f"the other machine refused: {_detail(r)}")
    # The inviter's key came from the code you pasted, so it is already
    # trusted. The ack shows the other side recorded us, and that whoever
    # answered also holds the code.
    expected = peers_mod.ack_proof(invite.secret, inviter=invite.node_id, joiner=identity.node_id)
    if r.json().get("proof") != expected:
        raise ValueError("the answer did not come from the machine that made the invite")
    peer = peers_mod.PeerRegistry(home / "peers.json").add(invite.node_id, invite.name, invite.public_key, invite.address)
    AuditLog(home / "audit.jsonl").append("sync.peer_added", peer=peer.node_id, name=peer.name, address=peer.address)
    return peer


def _detail(r: httpx.Response) -> str:
    try:
        return str(r.json().get("detail", r.status_code))
    except ValueError:
        return str(r.status_code)


@dataclass(frozen=True)
class Result:
    peer: str
    ok: bool
    detail: str


def sync_with(home: Path, peer: peers_mod.Peer, *, http: httpx.Client | None = None) -> Result:
    """One round trip: send our vault, merge what comes back. Both ends finish with the union."""
    if not tailnet.dialable(peer.address):
        return Result(peer.name, False, "address is not on the tailnet")
    identity = peers_mod.load_identity(home)
    registry = peers_mod.PeerRegistry(home / "peers.json")
    vault = LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"))
    request = messages.seal(identity.key, sender=identity.node_id, recipient=peer.node_id, vault=vault.export())
    try:
        with http or _http() as client:
            r = client.post(f"http://{peer.address}/v1/sync", json=request)
    except httpx.HTTPError as e:
        return Result(peer.name, False, f"unreachable ({type(e).__name__})")
    if r.status_code != 200:
        return Result(peer.name, False, _detail(r))
    try:
        _, theirs = messages.open_(
            r.json(),
            me=identity.node_id,
            peers=registry,
            reply_to=request["msg"]["nonce"],
            expect_from=peer.node_id,
        )
        before = vault.export()
        vault.merge_from(theirs)
    except (messages.BadMessage, InvalidVault, ValueError) as e:
        return Result(peer.name, False, str(e))
    after = vault.export()
    if after != before:
        AuditLog(home / "audit.jsonl").append(
            "sync.merged", peer=peer.node_id, items=len(after["items"]), deleted=len(after["deleted"])
        )
    return Result(peer.name, True, f"{len(after['items'])} items")


def sync_all(home: Path) -> list[Result]:
    return [sync_with(home, peer) for peer in peers_mod.PeerRegistry(home / "peers.json").list()]

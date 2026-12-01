"""This machine's sync identity, the peers it trusts, and open invites."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes

INVITE_TTL_S = 600
INVITE_MAX_FAILURES = 5
CODE_PREFIX = "agentauth-sync:"


def _private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


@dataclass(frozen=True)
class Identity:
    node_id: str
    name: str
    key: ec.EllipticCurvePrivateKey

    @property
    def public_key(self) -> str:
        return signing.public_key_b64u(self.key)


def load_identity(home: Path) -> Identity:
    """A key used for sync and nothing else.

    Deliberately not the broker key that signs approval requests: the sync
    listener talks to the network, and a key should not be exposed to more
    than its one job needs.
    """
    id_path, key_path = home / "sync.json", home / "sync_key.pem"
    if id_path.exists() and key_path.exists():
        meta = json.loads(id_path.read_text())
        return Identity(meta["node_id"], meta["name"], signing.private_key_from_pem(key_path.read_bytes()))
    identity = Identity("syn_" + secrets.token_urlsafe(9), socket.gethostname()[:64], signing.generate_private_key())
    _private(key_path, signing.private_key_to_pem(identity.key))
    _private(id_path, json.dumps({"node_id": identity.node_id, "name": identity.name}).encode())
    return identity


@dataclass(frozen=True)
class Peer:
    node_id: str
    name: str
    public_key: str
    address: str  # tailnet "ip:port"
    added_at: int


class PeerRegistry:
    def __init__(self, path: Path):
        self._path = path

    def _load(self) -> dict[str, Peer]:
        if not self._path.exists():
            return {}
        return {row["node_id"]: Peer(**row) for row in json.loads(self._path.read_text())}

    def _save(self, peers: dict[str, Peer]) -> None:
        _private(self._path, json.dumps([asdict(p) for p in peers.values()], indent=2).encode())

    def list(self) -> list[Peer]:
        return list(self._load().values())

    def get(self, node_id: str) -> Peer | None:
        return self._load().get(node_id)

    def add(self, node_id: str, name: str, public_key: str, address: str) -> Peer:
        signing.load_public_key(public_key)  # raises ValueError if it is not a P-256 point
        peers = self._load()
        peers[node_id] = Peer(node_id, name[:64], public_key, address, int(time.time()))
        self._save(peers)
        return peers[node_id]

    def remove(self, node_id: str) -> bool:
        peers = self._load()
        if peers.pop(node_id, None) is None:
            return False
        self._save(peers)
        return True


# -- invites -------------------------------------------------------------------
#
# The problem is the same as pairing a phone: each machine must learn the
# other's public key and be sure it is the right one, over a network that is
# not trusted to tell them. The answer is the same too: a secret that travels
# by a path the network cannot see. Here you carry it, by pasting one line from
# one terminal into another. The invite code holds the inviter's key, so the
# joiner trusts it directly; the joiner proves it holds the code by sending an
# HMAC of its own key under the secret, never the secret itself.


@dataclass(frozen=True)
class Invite:
    address: str
    node_id: str
    name: str
    public_key: str
    secret: str

    def to_code(self) -> str:
        return CODE_PREFIX + b64u_encode(json.dumps({"v": 1, **asdict(self)}, separators=(",", ":")).encode())

    @classmethod
    def from_code(cls, code: str) -> "Invite":
        code = code.strip()
        if not code.startswith(CODE_PREFIX):
            raise ValueError("that is not a sync invite code")
        try:
            body = json.loads(b64u_decode(code[len(CODE_PREFIX) :]))
            if body.pop("v") != 1:
                raise ValueError("this invite is from a newer version")
            return cls(**body)
        except (KeyError, TypeError, json.JSONDecodeError) as e:
            raise ValueError("the invite code is damaged or incomplete") from e


def open_invite(home: Path, identity: Identity, address: str) -> Invite:
    secret = secrets.token_urlsafe(32)
    # Only a hash is kept on disk: the file proves a code is valid without
    # being usable as one.
    record = {"secret_sha256": hashlib.sha256(secret.encode()).hexdigest(), "expires_at": int(time.time()) + INVITE_TTL_S, "failures": 0}
    _private(home / "sync_invite.json", json.dumps(record).encode())
    return Invite(address, identity.node_id, identity.name, identity.public_key, secret)


def join_proof(secret: str, *, inviter: str, node_id: str, name: str, public_key: str, address: str) -> str:
    message = canonical_bytes(
        {
            "purpose": "agent-auth/sync-join/v1",
            "inviter": inviter,
            "joiner": {"node_id": node_id, "name": name, "public_key": public_key, "address": address},
        }
    )
    return b64u_encode(hmac.new(_proof_key(secret), message, hashlib.sha256).digest())


def ack_proof(secret: str, *, inviter: str, joiner: str) -> str:
    message = canonical_bytes({"purpose": "agent-auth/sync-join-ack/v1", "inviter": inviter, "joiner": joiner})
    return b64u_encode(hmac.new(_proof_key(secret), message, hashlib.sha256).digest())


def _proof_key(secret: str) -> bytes:
    # Proofs are keyed by the hash of the secret, which is what the inviter
    # stored. Knowing the hash requires having seen the code or the 0600 file.
    return hashlib.sha256(secret.encode()).digest()


class InviteError(Exception):
    pass


def redeem_invite(home: Path, identity: Identity, *, node_id: str, name: str, public_key: str, address: str, proof: str) -> str:
    """Check a join against the open invite. On success the invite is spent and the ack proof returned."""
    path = home / "sync_invite.json"
    if not path.exists():
        raise InviteError("no invite is open")
    record = json.loads(path.read_text())
    if time.time() >= record["expires_at"]:
        path.unlink(missing_ok=True)
        raise InviteError("the invite has expired")
    key = bytes.fromhex(record["secret_sha256"])
    message = canonical_bytes(
        {
            "purpose": "agent-auth/sync-join/v1",
            "inviter": identity.node_id,
            "joiner": {"node_id": node_id, "name": name, "public_key": public_key, "address": address},
        }
    )
    expected = b64u_encode(hmac.new(key, message, hashlib.sha256).digest())
    if not hmac.compare_digest(expected.encode(), proof.encode()):
        record["failures"] += 1
        if record["failures"] >= INVITE_MAX_FAILURES:
            path.unlink(missing_ok=True)  # stop guessing; the human can make a new one
        else:
            _private(path, json.dumps(record).encode())
        raise InviteError("the join request did not come from someone holding the invite code")
    path.unlink(missing_ok=True)
    ack = canonical_bytes({"purpose": "agent-auth/sync-join-ack/v1", "inviter": identity.node_id, "joiner": node_id})
    return b64u_encode(hmac.new(key, ack, hashlib.sha256).digest())

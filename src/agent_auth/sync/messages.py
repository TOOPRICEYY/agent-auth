"""Signed sync messages. Pure functions, so the checks can be tested without a network."""

from __future__ import annotations

import secrets
import time

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals import signing
from agent_auth.sync.peers import Peer, PeerRegistry

MAX_SKEW_S = 120


class BadMessage(Exception):
    """A sync message failed a check. The text is safe to log and to return."""


def seal(key: ec.EllipticCurvePrivateKey, *, sender: str, recipient: str, vault: dict, reply_to: str = "") -> dict:
    msg = {
        "v": 1,
        "from": sender,
        "to": recipient,
        "ts": int(time.time()),
        "nonce": secrets.token_urlsafe(16),
        "reply_to": reply_to,
        "vault": vault,
    }
    return {"msg": msg, "sig": signing.sign(key, msg)}


class Replays:
    """Remembers recent nonces. A replay is harmless to the vault (merging is
    idempotent) but there is no reason to do the work, or to answer it."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def fresh(self, nonce: str, now: int) -> bool:
        self._seen = {n: t for n, t in self._seen.items() if now - t <= 2 * MAX_SKEW_S}
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True


def open_(
    envelope: dict,
    *,
    me: str,
    peers: PeerRegistry,
    now: int | None = None,
    replays: Replays | None = None,
    reply_to: str | None = None,
    expect_from: str | None = None,
) -> tuple[Peer, dict]:
    """Verify a message and return (peer, vault). Raises BadMessage.

    Order matters: nothing from the message is acted on, or even looked at
    beyond the sender's id, before the signature has been verified.
    """
    now = int(time.time()) if now is None else now
    try:
        msg, sig = envelope["msg"], envelope["sig"]
        sender = msg["from"]
    except (KeyError, TypeError) as e:
        raise BadMessage("malformed message") from e
    peer = peers.get(sender) if isinstance(sender, str) else None
    if peer is None:
        raise BadMessage("sender is not a known peer")
    try:
        if not isinstance(sig, str) or not signing.verify(peer.public_key, msg, sig):
            raise BadMessage("bad signature")
    except TypeError as e:  # content that cannot be canonicalised, e.g. a float
        raise BadMessage("bad signature") from e
    if msg.get("v") != 1:
        raise BadMessage("unsupported version")
    if expect_from is not None and sender != expect_from:
        raise BadMessage("answer came from a different peer")
    if msg.get("to") != me:
        raise BadMessage("message is addressed to another machine")
    ts = msg.get("ts")
    if not isinstance(ts, int) or abs(now - ts) > MAX_SKEW_S:
        raise BadMessage("message is too old or from the future; check both clocks")
    if reply_to is not None and msg.get("reply_to") != reply_to:
        raise BadMessage("answer does not match the request")
    nonce = msg.get("nonce")
    if not isinstance(nonce, str) or (replays is not None and not replays.fresh(nonce, now)):
        raise BadMessage("message was already seen")
    if not isinstance(msg.get("vault"), dict):
        raise BadMessage("malformed message")
    return peer, msg["vault"]

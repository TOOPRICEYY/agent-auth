"""In-memory mailboxes. Tokens are stored hashed; envelopes are opaque."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field

MAX_PENDING = 10
# Large enough for a key transfer, which carries one sealed key per vault item.
MAX_ENVELOPE_BYTES = 512 * 1024


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class PendingRequest:
    id: str
    expires_at: int
    envelope: dict
    decision: dict | None = None
    decided: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class Mailbox:
    id: str
    broker_hash: str
    device_hash: str
    push_provider: str | None = None
    push_target: str | None = None
    requests: dict[str, PendingRequest] = field(default_factory=dict)
    pairing: dict | None = None
    paired: asyncio.Event = field(default_factory=asyncio.Event)

    def role(self, token: str) -> str | None:
        h = _hash(token)
        if hmac.compare_digest(h, self.broker_hash):
            return "broker"
        if hmac.compare_digest(h, self.device_hash):
            return "device"
        return None

    def sweep(self) -> None:
        now = time.time()
        for rid in [rid for rid, r in self.requests.items() if r.expires_at + 60 < now]:
            del self.requests[rid]

    def pending(self) -> list[PendingRequest]:
        self.sweep()
        now = time.time()
        return [r for r in self.requests.values() if r.decision is None and r.expires_at > now]


class Store:
    def __init__(self) -> None:
        self._boxes: dict[str, Mailbox] = {}

    def create(self) -> tuple[Mailbox, str, str]:
        broker_token = "rb_" + secrets.token_urlsafe(32)
        device_token = "rd_" + secrets.token_urlsafe(32)
        box = Mailbox("mbx_" + secrets.token_urlsafe(12), _hash(broker_token), _hash(device_token))
        self._boxes[box.id] = box
        return box, broker_token, device_token

    def get(self, mailbox_id: str) -> Mailbox | None:
        return self._boxes.get(mailbox_id)

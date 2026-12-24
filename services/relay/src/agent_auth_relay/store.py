"""Mailboxes. Tokens are stored hashed; envelopes are opaque.

Which mailboxes exist is written to disk when a path is given, so that a
restart does not orphan every paired phone. What is in flight (requests,
decisions, a pairing message) lives in memory only: it expires within minutes
and the broker simply asks again.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_PENDING = 10
MAX_PUSH_TARGETS = 8
# Large enough for a key transfer, which carries one sealed key per vault item.
MAX_ENVELOPE_BYTES = 512 * 1024
# Hand-off streams (src/agent_auth/handoff.py). The relay sees only ciphertext.
MAX_STREAMS = 2
MAX_STREAM_S = 15 * 60
MAX_FRAME_BYTES = 1024 * 1024
MAX_INPUT_BYTES = 4096
MAX_QUEUED_INPUT = 64


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


MAX_DECISIONS = 8  # answers kept for one request; see PendingRequest


@dataclass
class PendingRequest:
    """One request and the answers posted to it.

    Every holder of the device token may answer, and the relay cannot tell an
    approver that counts from a device nobody has confirmed: only the broker
    can. So answers are kept in order, and the broker reads past the ones it
    will not accept. `passed` is how many it has read past; while an answer it
    has not seen is waiting, the request is not shown to the apps.
    """

    id: str
    expires_at: int
    envelope: dict
    decisions: list[dict] = field(default_factory=list)
    passed: int = 0
    decided: asyncio.Event = field(default_factory=asyncio.Event)  # replaced after each answer

    @property
    def decision(self) -> dict | None:
        return self.decisions[0] if self.decisions else None

    def unseen(self) -> bool:
        return len(self.decisions) > self.passed


@dataclass
class Stream:
    """One hand-off. Down holds only the latest picture: an old one is worth
    nothing once a newer exists, so a slow phone skips frames rather than
    queueing them. Up is a short queue, because no tap or keystroke may be lost."""

    id: str
    expires_at: float
    down: tuple[int, str] | None = None
    down_changed: asyncio.Event = field(default_factory=asyncio.Event)
    up: list[tuple[int, str]] = field(default_factory=list)
    up_changed: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class Mailbox:
    id: str
    broker_hash: str
    device_hash: str
    push_provider: str | None = None
    push_target: str | None = None
    # Every approver's address, newest last. The two fields above are the
    # latest one, kept for state files and code from before there were several.
    push_targets: list[tuple[str, str]] = field(default_factory=list)
    requests: dict[str, PendingRequest] = field(default_factory=dict)
    listed: asyncio.Event = field(default_factory=asyncio.Event)  # what the apps are shown changed; replaced each time
    pairing: dict | None = None
    paired: asyncio.Event = field(default_factory=asyncio.Event)
    pairing_at: float = 0.0  # when the device posted it
    pairing_handed: float = 0.0  # when a broker was last given it; 0 for never
    streams: dict[str, Stream] = field(default_factory=dict)

    def role(self, token: str) -> str | None:
        h = _hash(token)
        if hmac.compare_digest(h, self.broker_hash):
            return "broker"
        if hmac.compare_digest(h, self.device_hash):
            return "device"
        return None

    def add_push_target(self, provider: str, target: str) -> None:
        """Register one approver's push address. A second phone adds to the list; it does not replace the first."""
        entry = (provider, target)
        self.push_targets = [t for t in self.push_targets if t != entry] + [entry]
        del self.push_targets[:-MAX_PUSH_TARGETS]
        self.push_provider, self.push_target = provider, target

    def changed(self) -> None:
        """Wake every app that waits for the list of requests to change."""
        self.listed.set()
        self.listed = asyncio.Event()

    def sweep(self) -> None:
        now = time.time()
        for rid in [rid for rid, r in self.requests.items() if r.expires_at + 60 < now]:
            del self.requests[rid]
        for sid in [sid for sid, st in self.streams.items() if st.expires_at < now]:
            del self.streams[sid]

    def pending(self) -> list[PendingRequest]:
        self.sweep()
        now = time.time()
        return [r for r in self.requests.values() if not r.unseen() and r.expires_at > now]


class Store:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._boxes: dict[str, Mailbox] = {}
        if path is not None and path.exists():
            for raw in json.loads(path.read_text())["mailboxes"]:
                box = Mailbox(raw["id"], raw["broker_hash"], raw["device_hash"], raw.get("push_provider"), raw.get("push_target"))
                listed = [(str(p), str(t)) for p, t in raw.get("push_targets", [])]
                if not listed and box.push_provider and box.push_target:
                    listed = [(box.push_provider, box.push_target)]  # a file from before there were several
                box.push_targets = listed[-MAX_PUSH_TARGETS:]
                self._boxes[box.id] = box

    def create(self) -> tuple[Mailbox, str, str]:
        broker_token = "rb_" + secrets.token_urlsafe(32)
        device_token = "rd_" + secrets.token_urlsafe(32)
        box = Mailbox("mbx_" + secrets.token_urlsafe(12), _hash(broker_token), _hash(device_token))
        self._boxes[box.id] = box
        self.save()
        return box, broker_token, device_token

    def get(self, mailbox_id: str) -> Mailbox | None:
        return self._boxes.get(mailbox_id)

    def save(self) -> None:
        """Write the mailbox list. Whole file, to a temporary name first, so a crash leaves the old one."""
        if self._path is None:
            return
        body = json.dumps(
            {
                "mailboxes": [
                    {
                        "id": b.id,
                        "broker_hash": b.broker_hash,
                        "device_hash": b.device_hash,
                        "push_provider": b.push_provider,
                        "push_target": b.push_target,
                        "push_targets": [list(t) for t in b.push_targets],
                    }
                    for b in self._boxes.values()
                ]
            }
        )
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self._path.parent, prefix=".mailboxes-")  # created 0600
        try:
            with os.fdopen(fd, "w") as f:
                f.write(body)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

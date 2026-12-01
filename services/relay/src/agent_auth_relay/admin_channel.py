"""Admin channel: approver apps' signed admin calls to the broker, and the sealed results back.

The relay only queues. Calls are signed by a paired device and their op and
args are sealed to the broker's transport key; results are sealed to a key the
calling app made and signed by the broker. So the relay sees that a call
happened, its size and timing, and nothing else (protocol/ADMIN.md).

Kept beside the mailbox store rather than inside it, keyed by mailbox id, so
nothing about existing mailboxes changes.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from fastapi import Depends, FastAPI, HTTPException, Response
from pydantic import BaseModel

MAX_QUEUED_CALLS = 32
MAX_ADMIN_ENVELOPE_BYTES = 256 * 1024
KEEP_S = 300
MAX_WAIT_S = 30


class EnvelopeIn(BaseModel):
    envelope: dict


@dataclass
class _Box:
    calls: "OrderedDict[str, tuple[float, dict]]" = field(default_factory=OrderedDict)
    results: dict[str, tuple[float, dict]] = field(default_factory=dict)
    seen: dict[str, float] = field(default_factory=dict)  # call ids ever queued, so one cannot be queued twice
    called: asyncio.Event = field(default_factory=asyncio.Event)
    answered: dict[str, asyncio.Event] = field(default_factory=dict)

    def sweep(self) -> None:
        cutoff = time.time() - KEEP_S
        for d in (self.calls, self.results):
            for k in [k for k, (t, _) in d.items() if t < cutoff]:
                del d[k]
        for k in [k for k, t in self.seen.items() if t < cutoff]:
            del self.seen[k]
            self.answered.pop(k, None)


def register(app: FastAPI, box_as) -> None:
    boxes: dict[str, _Box] = {}

    def state(mailbox) -> _Box:
        b = boxes.setdefault(mailbox.id, _Box())
        b.sweep()
        return b

    def size_ok(envelope: dict) -> None:
        if len(json.dumps(envelope)) > MAX_ADMIN_ENVELOPE_BYTES:
            raise HTTPException(413, "envelope too large")

    def call_id(envelope: dict) -> str:
        call = envelope.get("call") if isinstance(envelope, dict) else None
        cid = call.get("id") if isinstance(call, dict) else None
        if not isinstance(cid, str) or not 16 <= len(cid) <= 64:
            raise HTTPException(400, "envelope.call.id missing")
        return cid

    @app.post("/v1/mailboxes/{mailbox_id}/admin", status_code=202)
    async def post_call(body: EnvelopeIn, box=Depends(box_as("device"))):
        size_ok(body.envelope)
        b = state(box)
        cid = call_id(body.envelope)
        if cid in b.seen:
            raise HTTPException(409, "call id already used")
        if len(b.calls) >= MAX_QUEUED_CALLS:
            raise HTTPException(429, "too many admin calls waiting")
        b.calls[cid] = (time.time(), body.envelope)
        b.seen[cid] = time.time()
        b.answered[cid] = asyncio.Event()
        b.called.set()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/admin")
    async def take_calls(wait: int = 0, box=Depends(box_as("broker"))):
        b = state(box)
        if not b.calls and wait > 0:
            b.called.clear()
            try:
                await asyncio.wait_for(b.called.wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        if not b.calls:
            return Response(status_code=204)
        taken = [{"id": k, "envelope": env} for k, (_, env) in b.calls.items()]
        b.calls.clear()
        return {"calls": taken}

    @app.post("/v1/mailboxes/{mailbox_id}/admin/{cid}/result", status_code=202)
    async def post_result(cid: str, body: EnvelopeIn, box=Depends(box_as("broker"))):
        size_ok(body.envelope)
        b = state(box)
        if cid not in b.seen:
            raise HTTPException(404, "no such call")
        if cid in b.results:
            raise HTTPException(409, "already answered")
        b.results[cid] = (time.time(), body.envelope)
        if cid in b.answered:
            b.answered[cid].set()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/admin/{cid}/result")
    async def get_result(cid: str, wait: int = 0, box=Depends(box_as("device"))):
        b = state(box)
        if cid not in b.seen:
            raise HTTPException(404, "no such call")
        if cid not in b.results and wait > 0 and cid in b.answered:
            try:
                await asyncio.wait_for(b.answered[cid].wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        if cid not in b.results:
            return Response(status_code=204)
        _, envelope = b.results.pop(cid)  # delivered once
        return {"envelope": envelope}

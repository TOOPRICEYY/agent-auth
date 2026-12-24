"""Admin channel: approver apps' signed admin calls to the broker, and the sealed results back.

The relay only queues. Calls are signed by a paired device and their op and
args are sealed to the broker's transport key; results are sealed to a key the
calling app made and signed by the broker. So the relay sees that a call
happened, its size and timing, and nothing else (protocol/ADMIN.md).

Kept beside the mailbox store rather than inside it, keyed by mailbox id, so
nothing about existing mailboxes changes.

Delivery is at least once. A call stays queued until the broker posts its
result, and one handed out but not answered within REDELIVER_S is handed out
again. A long poll whose broker has gone (restarted, crashed, its connection
dropped on the way) can still be parked here; when a call arrives it may be
the one woken, and what it takes would otherwise be lost with it. A copy
arriving twice is harmless: the broker accepts each call id once.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

MAX_QUEUED_CALLS = 32
MAX_ADMIN_ENVELOPE_BYTES = 256 * 1024
KEEP_S = 300
MAX_KEPT_RESULTS = 64  # at most 16 MB per mailbox, held for a phone that may have to ask twice
MAX_WAIT_S = 30
REDELIVER_S = 5  # well under a phone's patience, well over a broker's round trip
BROKER_ASKS_EVERY_S = MAX_WAIT_S + 10  # a broker that is there asks again at least this often
MAX_DELIVERIES = 6  # a call the broker keeps dropping (it cannot read it) stops being offered


class EnvelopeIn(BaseModel):
    envelope: dict


@dataclass
class _Box:
    calls: "OrderedDict[str, tuple[float, dict]]" = field(default_factory=OrderedDict)
    results: dict[str, tuple[float, dict]] = field(default_factory=dict)
    seen: dict[str, float] = field(default_factory=dict)  # call ids ever queued, so one cannot be queued twice
    handed: dict[str, tuple[float, int]] = field(default_factory=dict)  # call id -> (last handed out, times)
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
        now = time.time()
        for k, (last, times) in list(self.handed.items()):
            if k not in self.calls:
                del self.handed[k]
            elif times >= MAX_DELIVERIES and now - last >= REDELIVER_S:
                # Offered over and over and never answered: the broker cannot
                # read it. Free its place in the queue.
                del self.calls[k], self.handed[k]

    def due(self, now: float) -> list[str]:
        """Calls to hand out now: never handed out, or handed out and not answered in time."""
        out = []
        for k in self.calls:
            last, times = self.handed.get(k, (0.0, 0))
            if times == 0 or (times < MAX_DELIVERIES and now - last >= REDELIVER_S):
                out.append(k)
        return out

    def next_due(self) -> float | None:
        """When the earliest unanswered call may be handed out again, if any will be."""
        times = [last + REDELIVER_S for k, (last, n) in self.handed.items() if k in self.calls and n < MAX_DELIVERIES]
        return min(times) if times else None

    def answer(self, cid: str) -> None:
        self.calls.pop(cid, None)
        self.handed.pop(cid, None)


def register(app: FastAPI, box_as) -> None:
    boxes: dict[str, _Box] = {}
    asked_at = float("-inf")
    app.state.broker_asks = lambda: time.monotonic() - asked_at < BROKER_ASKS_EVERY_S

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

    async def answer_of(b: _Box, cid: str, wait: int) -> dict | None:
        """The answer to a call, waiting up to `wait` seconds for it.

        Not removed once read: the phone's connection can drop with the answer
        on it, and then it asks again. Only the caller can open it, and it
        goes with everything else after KEEP_S or when room is needed.
        """
        if cid not in b.results and wait > 0 and cid in b.answered:
            try:
                await asyncio.wait_for(b.answered[cid].wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        return b.results[cid][1] if cid in b.results else None

    @app.post("/v1/mailboxes/{mailbox_id}/admin", status_code=202)
    async def post_call(body: EnvelopeIn, wait: int = 0, box=Depends(box_as("device"))):
        """Queue a call. With `wait`, hold on for its answer and return that: one round trip instead of two.

        202 means queued and not answered yet: ask `/result` for it, as without `wait`.
        """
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
        if wait > 0:
            envelope = await answer_of(b, cid, wait)
            if envelope is not None:
                return JSONResponse({"envelope": envelope})
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/admin")
    async def take_calls(wait: int = 0, box=Depends(box_as("broker"))):
        nonlocal asked_at
        asked_at = time.monotonic()
        b = state(box)
        deadline = time.monotonic() + min(max(wait, 0), MAX_WAIT_S)
        while True:
            now = time.time()
            ready = b.due(now)
            left = deadline - time.monotonic()
            if ready or left <= 0:
                break
            # Wake for a new call, or when one handed out earlier falls due again.
            later = b.next_due()
            timeout = left if later is None else max(0.05, min(left, later - now))
            b.called.clear()  # no await since due(): a call posted meanwhile is already in `ready`
            try:
                await asyncio.wait_for(b.called.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                pass
        if not ready:
            return Response(status_code=204)
        now = time.time()
        taken = []
        for k in ready:
            _, times = b.handed.get(k, (0.0, 0))
            b.handed[k] = (now, times + 1)
            taken.append({"id": k, "envelope": b.calls[k][1]})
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
        while len(b.results) > MAX_KEPT_RESULTS:
            del b.results[next(iter(b.results))]  # oldest first: dicts keep the order things were put in
        b.answer(cid)  # answered: not handed out again
        if cid in b.answered:
            b.answered[cid].set()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/admin/{cid}/result")
    async def get_result(cid: str, wait: int = 0, box=Depends(box_as("device"))):
        b = state(box)
        if cid not in b.seen:
            raise HTTPException(404, "no such call")
        envelope = await answer_of(b, cid, wait)
        return Response(status_code=204) if envelope is None else {"envelope": envelope}

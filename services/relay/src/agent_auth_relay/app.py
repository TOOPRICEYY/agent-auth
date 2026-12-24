"""HTTP surface of the relay. See README.md for the endpoint table."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import time
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from agent_auth_relay import admin_channel, push
from agent_auth_relay.store import (
    MAX_DECISIONS,
    MAX_ENVELOPE_BYTES,
    MAX_FRAME_BYTES,
    MAX_INPUT_BYTES,
    MAX_PENDING,
    MAX_QUEUED_INPUT,
    MAX_STREAM_S,
    MAX_STREAMS,
    Mailbox,
    PendingRequest,
    Store,
    Stream,
)

log = logging.getLogger("agent_auth_relay")
MAX_WAIT_S = 30
REDELIVER_S = admin_channel.REDELIVER_S
PUSH_REPORT_S = 2.0  # how long posting a request waits to learn whether its push went out
PUSH_RETRY_S = (1.0, 4.0)
PAIRING_KEEP_S = 120  # a device's answer to a pairing code; the code itself lasts five minutes
# The largest body any endpoint takes is one hand-off frame; the rest is JSON around it.
MAX_BODY_BYTES = MAX_FRAME_BYTES + 64 * 1024


class BodyLimit:
    """Refuse a request body over `limit` before it is read into memory.

    The per-endpoint size checks run on a body that has already been parsed,
    so by themselves they stop nothing: a gigabyte of JSON would be held and
    decoded first. This counts bytes as they arrive and stops there.
    """

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.limit):
            return await self._refuse(send)
        seen = 0
        refused = False

        async def counted():
            nonlocal seen, refused
            if refused:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body") or b"")
                if seen > self.limit:
                    # Answer now, and tell the application the client is gone
                    # so it stops reading. Whatever it sends after is dropped.
                    refused = True
                    await self._refuse(send)
                    return {"type": "http.disconnect"}
            return message

        async def tracked(message):
            if not refused:
                await send(message)

        await self.app(scope, counted, tracked)

    @staticmethod
    async def _refuse(send) -> None:
        body = b'{"detail":"request body too large"}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


class PushTargetIn(BaseModel):
    provider: str
    target: str = Field(max_length=512)


class PairingIn(BaseModel):
    device_id: str = Field(max_length=64)
    name: str = Field(max_length=64)
    public_key: str = Field(max_length=128)
    enc_public_key: str = Field(max_length=128)
    kind: str = Field(default="phone", max_length=16)
    machine_id: str = Field(default="", max_length=64)
    proof: str = Field(max_length=128)


class RequestIn(BaseModel):
    id: str = Field(max_length=64)
    expires_at: int
    envelope: dict


class DecisionIn(BaseModel):
    envelope: dict


class StreamIn(BaseModel):
    expires_at: int


class StreamMessage(BaseModel):
    seq: int = Field(ge=1)
    data: str


# Tailscale's address ranges. Its WireGuard tunnel encrypts traffic to these
# and only devices in your tailnet can reach them.
_TAILNET = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))


def state_path() -> Path | None:
    """RELAY_STATE: where the mailbox list is kept. Unset, mailboxes do not survive a restart."""
    raw = os.environ.get("RELAY_STATE")
    return Path(raw) if raw else None


def load_admin_token() -> str | None:
    """The token that may create mailboxes.

    RELAY_ADMIN_TOKEN_FILE is preferred to RELAY_ADMIN_TOKEN: a service
    definition (launchd plist, systemd unit) is readable by every user, and a
    process's environment by anyone who may inspect the process.
    """
    path = os.environ.get("RELAY_ADMIN_TOKEN_FILE")
    if path:
        token = Path(path).read_text().strip()
        if not token:
            raise SystemExit(f"{path} is empty. Refusing to start with mailbox creation open to anyone.")
        return token
    return os.environ.get("RELAY_ADMIN_TOKEN") or None


def bind_host() -> str:
    """The address to listen on. Loopback or a tailnet address, unless you say otherwise in so many words.

    The relay speaks plain HTTP. On loopback (with `tailscale serve` or another
    HTTPS front on the same machine) or on a tailnet address that is fine. On
    any other address it would put bearer tokens on the network in the clear,
    so that takes RELAY_PUBLIC=1: "I have put TLS in front of this myself."
    """
    host = os.environ.get("RELAY_HOST", "127.0.0.1")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise SystemExit(f"RELAY_HOST={host} is not an IP address.") from None
    if ip.is_loopback or any(ip in net for net in _TAILNET) or os.environ.get("RELAY_PUBLIC") == "1":
        return host
    raise SystemExit(
        f"Refusing to listen on {host}: it is neither loopback nor a Tailscale address, and the relay "
        "speaks plain HTTP. Use RELAY_HOST=127.0.0.1 behind `tailscale serve` (or another HTTPS front). "
        "If TLS is already terminated in front of this address, set RELAY_PUBLIC=1."
    )


def create_app(store: Store | None = None, providers: dict[str, push.PushProvider] | None = None) -> FastAPI:
    store = store or Store(state_path())
    push_failed: set[str] = set()  # asked for in the settings, and not working
    providers = providers if providers is not None else push.from_env(push_failed)
    admin_token = load_admin_token()
    # No interactive documentation or schema: nothing here is for browsing,
    # and the page would be served to anyone who can reach the port.
    app = FastAPI(title="agent-auth relay", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)

    def bearer(authorization: str | None = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        return authorization[7:]

    def box_as(role: str):
        def dep(mailbox_id: str, token: str = Depends(bearer)) -> Mailbox:
            box = store.get(mailbox_id)
            # Same answer for "no such mailbox" and "wrong token", so mailbox
            # ids cannot be probed.
            if box is None or box.role(token) != role:
                raise HTTPException(403, "not allowed")
            return box

        return dep

    def small(envelope: dict) -> None:
        if len(json.dumps(envelope)) > MAX_ENVELOPE_BYTES:
            raise HTTPException(413, "envelope too large")

    ringing: set[asyncio.Task] = set()  # held, or the event loop may drop a task nobody refers to

    async def ring(box: Mailbox, provider: push.PushProvider, target: str, request_id: str, expires_at: int) -> bool:
        """Push once, and again after a failure: a doorbell lost to a network blip is a login nobody hears about."""
        for pause in (*PUSH_RETRY_S, None):
            try:
                await provider.send(target, request_id, max(1, int(expires_at - time.time())))
                return True
            except Exception as e:  # a failed push must not lose the request
                log.warning("push failed: %s", type(e).__name__)
                # Only a network failure or the service's own fault is worth a retry; "no such device" is not.
                status = getattr(getattr(e, "response", None), "status_code", None)
                if pause is None or not (isinstance(e, httpx.TransportError) or (status or 0) >= 500):
                    return False
            await asyncio.sleep(pause)
            req = box.requests.get(request_id)
            if req is None or req.decisions or expires_at <= time.time():
                return False  # answered or withdrawn meanwhile: do not ring for nothing
        return False

    @app.get("/healthz")
    async def healthz():
        # Which push services are switched on (names only), so the admin apps can
        # say whether a request will wake a phone or wait for the app to be opened.
        # `push_failed` is what the settings ask for and could not be switched
        # on: without it a relay with a lost key looks like one that is well.
        # `broker`: one is taking its phones' calls from here. The updater waits for that before it keeps a new version.
        return {"ok": True, "push": sorted(providers), "push_failed": sorted(push_failed), "broker": app.state.broker_asks()}

    @app.post("/v1/mailboxes", status_code=201)
    async def create_mailbox(authorization: str | None = Header(default=None)):
        if admin_token:
            given = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
            if not hmac.compare_digest(given, admin_token):
                raise HTTPException(403, "not allowed")
        box, broker_token, device_token = store.create()
        return {"mailbox_id": box.id, "broker_token": broker_token, "device_token": device_token}

    @app.put("/v1/mailboxes/{mailbox_id}/push-target", status_code=204)
    async def set_push_target(body: PushTargetIn, box: Mailbox = Depends(box_as("device"))):
        if body.provider not in providers:
            raise HTTPException(400, f"push provider {body.provider!r} is not enabled on this relay")
        why = push.check_target(providers[body.provider], body.target)
        if why:
            raise HTTPException(400, why)
        box.add_push_target(body.provider, body.target)
        store.save()
        return Response(status_code=204)

    @app.post("/v1/mailboxes/{mailbox_id}/pairing", status_code=202)
    async def post_pairing(body: PairingIn, box: Mailbox = Depends(box_as("device"))):
        box.pairing = body.model_dump()
        box.pairing_at, box.pairing_handed = time.time(), 0.0
        box.paired.set()
        return {"ok": True}

    def pairing_due(box: Mailbox, now: float) -> bool:
        if box.pairing is not None and now - box.pairing_at > PAIRING_KEEP_S:
            box.pairing = None
        return box.pairing is not None and (box.pairing_handed == 0.0 or now - box.pairing_handed >= REDELIVER_S)

    @app.get("/v1/mailboxes/{mailbox_id}/pairing")
    async def get_pairing(wait: int = 0, box: Mailbox = Depends(box_as("broker"))):
        # At least once, like the admin channel: there is no acknowledgement, so
        # the message stays for PAIRING_KEEP_S and is handed out again when
        # REDELIVER_S has passed. A long poll left parked by a `pair` that has
        # gone (or the one-shot check that the mailbox exists) can no longer
        # swallow it; the pairing still listening gets it a moment later. A
        # listener that has already recorded the device has stopped asking.
        deadline = time.monotonic() + min(max(wait, 0), MAX_WAIT_S)
        while not pairing_due(box, time.time()):
            left = deadline - time.monotonic()
            if left <= 0:
                return Response(status_code=204)
            timeout = left
            if box.pairing is not None:
                timeout = max(0.05, min(left, box.pairing_handed + REDELIVER_S - time.time()))
            box.paired.clear()
            try:
                await asyncio.wait_for(box.paired.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                pass
        box.pairing_handed = time.time()
        return box.pairing

    @app.post("/v1/mailboxes/{mailbox_id}/requests", status_code=202)
    async def post_request(body: RequestIn, box: Mailbox = Depends(box_as("broker"))):
        small(body.envelope)
        if body.expires_at <= time.time():
            raise HTTPException(400, "already expired")
        known = box.requests.get(body.id)
        if known is not None and known.envelope == body.envelope:
            # The broker did not hear our first answer and asked again. The
            # request is here, perhaps already answered: keep it, ring nobody twice.
            return {"ok": True, "pushed": False}
        if len(box.pending()) >= MAX_PENDING:
            raise HTTPException(429, "too many pending requests")
        box.requests[body.id] = PendingRequest(body.id, body.expires_at, body.envelope)
        box.changed()
        # Every approver that registered is woken, not only the one that registered last.
        rings = [
            asyncio.create_task(ring(box, providers[name], target, body.id, body.expires_at))
            for name, target in list(box.push_targets)
            if name in providers
        ]
        if not rings:
            return {"ok": True, "pushed": False}
        # The request is in the mailbox already, so a slow push service holds
        # up nothing: the rest of the ringing goes on after this answer.
        ringing.update(rings)
        for task in rings:
            task.add_done_callback(ringing.discard)
        done, _ = await asyncio.wait(rings, timeout=PUSH_REPORT_S)
        return {"ok": True, "pushed": any(t.result() for t in done)}

    @app.get("/v1/mailboxes/{mailbox_id}/requests")
    async def list_requests(wait: int = 0, seen: str = Query(default="", max_length=1024), box: Mailbox = Depends(box_as("device"))):
        """The requests that wait for an answer. With `wait`, held until they are others than those in `seen`."""
        known = {i for i in seen.split(",") if i}
        deadline = time.monotonic() + min(max(wait, 0), MAX_WAIT_S)
        while True:
            changed, pending = box.listed, box.pending()
            left = deadline - time.monotonic()
            if left <= 0 or {r.id for r in pending} != known:
                return {"requests": [{"id": r.id, "expires_at": r.expires_at, "envelope": r.envelope} for r in pending]}
            # One that runs out leaves the list without anybody touching it.
            runs_out = min((r.expires_at - time.time() for r in pending), default=left)
            try:
                await asyncio.wait_for(changed.wait(), timeout=max(0.05, min(left, runs_out)))
            except asyncio.TimeoutError:
                pass

    @app.delete("/v1/mailboxes/{mailbox_id}/requests/{request_id}", status_code=204)
    async def delete_request(request_id: str, box: Mailbox = Depends(box_as("broker"))):
        if box.requests.pop(request_id, None) is not None:
            box.changed()
        return Response(status_code=204)

    @app.post("/v1/mailboxes/{mailbox_id}/requests/{request_id}/decision", status_code=202)
    async def post_decision(request_id: str, body: DecisionIn, box: Mailbox = Depends(box_as("device"))):
        small(body.envelope)
        req = box.requests.get(request_id)
        if req is None or req.expires_at <= time.time():
            raise HTTPException(404, "no such pending request")
        # Not refused while an earlier answer waits: the relay cannot tell
        # whether that one counts, and the broker takes the first that does.
        if len(req.decisions) >= MAX_DECISIONS:
            raise HTTPException(429, "too many answers to this request")
        req.decisions.append(body.envelope)
        req.decided.set()
        req.decided = asyncio.Event()
        box.changed()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/requests/{request_id}/decision")
    async def get_decision(
        request_id: str, wait: int = 0, after: int | None = None, box: Mailbox = Depends(box_as("broker"))
    ):
        """The first answer; with `after`, the first after those the broker passed over."""
        req = box.requests.get(request_id)
        if req is None:
            raise HTTPException(404, "no such request")
        index = 0 if after is None else max(0, after)
        if after is not None:
            passed = max(req.passed, min(index, len(req.decisions)))
            if passed != req.passed:
                req.passed = passed
                box.changed()  # shown to the apps again
        if index >= len(req.decisions) and wait > 0:
            try:
                await asyncio.wait_for(req.decided.wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        if index >= len(req.decisions):
            return Response(status_code=204)
        return {"envelope": req.decisions[index], "index": index}

    # -- hand-off streams: opaque, end-to-end encrypted, short-lived ---------

    def stream_of(box: Mailbox, stream_id: str) -> Stream:
        box.sweep()
        stream = box.streams.get(stream_id)
        if stream is None:
            raise HTTPException(404, "no such stream")
        return stream

    async def wait_for(event: asyncio.Event, wait: int) -> None:
        if wait > 0:
            try:
                await asyncio.wait_for(event.wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass

    @app.put("/v1/mailboxes/{mailbox_id}/streams/{stream_id}", status_code=204)
    async def open_stream(stream_id: str, body: StreamIn, box: Mailbox = Depends(box_as("broker"))):
        box.sweep()
        if len(stream_id) > 64:
            raise HTTPException(400, "stream id too long")
        if stream_id not in box.streams and len(box.streams) >= MAX_STREAMS:
            raise HTTPException(429, "too many streams")
        box.streams[stream_id] = Stream(stream_id, min(body.expires_at, time.time() + MAX_STREAM_S))
        return Response(status_code=204)

    @app.delete("/v1/mailboxes/{mailbox_id}/streams/{stream_id}", status_code=204)
    async def close_stream(stream_id: str, box: Mailbox = Depends(box_as("broker"))):
        stream = box.streams.pop(stream_id, None)
        if stream:  # wake anyone waiting, so they see it is gone
            stream.down_changed.set()
            stream.up_changed.set()
        return Response(status_code=204)

    @app.post("/v1/mailboxes/{mailbox_id}/streams/{stream_id}/down", status_code=202)
    async def post_down(stream_id: str, body: StreamMessage, box: Mailbox = Depends(box_as("broker"))):
        if len(body.data) > MAX_FRAME_BYTES:
            raise HTTPException(413, "frame too large")
        stream = stream_of(box, stream_id)
        stream.down = (body.seq, body.data)
        stream.down_changed.set()
        stream.down_changed = asyncio.Event()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/streams/{stream_id}/down")
    async def get_down(stream_id: str, after: int = 0, wait: int = 0, box: Mailbox = Depends(box_as("device"))):
        stream = stream_of(box, stream_id)
        if stream.down is None or stream.down[0] <= after:
            await wait_for(stream.down_changed, wait)
            stream = stream_of(box, stream_id)
        if stream.down is None or stream.down[0] <= after:
            return Response(status_code=204)
        return {"seq": stream.down[0], "data": stream.down[1]}

    @app.post("/v1/mailboxes/{mailbox_id}/streams/{stream_id}/up", status_code=202)
    async def post_up(stream_id: str, body: StreamMessage, box: Mailbox = Depends(box_as("device"))):
        if len(body.data) > MAX_INPUT_BYTES:
            raise HTTPException(413, "input too large")
        stream = stream_of(box, stream_id)
        if len(stream.up) >= MAX_QUEUED_INPUT:
            raise HTTPException(429, "too much input queued")
        stream.up.append((body.seq, body.data))
        stream.up_changed.set()
        stream.up_changed = asyncio.Event()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/streams/{stream_id}/up")
    async def get_up(stream_id: str, wait: int = 0, box: Mailbox = Depends(box_as("broker"))):
        stream = stream_of(box, stream_id)
        if not stream.up:
            await wait_for(stream.up_changed, wait)
            stream = stream_of(box, stream_id)
        messages, stream.up = stream.up, []  # delivered once
        return {"messages": [{"seq": q, "data": d} for q, d in messages]}

    admin_channel.register(app, box_as)
    return app


def main() -> None:
    import uvicorn

    uvicorn.run(
        create_app(),
        host=bind_host(),
        port=int(os.environ.get("RELAY_PORT", "8787")),
        # Long polls are always open. Without a limit a restart waits for them, up to half a minute of no relay.
        timeout_graceful_shutdown=1,
        log_level="info",
    )


if __name__ == "__main__":
    main()

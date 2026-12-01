"""HTTP surface of the relay. See README.md for the endpoint table."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from agent_auth_relay import admin_channel, push
from agent_auth_relay.store import MAX_ENVELOPE_BYTES, MAX_PENDING, Mailbox, PendingRequest, Store

log = logging.getLogger("agent_auth_relay")
MAX_WAIT_S = 30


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


def create_app(store: Store | None = None, providers: dict[str, push.PushProvider] | None = None) -> FastAPI:
    store = store or Store()
    providers = providers if providers is not None else push.from_env()
    admin_token = os.environ.get("RELAY_ADMIN_TOKEN")
    app = FastAPI(title="agent-auth relay")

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

    @app.get("/healthz")
    async def healthz():
        # Which push services are switched on (names only), so the admin apps can
        # say whether a request will wake a phone or wait for the app to be opened.
        return {"ok": True, "push": sorted(providers)}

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
        box.push_provider, box.push_target = body.provider, body.target
        return Response(status_code=204)

    @app.post("/v1/mailboxes/{mailbox_id}/pairing", status_code=202)
    async def post_pairing(body: PairingIn, box: Mailbox = Depends(box_as("device"))):
        box.pairing = body.model_dump()
        box.paired.set()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/pairing")
    async def get_pairing(wait: int = 0, box: Mailbox = Depends(box_as("broker"))):
        if box.pairing is None and wait > 0:
            try:
                await asyncio.wait_for(box.paired.wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        if box.pairing is None:
            return Response(status_code=204)
        message, box.pairing = box.pairing, None  # delivered once
        box.paired.clear()
        return message

    @app.post("/v1/mailboxes/{mailbox_id}/requests", status_code=202)
    async def post_request(body: RequestIn, box: Mailbox = Depends(box_as("broker"))):
        small(body.envelope)
        if body.expires_at <= time.time():
            raise HTTPException(400, "already expired")
        if len(box.pending()) >= MAX_PENDING:
            raise HTTPException(429, "too many pending requests")
        box.requests[body.id] = PendingRequest(body.id, body.expires_at, body.envelope)
        pushed = False
        provider = providers.get(box.push_provider or "")
        if provider and box.push_target:
            try:
                await provider.send(box.push_target, body.id, max(1, int(body.expires_at - time.time())))
                pushed = True
            except Exception as e:  # a failed push must not lose the request
                log.warning("push failed: %s", type(e).__name__)
        return {"ok": True, "pushed": pushed}

    @app.get("/v1/mailboxes/{mailbox_id}/requests")
    async def list_requests(box: Mailbox = Depends(box_as("device"))):
        return {"requests": [{"id": r.id, "expires_at": r.expires_at, "envelope": r.envelope} for r in box.pending()]}

    @app.delete("/v1/mailboxes/{mailbox_id}/requests/{request_id}", status_code=204)
    async def delete_request(request_id: str, box: Mailbox = Depends(box_as("broker"))):
        box.requests.pop(request_id, None)
        return Response(status_code=204)

    @app.post("/v1/mailboxes/{mailbox_id}/requests/{request_id}/decision", status_code=202)
    async def post_decision(request_id: str, body: DecisionIn, box: Mailbox = Depends(box_as("device"))):
        small(body.envelope)
        req = box.requests.get(request_id)
        if req is None or req.expires_at <= time.time():
            raise HTTPException(404, "no such pending request")
        if req.decision is not None:
            raise HTTPException(409, "already decided")
        req.decision = body.envelope
        req.decided.set()
        return {"ok": True}

    @app.get("/v1/mailboxes/{mailbox_id}/requests/{request_id}/decision")
    async def get_decision(request_id: str, wait: int = 0, box: Mailbox = Depends(box_as("broker"))):
        req = box.requests.get(request_id)
        if req is None:
            raise HTTPException(404, "no such request")
        if req.decision is None and wait > 0:
            try:
                await asyncio.wait_for(req.decided.wait(), timeout=min(wait, MAX_WAIT_S))
            except asyncio.TimeoutError:
                pass
        if req.decision is None:
            return Response(status_code=204)
        return {"envelope": req.decision}

    admin_channel.register(app, box_as)
    return app


def main() -> None:
    import uvicorn

    uvicorn.run(
        create_app(),
        host=os.environ.get("RELAY_HOST", "127.0.0.1"),
        port=int(os.environ.get("RELAY_PORT", "8787")),
        log_level="info",
    )


if __name__ == "__main__":
    main()

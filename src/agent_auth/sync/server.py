"""The sync listener. Runs as its own process: `agent-auth sync serve`.

Separate from the daemon on purpose. The daemon is the one process that ever
holds a decrypted secret; this one parses messages from the network. Keeping
them apart means a bug here exposes ciphertext and a sync key, not passwords.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError

from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.audit.log import AuditLog
from agent_auth.sync import messages, peers as peers_mod, tailnet
from agent_auth.vault.local import InvalidVault, LocalVault

log = logging.getLogger("agent_auth.sync")
MAX_BODY_BYTES = 8 * 1024 * 1024
INTERVAL_S = 300


class JoinIn(BaseModel):
    node_id: str = Field(max_length=64, pattern=r"^syn_[A-Za-z0-9_-]+$")
    name: str = Field(max_length=64)
    public_key: str = Field(max_length=128)
    address: str = Field(max_length=64)
    proof: str = Field(max_length=128)


def create_app(home: Path, bound: str) -> FastAPI:
    identity = peers_mod.load_identity(home)
    registry = peers_mod.PeerRegistry(home / "peers.json")
    from agent_auth.policy.engine import PolicyEngine

    # With the owner's rules about which approver a site accepts, as the daemon's vault has.
    vault = LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"), PolicyEngine.following(home / "policy.toml").may_approve)
    audit = AuditLog(home / "audit.jsonl")
    replays = messages.Replays()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def refuse(status: int, why: str) -> JSONResponse:
        return JSONResponse({"detail": why}, status_code=status)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        source = request.client.host if request.client else ""
        if not tailnet.source_allowed(source, bound):
            return refuse(403, "not from the tailnet")
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            return refuse(413, "too large")
        return await call_next(request)

    async def body_json(request: Request) -> dict | None:
        chunks, size = [], 0
        async for chunk in request.stream():  # counted, because Content-Length can be absent or wrong
            size += len(chunk)
            if size > MAX_BODY_BYTES:
                return None
            chunks.append(chunk)
        try:
            data = json.loads(b"".join(chunks))
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "node_id": identity.node_id}

    @app.post("/v1/join")
    async def join(request: Request):
        data = await body_json(request)
        try:
            body = JoinIn.model_validate(data)
        except ValidationError:
            return refuse(400, "malformed join")
        if not tailnet.dialable(body.address):
            return refuse(400, "the joining machine's address is not on the tailnet")
        fields = body.model_dump(exclude={"proof"})
        try:
            ack = peers_mod.redeem_invite(home, identity, proof=body.proof, **fields)
            registry.add(**fields)
        except (peers_mod.InviteError, ValueError) as e:
            audit.append("sync.join_refused", reason=str(e))
            return refuse(403, str(e))
        audit.append("sync.peer_added", peer=body.node_id, name=body.name, address=body.address)
        return {"proof": ack}

    @app.post("/v1/sync")
    async def sync(request: Request):
        data = await body_json(request)
        if data is None:
            return refuse(400, "malformed message")
        try:
            peer, theirs = messages.open_(data, me=identity.node_id, peers=registry, replays=replays)
            before = vault.export()
            vault.merge_from(theirs)
        except (messages.BadMessage, InvalidVault) as e:
            return refuse(403, str(e))
        merged = vault.export()
        if merged != before:
            audit.append("sync.merged", peer=peer.node_id, items=len(merged["items"]), deleted=len(merged["deleted"]))
        return messages.seal(
            identity.key, sender=identity.node_id, recipient=peer.node_id, vault=merged, reply_to=data["msg"]["nonce"]
        )

    return app


async def _periodic(home: Path) -> None:
    from agent_auth.sync import client

    while True:
        await asyncio.sleep(INTERVAL_S)
        try:
            await asyncio.to_thread(client.sync_all, home)
        except Exception as e:  # keep the loop alive; the next round may work
            log.warning("periodic sync failed: %s", type(e).__name__)


def serve(home: Path) -> None:
    import uvicorn

    from agent_auth.hardening import harden_process
    from agent_auth.sync import PORT

    harden_process()
    bound = tailnet.bind_address()
    app = create_app(home, bound)

    @app.on_event("startup")
    async def _start() -> None:
        app.state.periodic = asyncio.create_task(_periodic(home))

    uvicorn.run(app, host=bound, port=PORT, log_level="warning", proxy_headers=False, server_header=False)

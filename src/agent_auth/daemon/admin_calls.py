"""Signed calls from the approver apps, and those of them that need this process: its browser sessions and waiting requests."""

from __future__ import annotations

import asyncio
import json

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from agent_auth.admin_api import AdminError, Scope, op
from agent_auth.daemon import browsing, core, logins, sessions


@core.app.post(core.ADMIN_CALL_PATH)
async def admin_call(request: Request):
    """A signed call from an approver app on this computer: the same envelope as over the relay.

    Loopback only (the daemon listens on 127.0.0.1 and checks Host). The
    answer is sealed to the caller's reply key and signed by the broker, so a
    program squatting on this port while the daemon is down learns nothing
    and cannot forge a reply the app would accept.
    """
    from agent_auth.admin_api import AdminError, admin_for

    body = await request.body()
    if len(body) > core.MAX_ADMIN_CALL_BYTES:
        raise HTTPException(413, "call too large")
    try:
        result = await asyncio.to_thread(admin_for(core._broker()).dispatch, body, "local")
    except AdminError as e:
        raise HTTPException(400, e.message) from e
    return JSONResponse(content=json.loads(result) if isinstance(result, (str, bytes)) else result)

# -- admin ops that need this process's browser state (protocol/ADMIN.md) -----

_loop_for_admin: asyncio.AbstractEventLoop | None = None


@core.app.on_event("startup")
async def _remember_loop():
    global _loop_for_admin
    _loop_for_admin = asyncio.get_running_loop()


@op("requests.accounts", Scope.READ, summary="The accounts a request waiting on the phone could be made for instead")
def _admin_requests_accounts(broker, args: dict, ctx) -> dict:
    from agent_auth.approvals.accounts import alternatives

    request, others = alternatives(broker, str(args.get("request_id", "")))
    if request is None:
        raise AdminError("not_found", "that request is no longer waiting")
    return {"account": request.account, "others": [{"label": a.label, "default": logins._is_default(a)} for a in others]}


@op("requests.switch_account", Scope.WRITE, summary="Take a waiting request back and have it made again for another account")
def _admin_requests_switch(broker, args: dict, ctx) -> dict:
    """Nothing is approved by this. The new request comes to the phone like any other, and is approved or denied there."""
    from agent_auth.approvals.accounts import alternatives, switch

    request_id, label = args.get("request_id"), args.get("label")
    if not isinstance(request_id, str) or not isinstance(label, str):
        raise AdminError("bad_args", "request_id and label are required")
    if _loop_for_admin is None:
        raise AdminError("unavailable", "the daemon is not running")

    async def go():
        request, _ = alternatives(broker, request_id)
        if request is None:
            raise AdminError("not_found", "that request is no longer waiting")
        if not broker.policy.may_approve(ctx.device, request.origin):
            raise AdminError("not_allowed", "this approver may not answer for that site")
        if not switch(broker, request_id, label):
            raise AdminError("not_found", "that request cannot be made for that account")
        broker.audit.append("request.account_switched", request_id=request_id, origin=request.origin, before=request.account,
                            account=label, device_id=ctx.device_id)

    asyncio.run_coroutine_threadsafe(go(), _loop_for_admin).result(timeout=30)
    return {"switched": True, "account": label}


@op("sessions.list", Scope.READ, summary="The agent's browser sessions on this computer")
def _admin_sessions_list(broker, args: dict, ctx) -> dict:
    data = browsing._meta()
    return {
        "sessions": [
            {
                "name": n,
                "url": row.get("url", ""),
                "last_used": row.get("last_used", ""),
                "open": n in browsing.live,
                "signing_in": n in browsing.headed,
            }
            for n, row in data.items()
        ]
    }


@op("sessions.revoke", Scope.WRITE, summary="Close an agent browser session and delete its sign-ins")
def _admin_sessions_revoke(broker, args: dict, ctx) -> dict:
    name = args.get("name")
    if not isinstance(name, str) or name not in browsing._meta():
        raise AdminError("not_found", "no such session")
    if _loop_for_admin is None:
        raise AdminError("unavailable", "the daemon is not running")
    # Handlers run off the event loop; closing a browser must happen on it.
    asyncio.run_coroutine_threadsafe(sessions._revoke(name), _loop_for_admin).result(timeout=30)
    broker.audit.append("session.revoked", session=name, by=ctx.device_id)
    return {"revoked": name}

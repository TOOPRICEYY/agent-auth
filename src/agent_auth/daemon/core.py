"""The web app that everything else in this package adds its addresses to, the check that every request passes first, and
the one broker object (vault, policy, approvers, audit log) behind them all."""

from __future__ import annotations

import logging
import re

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from agent_auth import HOME
from agent_auth.approvals import ask_page
from agent_auth.hardening import check_request, needs_admin, needs_browser

log = logging.getLogger("agent_auth.daemon")
NAME_RE = re.compile(r"(?!\.{1,2}\Z)[a-zA-Z0-9._-]{1,64}\Z")  # a folder is named after it, so neither "." nor ".."


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


# The admin apps' endpoint. It takes no bearer token: every call carries its
# own signature from a paired device's key, checked by the dispatcher, so a
# token the login user (and so the agent) could read would add nothing.
ADMIN_CALL_PATH = "/admin/call"
# An import carries a whole password-manager export, sealed; nothing else comes close.
MAX_ADMIN_CALL_BYTES = 64 * 1024 * 1024


def _registry_corrupt(request, exc):
    """devices.json was altered. Say so instead of failing with a bare 500."""
    from fastapi.responses import JSONResponse

    return JSONResponse({"detail": str(exc)}, status_code=503)


def _install_handlers() -> None:
    from agent_auth.approvals.devices import RegistryCorrupt

    app.add_exception_handler(RegistryCorrupt, _registry_corrupt)


_install_handlers()


@app.middleware("http")
async def _guard(request: Request, call_next):
    path = request.url.path
    if path == ADMIN_CALL_PATH and request.method == "POST":
        problem = check_request(request.headers.get("host"), None, signed_call=True)
    elif path == ask_page.PATH and request.method == "GET":
        problem = check_request(request.headers.get("host"), None, open_page=True)
    else:
        problem = check_request(
            request.headers.get("host"),
            request.headers.get("authorization"),
            admin=needs_admin(request.method, path),
            browser=needs_browser(path),
        )
    if problem:
        return JSONResponse({"detail": problem}, status_code=401)
    if path not in ("/health", ADMIN_CALL_PATH, ask_page.PATH):
        from agent_auth.policy.lockout import Lockout

        # The whole agent API, not only new logins: a lockout also stops the
        # agent browsing with sessions it already has.
        if _broker_state is not None and (broken := _broker_state.policy.refresh()):
            # Hand-edited while running, and no longer valid. The old rules
            # may be looser than what the owner just tried to write.
            return JSONResponse(
                {"detail": f"The agent-auth policy file has an error, so nothing is allowed until it is fixed: {broken}"},
                status_code=503,
            )
        if Lockout(HOME / "lockout.json").locked():
            return JSONResponse(
                {
                    "detail": "The user has stopped the agent from using agent-auth (lockout from their approver app). "
                    "Do not retry; tell the user.",
                    "locked_out": True,
                },
                status_code=423,
            )
    return await call_next(request)


def _refuse_blocked(url: str) -> None:
    """The person's "never let the agent ask" list. Refused before anything rings a phone."""
    from agent_auth.policy.engine import origin_of

    try:
        origin = origin_of(url)
    except ValueError:
        return  # the endpoint itself reports a bad URL
    if _broker().policy.blocked(origin):
        raise HTTPException(403, f"The user does not let the agent ask for {origin}. Do not retry; tell the user.")


_broker_state = None


def _broker():
    """Built on first use so the plain session-sharing flow has no extra setup."""
    global _broker_state
    if _broker_state is None:
        from agent_auth.state import load_broker

        try:
            _broker_state = load_broker()
        except (ValueError, TypeError) as e:  # what policy/engine.py raises for a file it cannot use
            raise HTTPException(
                503, f"agent-auth cannot start signing in: one of its files has an error, most likely policy.toml: {e}"
            ) from e
    return _broker_state

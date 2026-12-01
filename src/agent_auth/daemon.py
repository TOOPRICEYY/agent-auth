"""Long-lived Playwright owner. Each session gets a browser profile of its own.

The agent's browser never opens the profile you browse with. Upstream did that
so existing logins applied, and it is gone for three reasons:

  * It destroyed cookies. Playwright starts Chrome with a mock keychain, so
    Chrome could not read the cookies your own Chrome had encrypted with the
    real one, and wrote new ones your own Chrome could not read in turn.
    Reproduced on macOS with Chrome 158: one agent session left the profile
    with no readable cookies, i.e. signed out everywhere.
  * Chrome 136 and later refuse to be automated on their default profile
    directory at all.
  * It handed the agent every session you have, with no approval. A broker
    whose point is that each login is approved should not start from there.

To let the agent use a browser you run yourself, start that browser with
`--remote-debugging-port` and a `--user-data-dir` that is not its default, and
set AGENT_AUTH_CDP. Nothing here launches a browser on a profile it did not
create.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from playwright.async_api import Browser, BrowserContext, Playwright, async_playwright
from pydantic import BaseModel

from agent_auth import HOME, ensure_home
from agent_auth.hardening import check_request, harden_process, needs_admin

NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
META_PATH = HOME / "meta.json"
# True unless the user attached a browser they started themselves. The name is
# historical: isolated profiles used to be the opt-in, now they are the rule.
ISOLATED = not os.environ.get("AGENT_AUTH_CDP", "").strip()


def _windows_unavailable() -> str | None:
    """Why a window opened by this daemon would not reach anyone's screen, or None.

    In separate-user mode the daemon is another account. sudo gives it a clean
    environment and it is outside your desktop session, so a browser window it
    opens exists but is never shown (macOS) or cannot open at all (Linux). A
    hand-off would then wait for a person who cannot see it.
    """
    from agent_auth import separate

    installed = separate.load()
    if installed is None or not installed.is_service_process():
        return None
    return (
        f"The broker runs as {installed.service_user} (separate-user mode), and a window it opens cannot be "
        "shown on your screen, so signing in by hand is not available in this mode yet."
    )


def _login_headless() -> bool:
    """Whether broker-driven logins run without a window.

    A window is on your screen, and anything else on your screen can look at
    it and click in it. In separate-user mode that is the one way left for an
    agent to reach a login in progress (press "show password", take a
    screenshot), so there the broker types credentials only into a browser
    with no window. The hand-off to you (`sign_in`) still opens one, and holds
    no secret of the broker's.
    """
    setting = os.environ.get("AGENT_AUTH_LOGIN_HEADLESS", "").strip().lower()
    if setting in ("1", "true", "yes"):
        return True
    if setting in ("0", "false", "no"):
        return False
    from agent_auth import separate

    installed = separate.load()
    return bool(installed and installed.is_service_process())

pw: Playwright | None = None
live: dict[str, BrowserContext] = {}
headed: set[str] = set()
active_channel: str = "unknown"
# one shared context when attached to a browser the user started (AGENT_AUTH_CDP)
system_ctx: BrowserContext | None = None
cdp_browser: Browser | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _meta() -> dict:
    ensure_home()
    if META_PATH.exists():
        return json.loads(META_PATH.read_text())
    return {}


def _save_meta(data: dict) -> None:
    ensure_home()
    META_PATH.write_text(json.dumps(data, indent=2))


def _check_name(name: str) -> str:
    if not NAME_RE.match(name):
        raise HTTPException(400, "name must be 1-64 chars: letters, digits, . _ -")
    return name


def _profile(name: str) -> Path:
    return ensure_home() / "profiles" / name


def _touch(name: str, url: str | None = None) -> dict:
    data = _meta()
    row = data.get(name, {"created": _now()})
    if url:
        row["url"] = url
    row["last_used"] = _now()
    data[name] = row
    _save_meta(data)
    return row


async def _close(name: str) -> None:
    ctx = live.pop(name, None)
    headed.discard(name)
    if ctx and ctx is not system_ctx:
        try:
            await ctx.close()
        except Exception:
            pass


def _ensure_chromium() -> None:
    marker = ensure_home() / ".chromium"
    if marker.exists():
        return
    subprocess.run(
        [sys.executable, "-m", "playwright", "install", "chromium"],
        check=True,
    )
    marker.write_text("ok\n")


async def _launch_isolated(path: Path, *, headless: bool) -> BrowserContext:
    global active_channel
    if not pw:
        raise HTTPException(503, "playwright not started")
    env = os.environ.get("AGENT_AUTH_CHANNEL", "").strip()
    channels: list[str | None]
    if env in ("chromium", "bundled"):
        channels = [None]
    elif env:
        channels = [env]
    else:
        channels = ["chrome", "msedge", None]
    errors: list[str] = []
    for ch in channels:
        kwargs: dict = {"headless": headless, "viewport": {"width": 1280, "height": 860}}
        if ch:
            kwargs["channel"] = ch
        else:
            _ensure_chromium()
        try:
            ctx = await pw.chromium.launch_persistent_context(str(path), **kwargs)
            active_channel = ch or "chromium"
            return ctx
        except Exception as e:
            errors.append(f"{ch or 'chromium'}: {e}")
    raise HTTPException(500, "No browser available. " + " | ".join(errors[-3:]))


async def _launch_system() -> BrowserContext:
    """Attach to a browser the user started with remote debugging (AGENT_AUTH_CDP)."""
    global active_channel, system_ctx, cdp_browser
    if not pw:
        raise HTTPException(503, "playwright not started")
    if system_ctx:
        return system_ctx
    cdp = os.environ.get("AGENT_AUTH_CDP", "").strip()
    try:
        cdp_browser = await pw.chromium.connect_over_cdp(cdp)
    except Exception as e:
        raise HTTPException(
            502,
            f"Could not attach to the browser at {cdp}. Start it with --remote-debugging-port and a "
            "--user-data-dir that is not its default profile, or unset AGENT_AUTH_CDP.",
        ) from e
    system_ctx = cdp_browser.contexts[0] if cdp_browser.contexts else await cdp_browser.new_context()
    active_channel = "cdp"
    return system_ctx


async def _ctx_for(name: str, *, headless: bool) -> BrowserContext:
    if not ISOLATED:
        ctx = await _launch_system()
        live[name] = ctx
        headed.add(name)
        return ctx
    existing = live.get(name)
    want_headed = not headless
    if existing and ((name in headed) == want_headed):
        return existing
    await _close(name)
    ctx = await _launch_isolated(_profile(name), headless=headless)
    live[name] = ctx
    if want_headed:
        headed.add(name)
    return ctx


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
    else:
        problem = check_request(
            request.headers.get("host"),
            request.headers.get("authorization"),
            admin=needs_admin(request.method, request.url.path),
        )
    if problem:
        return JSONResponse({"detail": problem}, status_code=401)
    if path not in ("/health", ADMIN_CALL_PATH):
        from agent_auth.policy.lockout import Lockout

        # The whole agent API, not only new logins: a lockout also stops the
        # agent browsing with sessions it already has.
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


@app.post(ADMIN_CALL_PATH)
async def admin_call(request: Request):
    """A signed call from an approver app on this computer: the same envelope as over the relay.

    Loopback only (the daemon listens on 127.0.0.1 and checks Host). The
    answer is sealed to the caller's reply key and signed by the broker, so a
    program squatting on this port while the daemon is down learns nothing
    and cannot forge a reply the app would accept.
    """
    from agent_auth.admin_api import AdminError, admin_for

    body = await request.body()
    if len(body) > MAX_ADMIN_CALL_BYTES:
        raise HTTPException(413, "call too large")
    try:
        result = await asyncio.to_thread(admin_for(_broker()).dispatch, body, "local")
    except AdminError as e:
        raise HTTPException(400, e.message) from e
    return JSONResponse(content=json.loads(result) if isinstance(result, (str, bytes)) else result)


@app.on_event("startup")
async def _startup():
    global pw
    ensure_home()
    harden_process()
    pw = await async_playwright().start()
    # Sync runs as its own process (see agent_auth/sync/server.py for why).
    from agent_auth.sync.admin import start_if_linked

    asyncio.get_running_loop().run_in_executor(None, start_if_linked, ensure_home())
    _start_admin_channel()


_admin_task: asyncio.Task | None = None


def _start_admin_channel() -> None:
    """Serve the approver apps' admin calls over the relay (protocol/ADMIN.md), if paired through one."""
    global _admin_task
    from agent_auth.state import load_relay_config

    relay = load_relay_config(ensure_home())
    if not relay or _admin_task is not None:
        return
    from agent_auth.admin_api import admin_for
    from agent_auth.admin_api.relay_transport import serve

    _admin_task = asyncio.get_running_loop().create_task(
        serve(admin_for(_broker()), relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"])
    )


@app.on_event("shutdown")
async def _shutdown():
    global system_ctx, cdp_browser
    for task in handoffs.values():
        task.cancel()
    if ISOLATED:
        for name in list(live):
            await _close(name)
    elif system_ctx and not cdp_browser:
        try:
            await system_ctx.close()
        except Exception:
            pass
    system_ctx = None
    cdp_browser = None
    if pw:
        await pw.stop()


@app.get("/health")
async def health():
    return {
        "ok": True,
        "browser": active_channel,
        "isolated": ISOLATED,
        "sessions": list(_meta()),
        "open": list(live),
        "signing_in": list(headed),
    }


class SignInIn(BaseModel):
    url: str
    reason: str = ""
    client: str = "unknown"


# Hand-offs streamed to the approver app, by session name (agent_auth/handoff.py).
handoffs: dict[str, asyncio.Task] = {}
# After a decline or no answer, the same site cannot ask again for this long:
# an agent must not be able to ring the phone until someone taps Approve.
HANDOFF_COOLDOWN_S = 600
_handoff_quiet: dict[str, float] = {}
# Sessions whose hand-off is being set up (page opening) and is not in `handoffs` yet.
_handoff_starting: set[str] = set()


def _relay_channel():
    from agent_auth import state
    from agent_auth.approvals.channels.relay import RelayChannel

    relay = state.load_relay_config(HOME)
    return RelayChannel(relay["base_url"], relay["mailbox_id"], relay["broker_token"]) if relay else None


async def _start_handoff(name: str, body: SignInIn) -> dict:
    """Sign in by hand through the approver app: the browser has no window here."""
    from agent_auth.policy.engine import origin_of

    channel = _relay_channel()
    if channel is None:
        return {"ok": False, "message": f"{_windows_unavailable()} No approver app is paired either. Tell the user."}
    if name in handoffs and not handoffs[name].done():
        return {"ok": True, "message": f"A hand-off for '{name}' is already on the user's approver app."}
    if _handoff_starting or any(not t.done() for t in handoffs.values()):
        return {"ok": False, "message": "The user is already signing in to something else on their phone. Try again after."}
    try:
        origin = origin_of(body.url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if _handoff_quiet.get(origin, 0) > time.time():
        return {"ok": False, "message": f"The user declined or did not answer a sign-in to {origin} just now. Do not ask again yet."}
    broker = _broker()
    # Taken before the first await. Opening the page can take most of a
    # minute, and a second request arriving meanwhile must find the slot
    # occupied, or both would ring the phone.
    _handoff_starting.add(name)
    try:
        ctx = await _ctx_for(name, headless=True)
        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        try:
            await page.goto(body.url, wait_until="domcontentloaded", timeout=45000)
        except Exception as e:  # nothing to show, so do not ring the phone
            return {"ok": False, "message": f"Could not open {body.url}: {str(e).splitlines()[0]}"}
        _touch(name, body.url)
        return _run_handoff(name, body, origin, page, channel)
    finally:
        _handoff_starting.discard(name)


def _run_handoff(name: str, body: SignInIn, origin: str, page, channel) -> dict:
    """Ring the phone and start the stream. No awaits: the slot passes from "starting" to "live" in one step."""
    from agent_auth import handoff
    from agent_auth.approvals.models import AgentInfo

    broker = _broker()
    signed, stream_private = handoff.build_request(
        broker_id=broker.broker_id,
        key=broker.key,
        origin=origin,
        session=name,
        reason=body.reason or "The agent needs you to sign in.",
        agent=AgentInfo(client=body.client, session=name),
    )

    async def go() -> str:
        try:
            outcome = await handoff.run(
                signed=signed,
                stream_private=stream_private,
                channel=channel,
                devices=broker.devices,
                screen=handoff.PageScreen(page),
                may_approve=broker.policy.may_approve,
                audit=broker.audit,
            )
            if outcome in ("denied", "timeout", "rejected"):
                _handoff_quiet[origin] = time.time() + HANDOFF_COOLDOWN_S
            return outcome
        except Exception as e:  # the relay went away, the page closed: end quietly
            broker.audit.append("handoff.failed", request_id=signed.request.id, error=type(e).__name__)
            return "failed"

    handoffs[name] = asyncio.create_task(go())
    return {
        "ok": True,
        "message": (
            f"Sent '{name}' at {body.url} to the user's approver app. They approve there, then sign in by "
            "hand on their phone. When they say they are done, call complete_sign_in. Never ask for their password."
        ),
    }


def _handoff_live(name: str) -> bool:
    task = handoffs.get(name)
    return task is not None and not task.done()


class BrowseIn(BaseModel):
    url: str | None = None


class LoginIn(BaseModel):
    url: str
    account: str | None = None
    reason: str = ""
    client: str = "unknown"


_broker_state = None


def _broker():
    """Built on first use so the plain session-sharing flow has no extra setup."""
    global _broker_state
    if _broker_state is None:
        from agent_auth.state import load_broker

        _broker_state = load_broker()
    return _broker_state


@app.get("/grants")
async def grants():
    """Approvals still standing: what the agent may do without a new prompt."""
    return {"grants": _broker().approvals.standing() if _broker_state is not None else []}


@app.post("/grants/revoke")
async def revoke_grants():
    """End every standing approval now, instead of waiting for it to run out."""
    return {"revoked": _broker().approvals.revoke_all() if _broker_state is not None else 0}


@app.get("/sessions")
async def list_sessions():
    data = _meta()
    return {
        "sessions": [
            {
                "name": n,
                **row,
                "open": n in live,
                "signing_in": n in headed,
            }
            for n, row in data.items()
        ]
    }


@app.post("/sessions/{name}/sign-in")
async def sign_in(name: str, body: SignInIn):
    name = _check_name(name)
    _refuse_blocked(body.url)
    if _windows_unavailable():
        return await _start_handoff(name, body)
    ctx = await _ctx_for(name, headless=False)
    page = await ctx.new_page() if not ISOLATED else (ctx.pages[0] if ctx.pages else await ctx.new_page())
    await page.goto(body.url, wait_until="domcontentloaded", timeout=45000)
    _touch(name, body.url)
    which = active_channel
    extra = "" if ISOLATED else " This is the browser you attached with AGENT_AUTH_CDP."
    return {
        "ok": True,
        "message": (
            f"Opened {which} for '{name}' at {body.url}.{extra} "
            "When the page is signed in, call complete_sign_in. Never ask for their password."
        ),
    }


@app.post("/sessions/{name}/complete")
async def complete(name: str):
    name = _check_name(name)
    if _handoff_live(name):
        handoffs.pop(name).cancel()  # whatever was signed in so far is what counts
    if name not in live and system_ctx is None:
        raise HTTPException(400, "no browser is open for this session; call sign_in first")
    ctx = live.get(name) or system_ctx
    if ctx is None:
        raise HTTPException(400, "no browser is open for this session; call sign_in first")
    cookies = await ctx.cookies()
    if ISOLATED:
        await _close(name)
        reuse = "The window is closed; browse will reopen this isolated profile."
    else:
        headed.discard(name)
        reuse = "Your browser stays open so follow-up browse uses the same logged-in profile."
    _touch(name)
    hosts = sorted({c.get("domain", "") for c in cookies})
    return {
        "ok": True,
        "cookie_count": len(cookies),
        "domains": hosts,
        "message": f"Session '{name}' ready ({len(cookies)} cookies). {reuse}",
    }


@app.post("/sessions/{name}/browse")
async def browse(name: str, body: BrowseIn):
    name = _check_name(name)
    if _handoff_live(name):
        # The user is typing into this page on their phone. The agent reads it afterwards, not during.
        return {"ok": False, "message": f"The user is signing in to '{name}' on their approver app. Wait, then call complete_sign_in."}
    meta = _meta()
    url = body.url or (meta.get(name) or {}).get("url")
    if not url:
        raise HTTPException(400, "pass url, or sign_in first so a default url is stored")
    if _broker_state is not None or (HOME / "policy.toml").exists():
        _refuse_blocked(url)
    if name in live:
        ctx = live[name]
    elif system_ctx is not None:
        ctx = system_ctx
    else:
        ctx = await _ctx_for(name, headless=ISOLATED)
    page = await ctx.new_page() if not ISOLATED else (ctx.pages[0] if ctx.pages else await ctx.new_page())
    await page.goto(url, wait_until="domcontentloaded", timeout=45000)
    await asyncio.sleep(4)
    _touch(name, url)
    if "/sign-in" in page.url or "/login" in page.url:
        return {
            "ok": False,
            "login_required": True,
            "url": page.url,
            "text": (
                f"LOGIN_REQUIRED at {page.url}. Call sign_in for '{name}', "
                "wait for the user to finish, then complete_sign_in."
            ),
        }
    text = await page.inner_text("body")
    return {"ok": True, "url": page.url, "text": text[:12000]}


@app.delete("/sessions/{name}")
async def revoke(name: str):
    name = _check_name(name)
    if _handoff_live(name):
        handoffs.pop(name).cancel()
    await _close(name)
    data = _meta()
    data.pop(name, None)
    _save_meta(data)
    if ISOLATED:
        shutil.rmtree(_profile(name), ignore_errors=True)
    return {"ok": True, "message": f"revoked '{name}'"}


# -- brokered login: stored credentials, approved from a paired phone ---------


@app.get("/accounts")
async def accounts(url: str | None = None):
    """Labels only. Nothing returned here is secret."""
    from agent_auth.policy.engine import origin_of

    origin = origin_of(url) if url else None
    return {
        "accounts": [
            {
                "origin": a.origin,
                "label": a.label,
                "methods": [
                    m
                    for m, have in (
                        ("password", a.has_password),
                        ("totp", a.has_totp),
                        ("passkey", bool(a.passkey_rp_ids)),
                    )
                    if have
                ],
            }
            for a in _broker().vault.accounts(origin)
        ]
    }


@app.post("/sessions/{name}/login")
async def login(name: str, body: LoginIn):
    """Open the page and get past its login wall without the agent seeing a secret.

    Falls back to the human hand-off (sign_in / complete_sign_in) whenever the
    broker has nothing stored, policy forbids automation, or the phone says no.
    """
    from agent_auth.approvals.models import AgentInfo
    from agent_auth.policy.engine import origin_of
    from agent_auth.vault.base import Account

    name = _check_name(name)
    _refuse_blocked(body.url)
    if _handoff_live(name):
        return {"status": "needs_human", "detail": f"The user is signing in to '{name}' on their approver app. Wait for them."}
    try:
        origin = origin_of(body.url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    broker = _broker()
    candidates = broker.vault.accounts(origin)
    if body.account:
        candidates = [a for a in candidates if a.label == body.account]
    if len(candidates) > 1:
        labels = ", ".join(a.label for a in candidates)
        return {"status": "needs_choice", "detail": f"several accounts for {origin}: {labels}. Ask the user which one."}
    # No stored account still gets a pass through the orchestrator: it may
    # already be signed in, and if not the answer is a clean human hand-off.
    account = candidates[0] if candidates else Account(origin=origin, label=body.account or "default")

    ctx = await _ctx_for(name, headless=_login_headless())
    page = await ctx.new_page() if not ISOLATED else (ctx.pages[0] if ctx.pages else await ctx.new_page())
    await page.goto(body.url, wait_until="domcontentloaded", timeout=45000)
    _touch(name, body.url)

    outcome = await broker.orchestrator.login(
        session=name,
        page=page,
        account=account,
        agent=AgentInfo(client=body.client, session=name),
        reason=body.reason,
    )
    if outcome.status == "signed_in":
        headed.discard(name)
        # Remember where the login ended up, not the login page it started on,
        # so the next `browse` without a URL does not walk back into the wall.
        _touch(name, page.url)
    result = outcome.as_dict()
    if outcome.status == "needs_human" and _windows_unavailable():
        # sign_in will not open a window here; it sends the page to the approver app.
        result["detail"] = (
            f"{result.get('detail') or ''} Call sign_in: the page will open on the user's approver app, "
            "where they can sign in by hand."
        ).strip()
    return result


class EnrolIn(BaseModel):
    url: str
    account: str = "default"
    wait_s: int = 120
    # Enclave mode: the approver (device id or name) that makes and keeps the
    # key. Empty means the default, vault mode.
    enclave: str = ""


@app.post("/sessions/{name}/passkey")
async def enrol_passkey(name: str, body: EnrolIn):
    """Capture a passkey the human registers for the agent, and store it in the vault.

    The human does the registering: they must already be signed in and they
    press the site's own "add a passkey" button in the window this opens. For
    that one page, Chrome's built-in software authenticator answers instead of
    Touch ID or a security key, and the new key goes into the vault sealed to
    the paired approvers. Using it later still needs an approval.

    Reached by `agent-auth passkey add`, not by an MCP tool.
    """
    from agent_auth.auth.passkey import enroll, rp_id_matches
    from agent_auth.policy.engine import is_secure_origin, origin_of
    from agent_auth.vault.local import NoDevice

    name = _check_name(name)
    try:
        origin = origin_of(body.url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not is_secure_origin(origin):
        raise HTTPException(400, f"{origin} is not HTTPS; passkeys do not work there")
    if why := _windows_unavailable():
        return {"status": "failed", "detail": f"{why} Registering a passkey needs that window."}

    holder = None
    if body.enclave:
        broker = _broker()
        holder = next(
            (d for d in broker.devices.list() if body.enclave in (d.device_id, d.name)),
            None,
        )
        if holder is None:
            raise HTTPException(400, f"no paired approver is called {body.enclave!r}; see `agent-auth devices`")
        if not broker.policy.may_approve(holder, origin):
            raise HTTPException(400, f"policy does not accept {holder.name} as an approver for {origin}")

    ctx = await _ctx_for(name, headless=False)
    page = await ctx.new_page() if not ISOLATED else (ctx.pages[0] if ctx.pages else await ctx.new_page())
    await page.goto(body.url, wait_until="domcontentloaded", timeout=45000)
    if holder is not None:
        return await _enrol_enclave(page, origin, body, holder)
    credential = await enroll(page, wait_ms=max(5, min(body.wait_s, 600)) * 1000)
    if credential is None:
        return {"status": "timeout", "detail": "no passkey was registered in the window before time ran out"}
    if not rp_id_matches(credential.rp_id, origin):
        # The page registered a key for some other site (an embedded identity
        # provider, say). Storing it under this origin would be wrong.
        return {"status": "failed", "detail": f"the passkey was registered for {credential.rp_id}, not for {origin}"}
    broker = _broker()
    try:
        broker.vault.save_passkey(origin, body.account, credential)
    except NoDevice as e:
        return {"status": "failed", "detail": str(e)}
    broker.audit.append("vault.added", origin=origin, account=body.account, kinds=["passkey"], rp_id=credential.rp_id)
    return {"status": "stored", "detail": f"passkey for {credential.rp_id} stored as {origin} [{body.account}]"}


async def _enrol_enclave(page, origin: str, body: EnrolIn, holder) -> dict:
    """Enclave mode: the approver makes the key and keeps it; the vault records only its public half."""
    from agent_auth.approvals.service import ApprovalError
    from agent_auth.auth.enclave_passkey import EnclaveRefused, enrol

    broker = _broker()
    try:
        passkey = await enrol(
            page,
            origin=origin,
            account=body.account,
            holder=holder.device_id,
            existing=broker.vault.enclave_passkeys(origin, body.account),
            approvals=broker.approvals,
            audit=broker.audit,
            wait_s=max(5, min(body.wait_s, 600)),
        )
    except (EnclaveRefused, ApprovalError) as e:
        return {"status": "failed", "detail": str(e)}
    if passkey is None:
        return {"status": "timeout", "detail": "no passkey was registered in the window before time ran out"}
    broker.vault.save_enclave_passkey(origin, body.account, passkey)
    broker.audit.append(
        "vault.added", origin=origin, account=body.account, kinds=["passkey"], rp_id=passkey.rp_id, held_by=holder.device_id
    )
    return {
        "status": "stored",
        "detail": f"passkey for {passkey.rp_id} created on {holder.name} and recorded as {origin} [{body.account}]",
        "enclave": holder.name,
    }


# -- admin ops that need this process's browser state (protocol/ADMIN.md) -----

from agent_auth.admin_api import AdminError, Scope, op  # noqa: E402

_loop_for_admin: asyncio.AbstractEventLoop | None = None


@app.on_event("startup")
async def _remember_loop():
    global _loop_for_admin
    _loop_for_admin = asyncio.get_running_loop()


@op("sessions.list", Scope.READ, summary="The agent's browser sessions on this computer")
def _admin_sessions_list(broker, args: dict, ctx) -> dict:
    data = _meta()
    return {
        "sessions": [
            {
                "name": n,
                "url": row.get("url", ""),
                "last_used": row.get("last_used", ""),
                "open": n in live,
                "signing_in": n in headed,
            }
            for n, row in data.items()
        ]
    }


@op("sessions.revoke", Scope.WRITE, summary="Close an agent browser session and delete its sign-ins")
def _admin_sessions_revoke(broker, args: dict, ctx) -> dict:
    name = args.get("name")
    if not isinstance(name, str) or name not in _meta():
        raise AdminError("not_found", "no such session")
    if _loop_for_admin is None:
        raise AdminError("unavailable", "the daemon is not running")
    # Handlers run off the event loop; closing a browser must happen on it.
    asyncio.run_coroutine_threadsafe(revoke(name), _loop_for_admin).result(timeout=30)
    broker.audit.append("session.revoked", session=name, by=ctx.device_id)
    return {"revoked": name}

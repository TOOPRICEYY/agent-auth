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
import contextlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from playwright.async_api import Browser, BrowserContext, Playwright, async_playwright
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeout
from pydantic import BaseModel

from agent_auth import HOME, ensure_home
from agent_auth.approvals import ask_page
from agent_auth.hardening import check_request, harden_process, needs_admin, needs_browser

log = logging.getLogger("agent_auth.daemon")
NAME_RE = re.compile(r"(?!\.{1,2}\Z)[a-zA-Z0-9._-]{1,64}\Z")  # a folder is named after it, so neither "." nor ".."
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
    from agent_auth.files import write_private

    write_private(META_PATH, json.dumps(data, indent=2))


def _check_name(name: str) -> str:
    if not NAME_RE.match(name):
        raise HTTPException(400, "name must be 1-64 chars: letters, digits, . _ - and not just dots")
    return name


def _who(client: str) -> str:
    """What a caller calls itself, as the phone and the log may show it. Not the name that stands for the person's own Chrome."""
    from agent_auth.approvals.fill import plain

    said = plain(client)[:60]
    return said if said and said != "chrome-extension" else "unknown"


def _profile(name: str) -> Path:
    return ensure_home() / "profiles" / _check_name(name)  # whoever asks: these folders are also deleted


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


def _forget(name: str, ctx: BrowserContext) -> None:
    if live.get(name) is ctx:
        live.pop(name, None)
        headed.discard(name)


_download: subprocess.Popen | None = None
_download_lock = threading.Lock()
_stopping = False


def _stop_download() -> None:
    """End a download under way: it runs for minutes, in a thread that the process would wait for before it exits."""
    global _stopping
    with _download_lock:
        _stopping = True
        if (running := _download) is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(running.pid, signal.SIGTERM)


def _ensure_chromium() -> None:
    """Download Playwright's Chromium unless the one this version of Playwright wants is here.

    Each Playwright drives one exact Chromium. The marker therefore names the
    version it was written for: after an upgrade the old browser is still on
    disk, and is no use.
    """
    from importlib.metadata import version

    marker = ensure_home() / ".chromium"
    want = version("playwright")
    if marker.exists() and marker.read_text().strip() == want:
        return
    global _download
    command = [sys.executable, "-m", "playwright", "install", "chromium"]
    with _download_lock:
        if _stopping:
            raise RuntimeError("the daemon is stopping")
        # A group of its own, so that stopping it reaches the programs it starts.
        running = _download = subprocess.Popen(command, start_new_session=True)
    try:
        if code := running.wait():
            raise subprocess.CalledProcessError(code, command)
    finally:
        _download = None
    marker.write_text(want + "\n")


_chromium_lock = asyncio.Lock()


async def _have_chromium() -> None:
    """`_ensure_chromium`, off the event loop: a download takes minutes, and the phone and other sessions go on meanwhile."""
    async with _chromium_lock:
        await asyncio.to_thread(_ensure_chromium)


async def _start_browser(path: Path, kwargs: dict) -> BrowserContext:
    for again in (False, True):
        try:
            return await pw.chromium.launch_persistent_context(str(path), **kwargs)
        except Exception as e:
            if again or "channel" in kwargs or "Executable doesn't exist" not in str(e):
                raise
            # Playwright's Chromium was fetched once and is gone: it lives in a cache, and caches get cleaned.
            (HOME / ".chromium").unlink(missing_ok=True)
            await _have_chromium()
    raise AssertionError("unreachable")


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
    from agent_auth import browsers

    for ch in channels:
        if ch and (why := browsers.unsafe_for_service(ch)):
            # In separate-user mode the broker does not run a browser the
            # login user (and so the agent) could have replaced.
            errors.append(f"{ch}: {why}")
            continue
        # No downloads: a file the agent's URL makes the browser save would land
        # in the broker's own folders, next to its keys.
        kwargs: dict = {"headless": headless, "viewport": {"width": 1280, "height": 860}, "accept_downloads": False}
        if ch:
            kwargs["channel"] = ch
        try:
            if not ch:
                await _have_chromium()
            ctx = await _start_browser(path, kwargs)
            active_channel = ch or "chromium"
            return ctx
        except Exception as e:
            errors.append(f"{ch or 'chromium'}: {str(e).splitlines()[0] if str(e) else type(e).__name__}")
            log.warning("could not start %s: %s", ch or "chromium", e)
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
    # A browser that crashes, or is closed by the person, must not leave a dead
    # entry behind: every later call for this session would fail on it.
    ctx.on("close", lambda *_: _forget(name, ctx))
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


def _web_url(url: str) -> str:
    """The only addresses the broker's browser is ever sent to: https, or http on this computer.

    The address comes from the agent, and the browser runs as the broker.
    `file:` would read the broker's own files (its token, its relay
    credentials) back to the agent as page text; `javascript:` would run the
    agent's script inside the session's page, where the next login types a
    password; `chrome:`, `view-source:` and the rest have no business here
    either. So this is an allow-list, checked on every endpoint that
    navigates, before anything else happens.
    """
    from agent_auth.policy.engine import is_secure_origin, origin_of

    if not isinstance(url, str) or len(url) > 4096 or any(ord(c) < 0x20 for c in url):
        raise HTTPException(400, "not a web address")
    try:
        origin = origin_of(url.strip())
    except ValueError:
        raise HTTPException(400, "only https:// web addresses can be opened (http:// only for localhost)") from None
    if not is_secure_origin(origin):
        raise HTTPException(400, f"{origin} is not HTTPS; agent-auth only opens https:// pages (http:// only for localhost)")
    return url.strip()


async def _goto(page, url: str) -> int | None:
    """Navigate, then make sure where the browser ended up is still a web page. Returns the HTTP status, if there was one.

    A connection that broke on the way is tried once more. A page that cannot
    be opened is PageUnavailable, in words the agent can pass on.
    """
    url = _web_url(url)
    _seen(page)
    for last in (False, True):
        try:
            answer = await page.goto(url, wait_until="domcontentloaded", timeout=45000)
            break
        except PlaywrightTimeout:
            raise PageUnavailable(url, "it did not load within 45 seconds") from None
        except PlaywrightError as e:
            why = _NET_ERROR.search(e.message)
            if why and why[1] in _DROPPED and not last:
                await asyncio.sleep(1)
                continue
            raise PageUnavailable(url, why[1] if why else "agent-auth's browser closed or crashed") from None
    await _still_web(page)
    return answer.status if answer is not None else None


class PageUnavailable(HTTPException):
    def __init__(self, url: str, why: str):
        self.dropped = why in _HUNG_UP
        parts = urlsplit(url)  # without the query, which can carry a token
        super().__init__(502, f"Could not open {parts.scheme}://{parts.netloc}{parts.path}: {why}. It can be tried again.")


_NET_ERROR = re.compile(r"net::(ERR_[A-Z0-9_]+)")
_DROPPED = {
    "ERR_CONNECTION_RESET", "ERR_CONNECTION_CLOSED", "ERR_CONNECTION_REFUSED", "ERR_EMPTY_RESPONSE", "ERR_NETWORK_CHANGED",
    "ERR_INTERNET_DISCONNECTED", "ERR_NAME_NOT_RESOLVED", "ERR_TIMED_OUT", "ERR_CONNECTION_TIMED_OUT",
    "ERR_HTTP2_PROTOCOL_ERROR", "ERR_QUIC_PROTOCOL_ERROR",
}
# The connection stood and the site's end broke it off. Some sites do that, and not a 403, to a browser they do not want.
_HUNG_UP = {"ERR_CONNECTION_RESET", "ERR_CONNECTION_CLOSED", "ERR_EMPTY_RESPONSE", "ERR_HTTP2_PROTOCOL_ERROR", "ERR_QUIC_PROTOCOL_ERROR"}


async def _still_web(page) -> None:
    if urlsplit(page.url).scheme not in ("https", "http"):
        try:
            await page.goto("about:blank")
        except Exception:
            pass
        raise HTTPException(400, "the page moved to an address that is not a web page; nothing was read")


# One thing at a time per session. While the broker is signing in (the phone
# may take many minutes to answer, and then a password is typed), no other call
# may touch that session's browser: not a `browse` that navigates the page
# under the login, not a `complete` or a revoke that closes it. Attached to a
# browser of the person's own there is one browser for every session, so a
# login there holds all of them.
_busy: dict[str, str] = {}
_WHOLE_BROWSER = "*"


def _refuse_busy(name: str) -> None:
    what = _busy.get(name) or _busy.get(_WHOLE_BROWSER)
    if what:
        raise HTTPException(409, f"Session '{name}' is busy: {what} is in progress. Wait for it to finish, then try again.")


@contextlib.contextmanager
def _holding(name: str, what: str, *, secret: bool = False):
    """Hold the session for `what`. No await between the check and the claim, so two calls cannot both get it."""
    key = _WHOLE_BROWSER if (secret and not ISOLATED) else name
    if key == _WHOLE_BROWSER and _busy:
        raise HTTPException(409, f"The browser is busy: {next(iter(_busy.values()))} is in progress. Try again after.")
    _refuse_busy(name)
    _busy[key] = what
    try:
        yield
    finally:
        _busy.pop(key, None)


_watched: "weakref.WeakSet" = weakref.WeakSet()


def _seen(page):
    """Watch a page from before its first navigation (auth/settle.py), and close it if it crashes.

    A crashed page stays in its browser and refuses everything; closed, the
    next call gets a new one.
    """
    from agent_auth.auth import settle

    settle.watch(page)
    if page not in _watched:
        _watched.add(page)
        page.on("crash", lambda p: asyncio.ensure_future(_drop(p)))
    return page


async def _drop(page) -> None:
    with contextlib.suppress(Exception):
        await page.close()


async def _page_for(ctx: BrowserContext, *, fresh: bool = False):
    """The page a call works in.

    `fresh` is for anything that types a secret: a new page, and in a profile
    of the broker's own every older page closed, so nothing left over from
    earlier navigation is in the document the password goes into.
    """
    if not ISOLATED:
        return _seen(await ctx.new_page())
    if not fresh:
        return _seen(ctx.pages[0] if ctx.pages else await ctx.new_page())
    page = _seen(await ctx.new_page())
    for old in list(ctx.pages):
        if old is not page:
            try:
                await old.close()
            except Exception:
                pass
    return page


def _sign_in_page(origin: str, asked: str) -> str:
    """Where the broker goes to sign in: the page the owner named for the site, when they named one.

    An approval names a site, and the agent names the address. On a site that
    also hosts other people's pages, "any page on this site" includes pages
    with a password box that are not the site's login. `login_url` in the
    policy file takes the choice away from the agent.
    """
    return _broker().policy.for_origin(origin).login_url or asked


def _page_note(origin: str, url: str, reason: str, in_a_tab: bool = False) -> str:
    """The reason shown on the phone, with the page named first when it is not the site's front page or the one the owner named.

    `in_a_tab`: the login goes into a page that is open in Chrome, so the
    address the owner named for the site does not decide where.
    """
    reason = _no_note(reason)
    named = _broker().policy.for_origin(origin).login_url
    parts = urlsplit(url)
    path = parts.path or "/"
    if named and (not in_a_tab or path == (urlsplit(named).path or "/")):
        return reason
    known = _pages_used().get(origin, [])
    if path == "/" and not parts.query and "/" in (known or ["/"]):
        return reason
    new = ", NOT the page used before" if known and path not in known else ""
    return f"[page {_short(path)}{'?…' if parts.query else ''}{new}] {reason}".strip()


def _private_note(wish, now_at: str) -> str:
    """The same for the extension's private window: the page that agent-auth opened there, and where it is now if that differs.

    A page can give itself another address without being another page, so what the tab says it is on is not enough.
    """
    opened = urlsplit(wish.url)
    path, origin = opened.path or "/", f"{opened.scheme}://{opened.netloc}"
    known = _pages_used().get(origin, [])
    new = ", NOT the page used before" if known and path not in known else ""
    moved = f", now at {_short(now_at, 40)}" if now_at and now_at != path else ""
    return f"[in a private window, page {_short(path, 40 if moved else 78)}{'?…' if opened.query else ''}{new}{moved}] {_no_note(wish.reason)}".strip()


def _no_note(reason: str) -> str:
    """What the agent wrote, unable to pass for one of the notes above."""
    return reason.translate(str.maketrans("[]［］【】", "()()()"))


def _short(path: str, most: int = 78) -> str:
    """Both ends of a long one: whose page it is can stand at either."""
    return path if len(path) <= most else f"{path[: most * 3 // 5]}…{path[-(most * 2 // 5):]}"


def _pages_used() -> dict[str, list[str]]:
    """The pages on which a sign-in worked, by site: where the next one is expected. Paths only."""
    try:
        found = json.loads((HOME / "sign-in-pages.json").read_text())
        return {str(o): [str(p) for p in paths] for o, paths in found.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def _page_worked(origin: str, url: str) -> None:
    from agent_auth.files import write_private

    pages, path = _pages_used(), urlsplit(url).path or "/"
    if path in pages.get(origin, []):
        return
    pages[origin] = [*pages.get(origin, []), path][-5:]
    try:
        write_private(HOME / "sign-in-pages.json", json.dumps(pages))
    except OSError as e:
        log.warning("could not note a sign-in page: %s", e)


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
    global pw, _stopping
    _stopping = False
    ensure_home()
    harden_process()
    pw = await async_playwright().start()
    # Sync runs as its own process (see agent_auth/sync/server.py for why).
    from agent_auth.sync.admin import start_if_linked

    asyncio.get_running_loop().run_in_executor(None, start_if_linked, ensure_home())
    _start_admin_channel()
    global _clearing
    _clearing = asyncio.create_task(_clear_what_was_left())
    global _prefetch
    _prefetch = asyncio.create_task(_warm_browser())
    global _log_task
    _log_task = asyncio.create_task(_keep_log_short())


_prefetch: asyncio.Task | None = None
_clearing: asyncio.Task | None = None


async def _clear_what_was_left() -> None:
    """After a stop or a crash in the middle of a sign-in: take its request off the phone, where an answer would reach
    nobody, and throw away the profile it was made in, which may hold half a session."""
    try:
        if channel := _relay_channel():
            await channel.cancel_kept()
    except Exception as e:  # no relay, or a file with a mistake in it: the requests run out by themselves
        log.warning("could not take old requests off the phone: %s", type(e).__name__)
    for left in _profile("x").parent.glob("handover-*"):
        if left.name not in live:
            await asyncio.to_thread(shutil.rmtree, left, ignore_errors=True)
_log_task: asyncio.Task | None = None


async def _keep_log_short() -> None:
    from agent_auth.files import trim_log

    while True:
        await asyncio.to_thread(trim_log, HOME / "daemon.log")
        await asyncio.sleep(3600)


async def _warm_browser() -> None:
    """In separate-user mode: get the browser and start it once, now and not while someone waits for a login.

    The first start after an install is the slow one. Playwright's Chromium
    may still have to be downloaded, and macOS checks a program it has not run
    before. On a real Mac a first sign-in took 49 seconds longer than its
    three seconds of typing.
    """
    from agent_auth import separate

    installed = separate.load()
    if not ISOLATED or installed is None or not installed.is_service_process():
        return
    profile = ensure_home() / ".warm-up"
    started = time.monotonic()
    try:
        ctx = await _launch_isolated(profile, headless=True)
        try:
            await (ctx.pages[0] if ctx.pages else await ctx.new_page()).goto("about:blank")
        finally:
            await ctx.close()
        log.warning("browser ready, %.1f s after the daemon started", time.monotonic() - started)
    except Exception as e:  # offline, say: the first login tries again
        log.warning("could not start the browser ahead of time: %s", getattr(e, "detail", None) or type(e).__name__)
    finally:
        await asyncio.to_thread(shutil.rmtree, profile, ignore_errors=True)


_admin_task: asyncio.Task | None = None
ADMIN_RELAY_CHECK_S = 5.0


def _start_admin_channel() -> None:
    """Serve the approver apps' admin calls over the relay (protocol/ADMIN.md).

    Follows relay.json, as approvals do: a phone paired after the daemon
    started is served without a restart, and a new mailbox replaces the old.
    """
    global _admin_task
    if _admin_task is None:
        _admin_task = asyncio.get_running_loop().create_task(_follow_admin_relay())


async def _follow_admin_relay() -> None:
    from agent_auth.admin_api import admin_for
    from agent_auth.admin_api.relay_transport import serve
    from agent_auth.state import load_relay_config

    current, task = None, None
    try:
        while True:
            try:
                relay = load_relay_config(ensure_home())
                where = (
                    (relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"]) if relay else None
                )
                if where != current or (task is not None and task.done()):
                    if task is not None:
                        task.cancel()
                    current, task = None, None
                    if where is not None:
                        task = asyncio.get_running_loop().create_task(serve(admin_for(_broker()), *where))
                    current = where
            except Exception as e:
                # A policy or relay file with a mistake in it. Without this the
                # phone could not reach this computer until someone restarted it.
                log.warning("admin channel not started: %s", e)
            await asyncio.sleep(ADMIN_RELAY_CHECK_S)
    finally:
        if task is not None:
            task.cancel()


@app.on_event("shutdown")
async def _shutdown():
    global system_ctx, cdp_browser
    _stop_download()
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
# After a decline, the same site cannot ask again for this long (after no
# answer, for the shorter wait that policy/budget.py keeps):
# an agent must not be able to ring the phone until someone taps Approve.
HANDOFF_COOLDOWN_S = 600
_handoff_quiet: dict[str, float] = {}
# Sessions whose hand-off is being set up (page opening) and is not in `handoffs` yet.
_handoff_starting: set[str] = set()


def _relay_channel():
    from agent_auth import state
    from agent_auth.approvals.channels.relay import RelayChannel

    relay = state.load_relay_config(HOME)
    return RelayChannel(relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"], kept=HOME / "on-the-phone.json") if relay else None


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
    origin = origin_of(_web_url(body.url))
    if _handoff_quiet.get(origin, 0) > time.time():
        return {"ok": False, "message": f"The user declined a sign-in to {origin} just now. Do not ask again yet."}
    broker = _broker()
    budget = getattr(broker, "budget", None)
    if budget is not None and (why := budget.refusal(origin)):
        return {"ok": False, "message": f"{why[0].upper()}{why[1:]}. Do not retry; tell the user."}
    # Taken before the first await. Opening the page can take most of a
    # minute, and a second request arriving meanwhile must find the slot
    # occupied, or both would ring the phone.
    _handoff_starting.add(name)
    try:
        ctx = await _ctx_for(name, headless=True)
        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        try:
            await _goto(page, body.url)
        except PageUnavailable as e:
            return {"ok": False, "message": e.detail}
        except HTTPException:
            raise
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
    budget = getattr(broker, "budget", None)
    if budget is not None and (why := budget.spend(origin)):
        return {"ok": False, "message": f"{why[0].upper()}{why[1:]}. Do not retry; tell the user."}
    signed, stream_private = handoff.build_request(
        broker_id=broker.broker_id,
        key=broker.key,
        origin=origin,
        session=name,
        reason=body.reason or "The agent needs you to sign in.",
        agent=AgentInfo(client=_who(body.client), session=name),
        answer_within_s=broker.policy.answer_within_s,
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
            if outcome in ("denied", "rejected"):
                _handoff_quiet[origin] = time.time() + HANDOFF_COOLDOWN_S
            if outcome == "timeout" and budget is not None:
                budget.unanswered(origin)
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

        try:
            _broker_state = load_broker()
        except (ValueError, TypeError) as e:  # what policy/engine.py raises for a file it cannot use
            raise HTTPException(
                503, f"agent-auth cannot start signing in: one of its files has an error, most likely policy.toml: {e}"
            ) from e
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
    body.url = _web_url(body.url)
    _refuse_blocked(body.url)
    with _holding(name, "opening a sign-in"):
        if _windows_unavailable():
            return await _start_handoff(name, body)
        ctx = await _ctx_for(name, headless=False)
        page = await _page_for(ctx)
        await _goto(page, body.url)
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
    _refuse_busy(name)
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
    url = _web_url(url)
    if _broker_state is not None or (HOME / "policy.toml").exists():
        _refuse_blocked(url)
    with _holding(name, "another page load"):
        if name in live:
            ctx = live[name]
        elif system_ctx is not None:
            ctx = system_ctx
        else:
            ctx = await _ctx_for(name, headless=ISOLATED)
        page = await _page_for(ctx)
        from agent_auth.auth import settle

        await _goto(page, url)
        await settle.drawn(page)
        await _still_web(page)
        _touch(name, url)
        return await _read_page(name, page)


_LOGIN_PATH = re.compile(r"/(sign-in|login)(/|$|\.)", re.I)


async def _read_page(name: str, page) -> dict:
    # The path only: `?next=/login` on an ordinary page is not a login wall.
    if _LOGIN_PATH.search(urlsplit(page.url).path):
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
    # The agent may not pull a session out from under a login. The owner can:
    # the approver apps' revoke goes to _revoke directly.
    _refuse_busy(name)
    return await _revoke(name)


async def _revoke(name: str) -> dict:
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
                        ("totp", a.has_code),
                        ("passkey", bool(a.passkey_rp_ids)),
                    )
                    if have
                ],
                "default": _is_default(a),
            }
            for a in _broker().vault.accounts(origin)
        ]
    }


def _is_default(account) -> bool:
    defaults = getattr(_broker(), "defaults", None)
    return defaults is not None and defaults.is_default(account.origin, account.label)


def _one_of(accounts: list, asked: str | None):
    """The account a request is for: the one named, the only one, or the default (approvals/accounts.py). None if unclear."""
    fits = accounts if asked is None else [a for a in accounts if a.label == asked]
    if len(fits) == 1:
        return fits[0]
    defaults = getattr(_broker(), "defaults", None)
    return defaults.pick(fits) if defaults is not None and fits else None


CHOOSE = "Ask the user which one, and give it as `account`; set_default_account makes one the site's default"


async def _for_the_account_chosen(work, body):
    """Run `work(body)`; again for another account each time the owner picks one on the phone. Says which was used."""
    from agent_auth.approvals.accounts import AccountSwitched

    chosen = False
    while True:
        try:
            out = await work(body)
            break
        except AccountSwitched as e:
            body, chosen = body.model_copy(update={"account": e.account}), True
    used, by_default = out.pop("account", None), out.pop("by_default", False)
    if used and chosen:
        out["detail"] = f"{out.get('detail', '')} (The user chose the account “{used}” for this on their phone.)".strip()
    elif used and by_default:
        out["detail"] = f"{out.get('detail', '')} (With the default account, “{used}”.)".strip()
    return out


class DefaultIn(BaseModel):
    url: str
    account: str


@app.post("/accounts/default")
async def set_default_account(body: DefaultIn):
    """The agent changing which account a site uses when none is named. Kept as the agent's doing, and shown to the owner."""
    from agent_auth.approvals.accounts import UnknownAccount
    from agent_auth.policy.engine import origin_of
    from agent_auth.policy.same_site import same_site

    _refuse_blocked(body.url)
    broker = _broker()
    if broker.lockout is not None and broker.lockout.locked():
        return {"status": "refused", "detail": "agent-auth is locked from an approver app"}
    origin, account = origin_of(body.url), body.account
    if not broker.vault.accounts(origin):
        # The login may be stored for a neighbouring address; the default belongs there.
        near = [a for a in broker.vault.accounts() if same_site(a.origin, origin) and body.account in (a.label, f"{a.label} ({a.origin})")]
        if len(near) == 1:
            origin, account = near[0].origin, near[0].label
            _refuse_blocked(origin)
    try:
        changed = broker.defaults.set(origin, account, by="agent")
    except UnknownAccount as e:
        return {"status": "refused", "detail": f"{e}. list_accounts shows what is"}
    if not changed:
        return {"status": "unchanged", "detail": f"“{account}” already is the default for {origin}"}
    return {"status": "changed", "detail": f"“{account}” is now the default for {origin}. The user can see that you changed it. "
            "A request already on their phone keeps the account it was made for"}


@app.post("/sessions/{name}/login")
async def login(name: str, body: LoginIn, request: Request):
    return await _while_agent_waits(request, _for_the_account_chosen(partial(_login, name), body))


async def _login(name: str, body: LoginIn):
    """Open the page and get past its login wall without the agent seeing a secret.

    Falls back to the human hand-off (sign_in / complete_sign_in) whenever the
    broker has nothing stored, policy forbids automation, or the phone says no.
    """
    from agent_auth.approvals.models import AgentInfo
    from agent_auth.policy.engine import origin_of
    from agent_auth.vault.base import Account

    name = _check_name(name)
    body.url = _web_url(body.url)
    _refuse_blocked(body.url)
    if _handoff_live(name):
        return {"status": "needs_human", "detail": f"The user is signing in to '{name}' on their approver app. Wait for them."}
    origin = origin_of(body.url)

    broker = _broker()
    candidates = broker.vault.accounts(origin)
    if body.account:
        candidates = [a for a in candidates if a.label == body.account]
    several = len(candidates) > 1
    if several:
        chosen = _one_of(candidates, None)
        if chosen is None:
            labels = ", ".join(a.label for a in candidates)
            return {"status": "needs_choice", "detail": f"several accounts for {origin}: {labels}. {CHOOSE}."}
        candidates = [chosen]
    # No stored account still gets a pass through the orchestrator: it may
    # already be signed in, and if not the answer is a clean human hand-off.
    account = candidates[0] if candidates else Account(origin=origin, label=body.account or "default")

    with _holding(name, "a sign-in", secret=True):
        ctx = await _ctx_for(name, headless=_login_headless())
        page = await _page_for(ctx, fresh=True)
        await _goto(page, _sign_in_page(origin, body.url))
        _touch(name, body.url)

        outcome = await broker.orchestrator.login(
            session=name,
            page=page,
            account=account,
            agent=AgentInfo(client=_who(body.client), session=name),
            reason=_page_note(origin, body.url, body.reason),
        )
        if outcome.status == "signed_in":
            headed.discard(name)
            # Remember where the login ended up, not the login page it started on,
            # so the next `browse` without a URL does not walk back into the wall.
            if urlsplit(page.url).scheme in ("https", "http"):
                _touch(name, page.url)
    result = outcome.as_dict()
    if outcome.steps or outcome.status != "signed_in":
        result.update(account=account.label, by_default=several)
    elif len(broker.vault.accounts(origin)) > 1:
        # Nothing was asked and nothing used, so which account it is is not known here.
        result["detail"] = (f"{outcome.detail}, perhaps with another account than “{account.label}”: this session was signed in before. "
                            "To be sure of the account, use a new session name")
    if outcome.status != "signed_in" and not candidates and (near := _stored_nearby(origin)):
        result["detail"] = f"{(result.get('detail') or 'nothing is stored for this address').rstrip('.')}{near}."
    if outcome.status == "needs_human" and _windows_unavailable():
        # sign_in will not open a window here; it sends the page to the approver app.
        result["detail"] = (
            f"{result.get('detail') or ''} Call sign_in: the page will open on the user's approver app, "
            "where they can sign in by hand."
        ).strip()
    return result


# -- the Chrome companion extension ------------------------------------------
#
# Reached through `agent-auth native-host`, which Chrome starts for the
# extension. Nothing here returns a secret: an approved fill comes back as
# boxes sealed to the extension's key and ciphertext only that key's holder,
# given those boxes, can read. See agent_auth/approvals/fill.py.


def _fill_site(url: str):
    from agent_auth.policy.engine import is_secure_origin, origin_of

    try:
        origin = origin_of(url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not is_secure_origin(origin):
        raise HTTPException(400, f"{origin} is not HTTPS; nothing is filled there")
    return origin, _broker().policy.for_origin(origin)


@app.get("/browser/accounts")
async def browser_accounts(url: str):
    """What the extension may offer on this page. Labels only."""
    from agent_auth.approvals.models import Method

    origin, site = _fill_site(url)
    if not site.fill_in_browser:
        return {
            "origin": origin,
            "enabled": False,
            "detail": f"You turned this off for {origin}. To allow it, open the agent-auth app on your phone: the computer, "
            f"then Sites, find {origin}, and turn on Use in Chrome. (Or change fill_in_browser under "
            f'[site."{origin}"] in the policy file.)',
            "accounts": [],
        }
    # Only what policy allows here is offered: the extension asks for what it
    # is shown, and a request naming a method the site forbids is refused whole.
    stored = ((Method.PASSWORD, "has_password"), (Method.TOTP, "has_totp"))
    otp = ["otp"] if site.allows(Method.OTP) else []
    defaults = getattr(_broker(), "defaults", None)
    default = defaults.all().get(origin, {}).get("label") if defaults is not None else None
    accounts = [
        {"label": a.label, "methods": [m.value for m, have in stored if getattr(a, have) and site.allows(m)]
         + (["otp"] if _phone_answers(site, a) else otp)}
        for a in _broker().vault.accounts(origin)
    ]
    accounts = [a for a in accounts if a["methods"]]
    accounts.sort(key=lambda a: a["label"] != default)  # the default first
    if not accounts and otp and _code_may_be_asked(origin):
        # A code typed on the phone needs nothing from the vault, so it can be
        # offered on a site with no stored login, if the owner gave it rules.
        accounts = [{"label": "code only", "methods": otp}]
    return {"origin": origin, "enabled": True, "accounts": accounts}


def _phone_answers(site, account) -> bool:
    """Whether the phone can answer with this login's authenticator code: it has the seed, and policy allows such codes.

    To the extension that is a code from the phone ("otp"), like a texted one. To the owner's policy it is a "totp".
    """
    from agent_auth.approvals.models import Method

    return account is not None and account.has_phone_code and site.allows(Method.TOTP)


def _code_may_be_asked(origin: str) -> bool:
    """Whether the phone may be asked to type a code for this site: one with a stored login, or with rules of its own.

    A password request needs something stored for the site, so it can only ever
    be about a site of the owner's. A code request needs nothing. Without this
    any page the agent opens could have the phone ask for a code, and a person
    can be talked into typing one meant for somewhere else.
    """
    broker = _broker()
    return origin in broker.policy.sites or bool(broker.vault.accounts(origin))


class FillIn(BaseModel):
    url: str
    account: str
    methods: list[str]
    browser: dict
    # Set when the extension is acting on a request the agent left (see
    # /browser/agent-fill). The reason shown on the phone is the one the broker
    # holds for that request, never one sent here.
    agent_request: str | None = None
    page: str = ""  # the path of the page in the tab, for the phone
    tab_title: str = ""
    guard: str = ""  # set by the native host when it runs in a guarded Chrome
    fields: dict | None = None  # what the page calls the fields the agent pointed out
    sends_to: str = ""  # the other address that the page's form sends to


async def _hung_up(request: Request) -> None:
    """Returns once the caller has dropped the connection.

    Not `request.is_disconnected()`: behind a middleware such as _guard that
    always says no. The body has been read, so the next message is the end.
    """
    while (await request.receive())["type"] != "http.disconnect":
        pass


async def _while_agent_waits(request: Request, work):
    """Run `work` for as long as the agent that asked is there to hear how it ended.

    An agent can stop, or be stopped, while the phone is asked. The request
    then comes off the phone at once: with minutes to answer it, it would
    otherwise be approved for nobody.
    """
    task, end = asyncio.create_task(work), asyncio.create_task(_hung_up(request))
    try:
        await asyncio.wait({task, end}, return_when=asyncio.FIRST_COMPLETED)
        return task.result() if task.done() else {"status": "unavailable", "detail": "the agent that asked has gone"}
    finally:
        end.cancel()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def _while_chrome_waits(request: Request, wish_id: str | None, work, late=None):
    """Run `work` for as long as the Chrome that asked is there to receive the result.

    Chrome can close, or restart, while the phone is asked. Cancelling the
    work takes the request off the phone and stops a sign-in in the broker's
    own browser; the agent is told at once instead of at the end of its wait.
    `late` gets a result that came in the same moment as the end.
    """
    wish = _broker().agent_fills.waiting(wish_id) if wish_id else None
    task = asyncio.create_task(work)
    ends = [asyncio.create_task(_hung_up(request))]
    if wish is not None:
        ends.append(asyncio.create_task(wish.gone.wait()))
    try:
        await asyncio.wait({task, *ends}, return_when=asyncio.FIRST_COMPLETED)
        if not any(e.done() for e in ends):
            return task.result()
        if wish is not None:
            _broker().agent_fills.lost(wish.id)
        if task.done() and late is not None:
            late(task.result())
        return {"status": "unavailable", "detail": "the browser that asked has closed, or the agent stopped waiting"}
    finally:
        for end in ends:
            end.cancel()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@app.post("/browser/fill")
async def browser_fill(body: FillIn, request: Request):
    return await _while_chrome_waits(request, body.agent_request, _until_moved_on(body))


async def _until_moved_on(body: FillIn):
    """The fill, unless the page goes on without an answer while the phone is asked: then the request comes off it."""
    wish = _broker().agent_fills.waiting(body.agent_request) if body.agent_request else None
    if wish is None or wish.ask is None:
        return await _browser_fill(body)
    work, moved = asyncio.create_task(_browser_fill(body)), asyncio.create_task(wish.moved.wait())
    try:
        await asyncio.wait({work, moved}, return_when=asyncio.FIRST_COMPLETED)
        return work.result() if work.done() else {"status": "moved_on"}
    finally:
        moved.cancel()
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)


def _other_origin(url: str, origin: str) -> str | None:
    """Where a page's form sends to, as the extension read it, if that is not the page's own address."""
    from agent_auth.policy.engine import origin_of

    return (other if (other := origin_of(url)) != origin else None) if url else None


async def _browser_fill(body: FillIn):
    from pydantic import ValidationError

    from agent_auth.approvals.fill import FILL_METHODS, FillDenied, FillError, FillPicked, FillRejected, FillTextInstead, page_fields, wire
    from agent_auth.approvals.models import FillBrowser, Method, PageAsk, TextOffer

    origin, site = _fill_site(body.url)
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"filling is off for {origin}"}
    if body.agent_request is None and body.guard:
        # A fill from the menu does not go through the guard, so the agent would be watching.
        return {"status": "off", "detail": "this Chrome is driven by an agent, so fills are not started from its menu"}
    if body.agent_request is None and not site.manual_fill:
        # Nothing tells the broker that a person, and not a program driving
        # this Chrome, opened the extension's menu. Where the owner turned
        # menu-started fills off, only the agent's own requests go to the
        # phone, and those say the agent asked.
        return {"status": "off", "detail": f"fills started from the extension's menu are off for {origin} (manual_fill = false)"}
    try:
        methods = sorted({Method(m) for m in body.methods}, key=lambda m: m.value)
        browser = FillBrowser.model_validate(body.browser)
    except (ValueError, ValidationError) as e:
        raise HTTPException(400, "malformed fill request") from e
    broker = _broker()
    vault = broker.vault
    if not hasattr(vault, "ciphertexts"):
        return {"status": "refused", "detail": "this vault cannot be read from the browser"}
    # A login stored for another address of this site: only as the broker itself noted it with the agent's request.
    asked = broker.agent_fills.waiting(body.agent_request) if body.agent_request is not None else None
    # Not with a notice before the form: nothing of the login goes there, so there is nothing to link for yet.
    notice = asked is not None and asked.after_notice is not None
    login_origin = asked.login_origin if asked is not None and not notice else ""
    if login_origin and _refused_for(login_origin):
        return {"status": "off", "detail": f"the agent may not use what is stored for {login_origin}"}
    labels = {a.label: a for a in vault.accounts(login_origin or origin)}
    account = labels.get(body.account)
    # A code the site sends out cannot come from the seed on the phone.
    sent_out = asked is not None and (asked.sent_out or asked.texted or bool(asked.offer))
    both = (site, broker.policy.for_origin(login_origin or origin))
    for rules in both:
        allowed = [m for m in methods if rules.allows(m) or (m is Method.OTP and not sent_out and _phone_answers(rules, account))]
        if not methods or set(methods) - FILL_METHODS or allowed != methods:
            return {"status": "refused", "detail": "policy does not allow filling that here"}
    # The seed goes along, sealed to the phone, unless policy keeps such codes from here.
    # Nor does it go where the page asks for anything but one code.
    odd = asked is not None and asked.ask is not None and (asked.ask["kind"] != "code" or len(asked.ask["inputs"]) != 1)
    ours = not sent_out and not odd and all(_phone_answers(rules, account) for rules in both)
    codes = vault.phone_codes(login_origin or origin, body.account) if ours and Method.OTP in methods else []
    stored = [m for m in methods if m in (Method.PASSWORD, Method.TOTP)]
    if not stored and not login_origin and not notice and not _code_may_be_asked(origin):
        return {"status": "refused", "detail": f"nothing is stored for {origin}"}
    if stored and (
        account is None
        or (Method.PASSWORD in stored and not account.has_password)
        or (Method.TOTP in stored and not account.has_totp)
    ):
        return {"status": "refused", "detail": f"nothing of that kind is stored for {origin} [{body.account}]"}
    wish = None
    if body.agent_request is not None:
        from agent_auth.approvals.agent_fill import AgentFillRefused

        if not site.agent_fill:
            return {"status": "off", "detail": f"the agent may not ask for fills on {origin}"}
        try:
            wish = broker.agent_fills.claim(body.agent_request, origin, body.account, [m.value for m in methods])
            broker.agent_fills.check_key(wish, browser.enc_public_key)
        except AgentFillRefused as e:
            return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        # The agent hears how its request ended from here when the phone said
        # no; after an approval, from the extension once it has filled.
        if wish is not None:
            wants = "something else before it goes on" if wish.ask and wish.ask["kind"] != "code" else "a code"
            before = (f"In agent-auth's private window the site took the password and then wanted {wants}. The tab is not signed in:"
                      if wish.privately else f"The password was filled and the page now asks for {wants}, but")
            said = f"{before} {detail}. Do not send the login again" if wish.follows else detail
            broker.agent_fills.finish(wish.id, status, said)
        return {"status": status, "detail": detail}

    if wish is not None and wish.in_open_tab and (not wish.ask or wish.ask["inputs"]):
        return ended("refused", f"{NOT_IN_AN_OPEN_TAB}. The phone was not asked.")
    keys = vault.key_requests(login_origin or origin, body.account, stored) if stored else []
    items = vault.ciphertexts(login_origin or origin, body.account, stored) if stored else []
    link = code_origins = None
    if login_origin:
        ready = broker.links.covers(login_origin, origin, password=Method.PASSWORD in methods)
        link = broker.links.scope(login_origin, origin) if ready else "ask"
    if wish is not None and Method.PASSWORD in methods and Method.TOTP in methods:
        # The code goes to these without another question, so what the owner's rules say of each now counts here.
        code_origins = [
            o for o in broker.links.code_addresses(login_origin or origin)
            if o != origin and not _refused_for(o) and broker.policy.for_origin(o).allows(Method.TOTP)
        ][:5] if broker.links else None
    try:
        signed, decision = await broker.fills.fill(
            origin=origin,
            account=body.account,
            methods=methods,
            browser=browser,
            keys=keys,
            asked_by="agent" if wish else "person",
            # The page Chrome has in that tab, which need not be the one the agent named.
            reason="" if not wish else _private_note(wish, body.page) if wish.privately
            else _page_note(origin, origin + body.page if body.page else wish.url, wish.reason, in_a_tab=True),
            tab_title=body.tab_title if wish else "",
            login_origin=login_origin or None,
            link=link,
            code_origins=code_origins,
            follows=bool(wish and wish.follows),
            codes=codes,
            can_text=bool(wish and methods == [Method.OTP] and not wish.texted and not wish.on_its_way and (not wish.ask or wish.offer or wish.ask["kind"] == "code") and all(rules.allows(Method.OTP) for rules in both)),
            text_offer=TextOffer(**wish.offer) if wish and wish.offer and not wish.texted else None,
            texted=bool(wish and wish.texted),
            again=bool(wish and wish.repeats),
            ask=PageAsk(**wish.ask) if wish and wish.ask else None,
            sends_to=_other_origin(body.sends_to, origin) if wish and not wish.ask else None,
            fields=page_fields(body.fields) if wish and wish.fields and not wish.ask else None,
            also_from=_page_budget(wish) if wish is not None and wish.in_open_tab and wish.asks <= 1 else None,
        )
        if wish is not None and wish.ask:
            wish.answered = True
        if link == "ask" and decision.link:
            broker.links.add(login_origin, origin, decision.link, decision.device_id)
    except FillPicked as e:
        wish.answered = True  # the request goes on: the extension presses it, then asks about what follows
        return {"status": "picked", "picked": e.picked}
    except FillTextInstead:
        wish.to_text = True  # the request goes on: the extension tells the site, then asks for the texted code
        return {"status": "text_instead"}
    except FillDenied as e:
        return ended("denied", str(e))
    except FillRejected as e:
        return ended("rejected", str(e))
    except FillError as e:
        from agent_auth.policy.budget import cut_off

        return ended("unavailable", cut_off(str(e)) if wish is not None and wish.follows else str(e))
    return {
        "status": "approved",
        "request": signed.request.model_dump(mode="json"),
        # As the phone sent it: the extension checks a MAC over these bytes.
        "decision": wire(decision),
        "items": items,
    }


# The agent asking for a fill in the person's own Chrome. The agent names a
# site; the extension, which is listening, fills a tab Chrome says is on that
# site (in front or not), after the phone approves. What the
# agent gets back is how it ended, in words. See approvals/agent_fill.py.

@dataclass
class _Login:
    """Which stored login a fill on some address uses."""

    account: str
    origin: str = ""  # where it is stored, when that is another address of the site
    by_default: bool = False  # several fitted, and this one is the default


def _login_for(origin: str, have: str, asked: str | None, *, password: bool) -> _Login | str:
    """The one login to use on `origin`, or why there is none, in words for the agent.

    First one stored for that very address. Failing that, one stored for
    another address of the same site: a linked one, or else one the phone will
    ask the owner to link. `have` is what it must hold ("has_password", …);
    `password` is whether its password is what will be filled.
    """
    from agent_auth.policy.same_site import same_site

    broker = _broker()
    holding = [a for a in broker.vault.accounts() if getattr(a, have)]
    here = [a for a in holding if a.origin == origin]
    if here:
        labels = [a.label for a in here]
        if asked is None and len(labels) == 1:
            return _Login(labels[0])
        if asked in labels:
            return _Login(asked)
        if asked is None:
            if (default := _one_of(here, None)) is not None:
                return _Login(default.label, by_default=True)
            return f"several accounts are stored for {origin}: {', '.join(labels)}. {CHOOSE}"
    if broker.links is None:
        return f"nothing of that kind is stored for {origin}" + (f" [{asked}]" if asked else "")
    near = [a for a in holding if a.origin != origin and same_site(a.origin, origin) and not _refused_for(a.origin)]
    linked = [a for a in near if broker.links.covers(a.origin, origin, password=password)]
    full = lambda a: f"{a.label} ({a.origin})"  # noqa: E731
    for some in (linked, near):
        fits = [a for a in some if asked is None or asked in (a.label, full(a))]
        if len(fits) == 1:
            return _Login(fits[0].label, fits[0].origin)
        if fits and asked is None and (default := _one_of(fits, None)) is not None:
            return _Login(default.label, default.origin, by_default=True)
        if fits:
            return (f"nothing is stored for {origin} itself, but several logins are for other addresses of that site. "
                    f"Ask the user which one, and give it as `account`: {'; '.join(full(a) for a in fits[:8])}")
    return f"nothing of that kind is stored for {origin}" + (f" [{asked}]" if asked else "")


def _refused_for(origin: str) -> bool:
    """Whether the owner keeps logins of this address from the agent or from Chrome. A link does not get around that."""
    broker = _broker()
    site = broker.policy.for_origin(origin)
    return site.blocked or not site.fill_in_browser or not site.agent_fill or broker.agent_fills.blocked(origin)


_AGENT_FILL_KINDS = {"password": "password", "login": "password", "code": "totp", "phone_code": "otp", "step": "otp"}

def _stored_nearby(origin: str) -> str:
    """For "nothing is stored here": whether a login is stored for a neighbouring address of the same site.

    Password managers record www.shop.example while the sign-in page is on
    signin.shop.example. A login is pinned to one exact address and is not
    used on another, so nothing is loosened here; the agent (which may list
    these addresses anyway) and the user are told where it is.
    """
    tail = origin.split("://")[1].split(":")[0].split(".")[-2:]
    if len(tail) < 2 or len(tail[0]) < 4:  # an address like 127.0.0.1, or a shared ending like co.uk
        return ""
    near = sorted({a.origin for a in _broker().vault.accounts() if a.origin.split("://")[1].split(":")[0].split(".")[-2:] == tail} - {origin})
    if not near:
        return ""
    return (f". A login is stored for {', '.join(near[:3])}. On the page that shows the form in the user's Chrome, "
            "fill_in_my_browser can use it: their phone then asks whether to link the two addresses")


_AGENT_DONE = {"filled", "nothing_filled", "wrong_tab", "not_allowed", "failed", "signed_in", "not_accepted", "text_me", "second_step_needed", "unconfirmed"}


class AgentFillIn(BaseModel):
    asked_on: ClassVar[str] = ""
    url: str
    account: str | None = None
    fill: str = "password"
    reason: str = ""
    browser: str | None = None  # the name of the Chrome the agent is driving; needed where several are linked
    guard: str = ""  # instead of a name: the Chrome this guard started. Only the guard and that Chrome know it
    fields: str = ""  # JSON: the boxes and buttons the agent means, by selector or visible name (approvals/fill.py, agents_fields)


@app.post("/browser/agent-fill")
async def browser_agent_fill(body: AgentFillIn, request: Request):
    return await _while_agent_waits(request, _for_the_account_chosen(_browser_agent_fill, body))


async def _browser_agent_fill(body: AgentFillIn):
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields
    from agent_auth.approvals.models import Method

    try:
        fields = agents_fields(body.fields, body.fill == "step") if body.fields else None
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    _refuse_blocked(body.url)
    origin, site = _fill_site(body.url)
    broker = _broker()
    where = f'[site."{origin}"] in the agent-auth policy file'
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"The owner turned off filling in Chrome for {origin} (fill_in_browser = false; "
                f"a site is set under {where}). Do not retry; tell the user."}
    if not site.agent_fill:
        return {"status": "off", "detail": f"The owner set agent_fill = false under {where}: the agent may not ask "
                "for fills on this site. Do not retry; tell the user."}
    if body.fill == "passkey":
        return await _agent_passkey(origin, site, body)
    if body.fill not in _AGENT_FILL_KINDS:
        raise HTTPException(400, "fill must be one of: password, login, code, phone_code, step, passkey")
    method = Method(_AGENT_FILL_KINDS[body.fill])
    if not site.allows(method):
        return {"status": "refused", "detail": f"policy does not allow {method.value} on {origin}"}
    sent_out = method is Method.OTP
    login_origin = ""
    if method is Method.OTP and _code_may_be_asked(origin):
        stored = broker.vault.accounts(origin)
        one = _one_of(stored, None)
        # The phone shows this name as a fact, so it cannot be any words the agent likes.
        labels = [a.label for a in stored]
        if body.account and stored and body.account not in labels:
            return {"status": "refused", "detail": f"no account of that name is stored for {origin}. Stored: {', '.join(labels)}"}
        account = (body.account if stored else None) or (one.label if one else "code only")
        by_default = bool(one) and len(stored) > 1
    else:
        login = _login_for(origin, {Method.PASSWORD: "has_password", Method.TOTP: "has_code", Method.OTP: "has_password"}[method], body.account,
                           password=method is Method.PASSWORD)
        if isinstance(login, str):
            return {"status": "refused", "detail": login}
        account, login_origin, by_default = login.account, login.origin, login.by_default
    if method is Method.TOTP and any(a.label == account and not a.has_totp for a in broker.vault.accounts(login_origin or origin)):
        method = Method.OTP  # the seed is on the phone, which answers with the code
    methods = [method.value]
    if body.fill == "login" and site.allows(Method.TOTP) and any(
        a.label == account and a.has_totp for a in broker.vault.accounts(login_origin or origin)
    ):
        methods.append(Method.TOTP.value)  # one approval for both; the phone names both
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=account, methods=methods, reason=body.reason, browser=body.browser, guard=body.guard,
            login_origin=login_origin, sent_out=sent_out, step=body.fill == "step", fields=fields,
        )
        return {**out, "account": account, "by_default": by_default}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


# Session hand-over: the agent asks for the person's Chrome to be signed in,
# and what crosses to that Chrome is a session, never the password. See
# approvals/handover.py.

SESSION_ROOM_S = 210  # on top of the time to answer: the sign-in itself, and the extension applying it


def _session_methods(site, account) -> list:
    from agent_auth.approvals.models import Method

    have = (
        (Method.PASSWORD, account.has_password),
        (Method.TOTP, account.has_totp),
        (Method.PASSKEY, bool(account.passkey_rp_ids)),
    )
    return [m for m, stored in have if stored and site.allows(m)]


class AgentSessionIn(BaseModel):
    asked_on: ClassVar[str] = ""  # not a field: no caller can set it
    url: str
    account: str | None = None
    reason: str = ""
    browser: str | None = None
    guard: str = ""
    fields: str = ""  # as in AgentFillIn: username, password and button


@app.post("/browser/agent-session")
async def browser_agent_session(body: AgentSessionIn, request: Request):
    return await _while_agent_waits(request, _for_the_account_chosen(_browser_agent_session, body))


def _login_methods(site, account) -> list[str]:
    """What a fill of this login asks the phone for: the password, and the code with it if one is stored."""
    from agent_auth.approvals.models import Method

    return [Method.PASSWORD.value] + [Method.TOTP.value] * (account.has_totp and site.allows(Method.TOTP))


async def _session_for_neighbour(origin: str, site, login: _Login, body: AgentSessionIn, fields) -> dict:
    """A hand-over with a login that is stored for another address of the site than the one with the form.

    Only through the extension's private window: what the phone is asked there names both addresses, and asks the
    owner to link them if they are not. Our own browser signs in at the address a login is stored for and nowhere else.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused

    broker = _broker()
    account = next(a for a in broker.vault.accounts(login.origin) if a.label == login.account)
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=login.account, methods=_login_methods(site, account), reason=body.reason,
            kind="session", room_s=SESSION_ROOM_S, browser=body.browser, asked_on=body.asked_on, fields=fields, login_origin=login.origin,
        )
        return {**out, "account": login.account, "by_default": login.by_default}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


async def _browser_agent_session(body: AgentSessionIn):
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields
    from agent_auth.approvals.models import Method

    try:
        fields = agents_fields(body.fields, False) if body.fields else None
        if fields and "code" in fields:
            raise ValueError("`fields` takes username, password and button here; a code is asked for by itself")
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    _refuse_blocked(body.url)
    origin, site = _fill_site(body.url)
    broker = _broker()
    where = f'[site."{origin}"] in the agent-auth policy file'
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"The owner turned off signing in their Chrome for {origin} (fill_in_browser = false; "
                f"a site is set under {where}). Do not retry; tell the user."}
    if not site.agent_session:
        return {"status": "off", "detail": f"The owner set agent_session = false under {where}. Do not retry; tell the user."}
    if not ISOLATED:
        return {"status": "unavailable", "detail": "not available while agent-auth is attached to a browser of your own"}
    candidates = [a for a in broker.vault.accounts(origin) if _session_methods(site, a)]
    if body.account is not None:
        # With its address: as the phone names it once the request had moved to a neighbouring address.
        candidates = [a for a in candidates if body.account in (a.label, f"{a.label} ({a.origin})")]
    account, several = _one_of(candidates, None), len(candidates) > 1
    if not broker.vault.accounts(origin) and not body.guard and site.agent_fill and site.allows(Method.PASSWORD):
        login = _login_for(origin, "has_password", body.account, password=True)
        if isinstance(login, _Login):
            if not broker.policy.for_origin(login.origin).agent_session:
                return {"status": "off", "detail": f'The login is stored for {login.origin}, and the owner set agent_session = false under '
                        f'[site."{login.origin}"] in the agent-auth policy file. Do not retry; tell the user.'}
            return await _session_for_neighbour(origin, site, login, body, fields)
        if "several logins" in login:
            return {"status": "refused", "detail": login}
    if account is None:
        return {
            "status": "refused",
            "detail": f"nothing agent-auth can sign in with is stored for {origin}"
            + (f" [{body.account}]" if body.account else "")
            + _stored_nearby(origin)
            if not candidates
            else f"several accounts are stored for {origin}: {', '.join(a.label for a in candidates)}. {CHOOSE}",
        }
    try:
        out = await broker.agent_fills.ask(
            origin=origin,
            url=body.url,
            account=account.label,
            methods=[m.value for m in _session_methods(site, account)],
            reason=body.reason,
            kind="session",
            room_s=SESSION_ROOM_S,
            browser=body.browser, guard=body.guard, asked_on=body.asked_on, fields=fields,
        )
        return {**out, "account": account.label, "by_default": several}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


class SessionIn(BaseModel):
    url: str
    browser: dict
    agent_request: str
    tab_title: str = ""
    fields: dict | None = None  # what the page in the tab calls the boxes the agent pointed out
    private_window: bool = False  # this extension can go on in a window of its own where our browser is turned away
    window_open: bool = False  # and the owner has allowed that window in Chrome


@app.post("/browser/session")
async def browser_session(body: SessionIn, request: Request):
    return await _while_chrome_waits(request, body.agent_request, _browser_session(body))


async def _browser_session(body: SessionIn):
    """The extension collecting a hand-over: phone approval, sign-in in the broker's own browser, sealed session back."""
    import secrets as _secrets

    from pydantic import ValidationError

    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import FillBrowser

    origin, site = _fill_site(body.url)
    if not site.fill_in_browser or not site.agent_session:
        return {"status": "off", "detail": f"signing in your Chrome is off for {origin}"}
    try:
        browser = FillBrowser.model_validate(body.browser)
    except ValidationError as e:
        raise HTTPException(400, "malformed request") from e
    broker = _broker()
    try:
        wish = broker.agent_fills.claim_session(body.agent_request, origin)
        broker.agent_fills.check_key(wish, browser.enc_public_key)
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        broker.agent_fills.finish(wish.id, status, detail)
        return {"status": status, "detail": detail}

    if wish.login_origin:
        return _turned_away(body, wish, f"The login is stored for {wish.login_origin}, and the sign-in form is on {origin}. agent-auth's own "
                            "browser signs in only at the address a login is stored for. The phone was not asked. fill_in_my_browser "
                            "can use it on that page: the user's phone then asks whether to link the two addresses.", ended)
    account = next((a for a in broker.vault.accounts(origin) if a.label == wish.account), None)
    methods = _session_methods(site, account) if account else []
    if not methods:
        return ended("refused", f"nothing agent-auth can sign in with is stored for {origin} [{wish.account}]")
    from agent_auth.approvals.models import Method

    window = body.private_window and body.window_open and not wish.guard and site.agent_fill and Method.PASSWORD in methods and Method.PASSKEY not in methods
    if window and origin in broker.turned_away:
        # Asking for this first would cost the owner an approval, or everyone a wait, and end in the same place. Only with
        # the window to go on in: without it this is the one way that keeps the password out of the agent's Chrome.
        return _turned_away(body, wish, "Lately this site did not take a sign-in made in agent-auth's own browser, so that was not tried again. The phone "
                            'was not asked. Use fill_in_my_browser with fill="login" on the page that shows the form.', ended)
    # Sign in inside a profile made for this and thrown away after, so the
    # session ends up in one place: the Chrome it was approved for.
    name = "handover-" + _secrets.token_hex(6)
    starting = asyncio.create_task(_ctx_for(name, headless=True))
    try:
        return await _hand_over(body, broker, wish, origin, account, methods, browser, name, starting, ended)
    finally:
        # Not awaited here: after a Deny nobody should wait for a browser to start.
        task = asyncio.create_task(_throw_away(name, starting))
        _tidying.add(task)
        task.add_done_callback(_tidying.discard)


_tidying: set[asyncio.Task] = set()
STALE_FORM_S = 120  # a sign-in page older than this is loaded again: its form's token may have run out
REFUSALS = (401, 403, 429, 503)  # what sites answer a browser they do not want
LASTING = (401, 403)  # and of these, what is not over in a moment
REFUSED = ("The site seems to turn agent-auth's own browser away, which it does not try to get around. Do not retry; use ")


def _what_it_saw(status: int | None) -> str:
    """How the server answered agent-auth's own browser, for an error message. Not the page's title: this is also shown
    on agent-auth's own page, where an agent may take it for ours."""
    return f" (the site answered HTTP {status})" if status else ""


async def _throw_away(name: str, starting: asyncio.Task) -> None:
    await asyncio.wait([starting])
    if not starting.cancelled():
        starting.exception()  # reported already, if anyone was still waiting for it
    await _close(name)
    await asyncio.to_thread(shutil.rmtree, _profile(name), ignore_errors=True)


async def _hand_over(body: SessionIn, broker, wish, origin: str, account, methods, browser, name: str, starting, ended) -> dict:
    # Look first, ring second: an approval for a page that cannot be signed in on is wasted. But a browser that
    # is slow to start (the first time after an install) starts while the person answers.
    named = _named(origin, wish, body.fields)
    looking = asyncio.create_task(_look_at_sign_in(broker, origin, account, _sign_in_page(origin, wish.url), starting, named))
    try:
        await asyncio.wait({looking}, timeout=LOOK_FIRST_S)
        if looking.done() and (trouble := looking.result().trouble):
            wish.for_sure = looking.result().status in LASTING
            return _turned_away(body, wish, f"{trouble} The phone was not asked.", ended)
        return await _hand_over_after_look(body, broker, wish, origin, account, methods, browser, name, looking, ended)
    finally:
        looking.cancel()
        await asyncio.gather(looking, return_exceptions=True)


def _turned_away(body: SessionIn, wish, detail: str, ended) -> dict:
    """Our own browser cannot do it. An extension that can still try (background.js, signInPrivately) is told, and the
    request stays open for that; otherwise it ends here. Not in a guarded Chrome: its agent can look into every window."""
    if body.private_window and not wish.guard:
        wish.may_go_private = True
        return {"status": "turned_away", "detail": detail}
    return ended("failed", detail)


LOOK_FIRST_S = 15  # how long the phone waits for that look


@dataclass
class _Look:
    """The sign-in page as agent-auth's own browser got it, or why it is no use."""

    ctx: Any = None
    page: Any = None
    url: str = ""
    status: int | None = None
    trouble: str = ""
    named: Any = None  # the boxes the agent pointed out, found fit here too
    at: float = field(default_factory=time.monotonic)


def _named(origin: str, wish, told: dict | None):
    """The boxes the agent pointed out, with what the page in the tab calls them; None if it named none."""
    from agent_auth.approvals.fill import page_fields
    from agent_auth.auth.named_fields import NamedFields

    if not wish.fields or page_fields(told) is None:
        return None
    return NamedFields(origin, wish.fields, [{"what": str(p.get("what")), "label": str(p.get("label"))} for p in told["parts"] if isinstance(p, dict)])


def _named_note(wish, told: dict | None) -> str:
    """For the reason on the phone, where a hand-over has no other place for it: other boxes than the rules would take."""
    from agent_auth.approvals.fill import page_fields

    told = page_fields(told) if wish.fields else None
    if told is None or not told.differs:
        return ""
    parts = ", ".join(f"{p.what} “{_no_note(_short(p.label, 24))}”" for p in told.parts)
    return f"[NOT the boxes agent-auth would use: {parts}]"


async def _look_at_sign_in(broker, origin: str, account, url: str, starting, named=None) -> _Look:
    """Open the page where the sign-in would start, in the empty profile made for it, and see that it can.

    Done before the phone has said yes, as `login` does. It gives an agent
    nothing it could not have: one page of a site with a stored login, with
    nobody signed in and nothing typed, which it can open itself.
    """
    try:
        ctx = await asyncio.shield(starting)
        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        status = await _goto(page, url)
        if named is not None and account.has_password and await named.found(page) is not None:
            return _Look(ctx, page, url, status, named=named)
        obstacle = await broker.orchestrator.obstacle(page, account)
        if obstacle is None:
            return _Look(ctx, page, url, status)
        saw = _what_it_saw(status)
        broker.audit.append("handover.no_form", origin=origin, account=account.label, why=obstacle, http=status)
        advice = REFUSED if status in REFUSALS else "Give the address of the sign-in page itself, or use "
        return _Look(status=status, trouble=f"agent-auth cannot sign in at that address in its own browser: {obstacle}{saw}. {advice}"
                     "fill_in_my_browser on the page that shows the form.")
    except HTTPException as e:  # also: no browser to sign in with
        why = "" if not getattr(e, "dropped", False) else (
            " The site broke the connection off twice. Some sites do that to agent-auth's own browser, which it does not try to get around.")
        return _Look(trouble=f"agent-auth could not open that page in its own browser: {str(e.detail).rstrip('.')}.{why}")
    except Exception as e:  # the browser, the network, the site
        return _Look(trouble=f"agent-auth could not open that page in its own browser ({type(e).__name__}).")


async def _put_step(broker, wish, origin: str, account, browser, tab_title: str, page, found, again: bool):
    """Put one step of a hand-over to the owner's phone, as the page in agent-auth's own browser words it.

    What they type is sealed to a key made here for this one question, so it is opened in this process and goes into
    that browser: neither the person's Chrome nor an agent that drives it sees it.
    """
    import secrets as _secrets

    from cryptography.hazmat.primitives.asymmetric import ec

    from agent_auth import sealed
    from agent_auth.approvals.canonical import b64u_encode
    from agent_auth.approvals.fill import FillDenied, FillError, FillPicked, FillTextInstead, page_ask
    from agent_auth.approvals.models import FillBrowser, Method, PageAsk, TextOffer
    from agent_auth.approvals.service import ApprovalDenied, ApprovalUnavailable
    from agent_auth.auth import ask_for_text
    from agent_auth.auth.page_step import NotAsked, Said

    at, ask = found.at, page_ask(found.ask)
    if ask is None:
        raise NotAsked("more than a request may hold")
    if _refused_for(at) or not all(broker.policy.for_origin(o).allows(Method.OTP) for o in (origin, at)):
        raise NotAsked(f"the owner's rules keep {at} from asking for anything typed")
    link = None
    if at != origin:
        ready = broker.links is not None and broker.links.covers(origin, at, password=False)
        link = broker.links.scope(origin, at) if ready else "ask"
    key = ec.generate_private_key(ec.SECP256R1())
    ours = FillBrowser(enc_public_key=sealed.public_key(key), nonce=b64u_encode(_secrets.token_bytes(16)), code=browser.code)
    # The text option goes along by itself as well: an app from before it could show a page's own words asks for that.
    offer = await ask_for_text.offered(page, origin) if at == origin and ask["choices"] and not ask["inputs"] else None
    broker.agent_fills.longer(wish)
    try:
        signed, decision = await broker.fills.fill(
            origin=at, account=account.label, methods=[Method.OTP], browser=ours, keys=[], asked_by="agent",
            reason=f"[in agent-auth's own browser] {_no_note(wish.reason)}", tab_title=await _title(page), follows=True,
            login_origin=origin if link else None, link=link, again=again, ask=PageAsk(**ask), own_browser=True,
            can_text=bool(offer), text_offer=TextOffer(button=offer["button"][:80], says=offer["says"][:500]) if offer else None,
        )
    except FillTextInstead:
        way = ask_for_text.Way(agreed=offer)
        if await _have_it_texted(broker, wish, origin, account, browser, tab_title, page, way):
            return Said(texted=True)
        raise ApprovalUnavailable("the site's text option could not be used")
    except FillPicked as e:
        return Said(picked=e.picked)
    except FillDenied as e:
        raise ApprovalDenied(str(e)) from e
    except FillError as e:
        raise ApprovalUnavailable(str(e)) from e
    if link == "ask" and decision.link:
        broker.links.add(origin, at, decision.link, decision.device_id)
    if not ask["inputs"]:
        return Said(done=True)
    info = sealed.fill_otp_info(signed.request.id)
    try:
        boxes = {a.id: a.box for a in decision.answers} if decision.answers else {ask["inputs"][0]["id"]: decision.otp}
        return Said(answers={i: sealed.open_box(key, sealed.SealedBox(epk=b.epk, ct=b.ct), info).decode() for i, b in boxes.items()})
    except (sealed.OpenError, UnicodeDecodeError) as e:
        raise ApprovalUnavailable("the answer from the phone could not be opened") from e


async def _title(page) -> str:
    try:
        return (await asyncio.wait_for(page.title(), 3))[:120]
    except Exception:
        return ""


async def _have_it_texted(broker, wish, origin: str, account, browser, tab_title: str, page, way=None) -> bool:
    """The site asks how to send a code. Show the owner what it offers and, if they say so, have it texted.

    All of it happens in agent-auth's own browser, and so does typing the code later: nothing that drives the
    person's Chrome can see it. The question is the one a fill in Chrome asks ("text me instead"), so the phone
    shows the site's own words, and nothing is released with the answer.
    """
    from agent_auth.approvals.fill import FillDenied, FillError, FillTextInstead
    from agent_auth.approvals.models import Method, TextOffer
    from agent_auth.approvals.service import ApprovalDenied, ApprovalUnavailable
    from agent_auth.approvals.agent_fill import MOST_OFFERS
    from agent_auth.auth import ask_for_text

    if not broker.policy.for_origin(origin).allows(Method.OTP):
        return False
    way = way or ask_for_text.Way()
    for _ in range(MOST_OFFERS):  # a page may want more than one thing pressed, and the owner sees each
        offer = await ask_for_text.work(page, origin, way)
        if not offer:
            return offer is not None and way.sent
        try:
            await broker.fills.fill(
                origin=origin, account=account.label, methods=[Method.OTP], browser=browser, keys=[], asked_by="agent",
                reason=wish.reason, tab_title=tab_title, follows=True, can_text=True,
                text_offer=TextOffer(button=offer["button"][:80], says=offer["says"][:500]),
            )
            return False  # answered with something else than "have it texted": there is no code yet
        except FillTextInstead:
            way.agreed = offer
        except FillDenied as e:
            raise ApprovalDenied(str(e)) from e
        except FillError as e:
            raise ApprovalUnavailable(str(e)) from e
    return await ask_for_text.work(page, origin, way) == {}


async def _hand_over_after_look(
    body: SessionIn, broker, wish, origin: str, account, methods, browser, name: str, looking: asyncio.Task, ended
) -> dict:
    from agent_auth.approvals import handover
    from agent_auth.approvals.fill import FillDenied, FillError, FillRejected
    from agent_auth.approvals.models import AgentInfo, Method
    from agent_auth.auth import ask_for_text
    from agent_auth.auth.detect import calls_answered, looks_signed_in
    from agent_auth.auth.page_step import Steps

    try:
        pending, decision, grant = await broker.handovers.approve(
            origin=origin,
            account=account.label,
            methods=methods,
            browser=browser,
            keys=broker.vault.key_requests(origin, account.label, methods),
            asked_by="agent",
            asked_on=wish.asked_on,
            reason=" ".join(x for x in (_page_note(origin, wish.url, ""), _named_note(wish, body.fields), _no_note(wish.reason)) if x),
            tab_title=body.tab_title,
            also_from=_page_budget(wish),
        )
    except FillDenied as e:
        return ended("denied", str(e))
    except FillRejected as e:
        return ended("rejected", str(e))
    except FillError as e:
        return ended("unavailable", str(e))

    broker.agent_fills.goes_on(wish)
    if wish.gone.is_set():
        # Closed in the last moment before the answer: nobody could receive the session.
        grant.keys.clear()
        return {"status": "unavailable", "detail": "the browser that asked has closed"}

    try:
        look = await looking
        if look.trouble:
            wish.for_sure = look.status in LASTING
            return _turned_away(body, wish, look.trouble, ended)
        ctx, page, status = look.ctx, look.page, look.status
        if time.monotonic() - look.at > STALE_FORM_S:
            status = await _goto(page, look.url)  # its form may no longer be accepted
        outcome = await broker.orchestrator.login(
            session=name,
            page=page,
            account=account,
            agent=AgentInfo(client="chrome-extension", session=name),
            reason=wish.reason,
            grants=[grant],
            have_it_texted=partial(_have_it_texted, broker, wish, origin, account, browser, body.tab_title),
            ask_owner=Steps(partial(_put_step, broker, wish, origin, account, browser, body.tab_title, page)),
            named=look.named,
        )
        if outcome.status == "signed_in" and not outcome.steps:
            # A profile made a moment ago is signed in nowhere. "Nothing asks for a login" means the
            # form was not found (in a frame, or at another address), and there is no session to give.
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="no_form")
            saw = _what_it_saw(status)
            return _turned_away(body, wish, f"agent-auth found no sign-in form at that address in its own browser{saw}. Give the "
                                "address of the sign-in page itself, or use fill_in_my_browser on the page that shows the form.", ended)
        # In front of a second step there is a half-finished session, and it is handed over: the person can then
        # finish in their own tab. It is not called signed in; the extension looks at the page and says what it asks.
        if outcome.status in ("denied", "no_answer", "unavailable"):
            # The owner's answer to a later question of this sign-in, or none.
            from agent_auth.policy.budget import cut_off

            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why=outcome.status)
            return ended(outcome.status, f"The site took the login and then wanted {'something more' if outcome.asked else 'a code'}, but {cut_off(outcome.detail).rstrip('.')}. It is not signed in.")
        half = outcome.second_step and any(step.endswith(":advanced") for step in outcome.steps)
        if outcome.status != "signed_in" and not half:
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why=outcome.status)
            if outcome.wants:
                return ended("failed", f"Not signed in: in agent-auth's own browser the site wants {outcome.wants}. Tell the user. Trying again will most likely end the same way")
            return ended("failed", f"agent-auth could not sign in in its own browser ({outcome.status}): {outcome.detail}")
        if await ask_for_text.broken(page):
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="error_page")
            return ended("failed", "The login was sent, and the site then showed an error page, so it is most likely not signed in. "
                         "The login itself may be right. Do not try again by yourself: tell the user, and ask")
        from agent_auth.policy.engine import origin_of

        # Not where the sign-in ended on another address: the tab then opens a page that our browser never saw.
        calls = await calls_answered(page) if not half and origin_of(page.url) == origin and await looks_signed_in(page) else None

        landed = page.url if origin_of(page.url) == origin else origin + "/"
        # What that browser would send to the approved origin, and nothing it holds for anywhere else.
        cookies = handover.pick_cookies(await ctx.cookies([origin + "/", landed]))
        # Some sites keep the session in localStorage instead. Read only while the page is the approved site's.
        storage = []
        if origin_of(page.url) == origin:
            # Asked inside the page too: it may have moved on since the line above.
            storage = handover.pick_storage(await page.evaluate("(o) => location.origin === o ? Object.entries(localStorage) : []", origin))
        if not cookies and not storage:
            return ended("failed", "the sign-in left no session to hand over; this site needs the fill instead")
        if Method.PASSWORD in methods:
            login = broker.vault.unlock(origin, account.label, [Method.PASSWORD], grant.keys).password
            if login and handover.carries([landed, *(c["value"] for c in cookies), *(x for pair in storage for x in pair)], login.password.reveal()):
                broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="keeps_password")
                return ended("failed", "The sign-in worked, but this site keeps the password itself in what would be handed over, where the agent "
                             "could read it, so it was thrown away. Nothing is signed in. Tell the user")
        try:
            box = handover.seal_session(pending, cookies, landed, storage)
        except FillRejected as e:
            return ended("failed", str(e))
    except HTTPException as e:  # e.g. no browser to sign in with
        return ended("failed", f"agent-auth could not sign in in its own browser: {e.detail}")
    except Exception as e:  # the browser, the network, the site
        return ended("failed", f"the sign-in in agent-auth's own browser did not complete: {type(e).__name__}")
    finally:
        grant.keys.clear()
    broker.audit.append("handover.sealed", request_id=grant.request_id, origin=origin, cookies=len(cookies), second_step=half)
    wish.may_go_private = wish.for_sure = True  # if it comes to that: the site did not take this session from another browser
    # The agent hears the end from the extension, once the session is in Chrome.
    return {
        "status": "approved",
        "request": pending.signed.request.model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
        "session": box.model_dump(),
        "second_step": half,
        "signed_in_after_calls": calls,  # our own browser saw the page finish: once the tab has had as many answers, it need not be watched as long
        "wants": outcome.wants if half else "",
        "site": _site_name(origin),
    }


# A passkey for a page in the person's own Chrome. The page asks
# navigator.credentials.get(); the extension catches that question and brings
# it here; the phone approves an ordinary sign-in (origin, account, passkey);
# the broker signs and hands back the assertion. The private key never leaves
# this process. See auth/webauthn.py.

PASSKEY_ROOM_S = 120


async def _agent_passkey(origin: str, site, body) -> dict:
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method

    broker = _broker()
    if not site.allows(Method.PASSKEY):
        return {"status": "refused", "detail": f"policy does not allow passkeys on {origin}"}
    holding = [a for a in broker.vault.accounts(origin) if a.passkey_rp_ids and body.account in (None, a.label)]
    account, labels = _one_of(holding, None), [a.label for a in holding]
    if account is None:
        return {
            "status": "refused",
            "detail": f"no agent passkey is stored for {origin}" + (f" [{body.account}]" if body.account else "")
            + ". Enrol one with `agent-auth passkey add`."
            if not labels
            else f"several accounts have a passkey for {origin}: {', '.join(labels)}. {CHOOSE}",
        }
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=account.label, methods=["passkey"], reason=body.reason,
            kind="passkey", room_s=PASSKEY_ROOM_S, button=site.passkey_button, browser=body.browser, guard=body.guard,
            asked_on=body.asked_on,
        )
        return {**out, "account": account.label, "by_default": len(holding) > 1}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


class PasskeyAskIn(BaseModel):
    url: str
    agent_request: str
    challenge: str
    rp_id: str
    allow: list[str] = []
    page: str = ""  # the path of the page that asks
    tab_title: str = ""


@app.post("/browser/passkey")
async def browser_passkey(body: PasskeyAskIn, request: Request):
    return await _while_chrome_waits(request, body.agent_request, _browser_passkey(body))


async def _browser_passkey(body: PasskeyAskIn):
    """The extension bringing the page's passkey question. Answers with a signed assertion, or why not."""
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import AgentInfo, Method
    from agent_auth.approvals.service import ApprovalDenied, ApprovalError
    from agent_auth.auth.passkey import rp_id_matches
    from agent_auth.auth.webauthn import WebAuthnError, assertion, credential_id_b64u

    origin, site = _fill_site(body.url)
    broker = _broker()
    if not site.fill_in_browser or not site.agent_fill or not site.allows(Method.PASSKEY):
        return {"status": "off", "detail": f"passkeys for the agent are off for {origin}"}
    try:
        wish = broker.agent_fills.claim_kind(body.agent_request, origin, "passkey")
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        broker.agent_fills.finish(wish.id, status, detail)
        return {"status": status, "detail": detail}

    rp_id = body.rp_id.lower().strip(".")
    if not rp_id_matches(rp_id, origin):
        return ended("rejected", f"the page asked for a passkey for {rp_id}, which is not {origin}'s to ask for")
    account = next((a for a in broker.vault.accounts(origin) if a.label == wish.account), None)
    if account is None or rp_id not in account.passkey_rp_ids:
        return ended("refused", f"no agent passkey for {rp_id} is stored for {origin} [{wish.account}]")

    came = (
        "Asked from the agent-auth page in your own Chrome, by an agent or by someone there."
        if wish.asked_on
        else "Asked by the agent, for a page in your own Chrome."
    )
    where = _page_note(origin, origin + body.page if body.page else wish.url, "", in_a_tab=True)
    tab = f" The page calls itself “{body.tab_title[:80]}”." if body.tab_title else ""
    try:
        keys = broker.vault.key_requests(origin, account.label, [Method.PASSKEY])
        # Always the phone, never an earlier grant, and never a lasting one:
        # like a fill, each passkey into the person's Chrome is its own Approve.
        grant = await broker.approvals.request(
            origin=origin,
            account=account.label,
            methods=[Method.PASSKEY],
            agent=AgentInfo(client="chrome-extension", session="your-chrome"),
            reason=f"{where} {came}{tab} The agent says: {wish.reason}".strip()[:360],
            max_ttl_s=0,
            keys=keys,
            also_from=_page_budget(wish),
        )
    except ApprovalDenied as e:
        return ended("denied", str(e))
    except ApprovalError as e:
        return ended("unavailable", str(e))
    try:
        unlocked = broker.vault.unlock(origin, account.label, [Method.PASSKEY], grant.keys)
        allow = set(body.allow)
        creds = [c for c in unlocked.passkeys if c.rp_id == rp_id and (not allow or credential_id_b64u(c) in allow)]
        if not creds:
            return ended("refused", "the page asked for a passkey other than the agent's")
        cred = creds[0]
        # Recorded before signing, for the reason given in auth/passkey.py: the vault must never be behind.
        count = cred.sign_count + 1
        broker.vault.bump_sign_count(cred.credential_id, count)
        signed = assertion(cred, origin=origin, rp_id=rp_id, challenge_b64u=body.challenge, sign_count=count)
    except WebAuthnError as e:
        return ended("rejected", str(e))
    except Exception as e:
        return ended("failed", f"could not sign: {type(e).__name__}")
    finally:
        grant.keys.clear()
    broker.audit.append("passkey.signed", origin=origin, account=account.label, rp_id=rp_id, asked_by="agent")
    # Not a secret: good for this page's challenge, on this site, once.
    return {"status": "approved", "credential": signed}


# The page an agent with nothing but a browser asks from. See approvals/ask_page.py.


@app.get(ask_page.PATH)
async def sign_in_page():
    return HTMLResponse(ask_page.HTML, headers=ask_page.HEADERS)


IN_A_GUARDED_CHROME = "This Chrome belongs to a guard: the agent signs in there with the guard's own tool, sign_in_here."


def _page_ways(origin: str) -> list[dict]:
    """The logins that can be used on this site without a secret going into a page, and how. Labels only."""
    from agent_auth.approvals.models import Method

    broker = _broker()
    site = broker.policy.for_origin(origin)
    if site.blocked or not site.fill_in_browser or broker.agent_fills.blocked(origin):
        return []
    default = broker.defaults.all().get(origin, {}).get("label") if broker.defaults is not None else None
    out = []
    for account in broker.vault.accounts(origin):
        passkey = bool(account.passkey_rp_ids) and site.allows(Method.PASSKEY)
        how = []
        if site.agent_session and ISOLATED and _session_methods(site, account):
            how.append("session")
        if site.agent_fill and passkey:
            how.append("passkey")
        if how and site.agent_fill and site.allows(Method.OTP):
            how.append("step")  # nothing of the login: a choice the page offers, or a yes given elsewhere
        if how:
            out.append({"label": account.label, "how": how})
    if not out and broker.links is not None and site.agent_session and site.agent_fill and ISOLATED and site.allows(Method.PASSWORD) and not broker.vault.accounts(origin):
        from agent_auth.policy.same_site import same_site

        # Stored for another address of this site. Named with that, as _login_for takes it.
        out = [{"label": f"{a.label} ({a.origin})", "how": ["session"]} for a in broker.vault.accounts()
               if a.has_password and same_site(a.origin, origin) and not _refused_for(a.origin) and broker.policy.for_origin(a.origin).agent_session][:8]
    return sorted(out, key=lambda a: a["label"] != default)


def _page_budget(wish):
    """The page's own limit, for a request that came from it. Spent only when the phone is about to ring."""
    return _broker().page_budget if wish.asked_on else None


class PageSitesIn(BaseModel):
    urls: list[str]
    guard: str = ""


@app.post("/browser/page/sites")
async def browser_page_sites(body: PageSitesIn):
    """Of the sites open in that Chrome's tabs, those the page can offer. Never a list of everything stored."""
    if body.guard:
        return {"status": "refused", "detail": IN_A_GUARDED_CHROME}
    sites = {}
    for url in body.urls[:100]:
        try:
            origin, _ = _fill_site(url)
        except HTTPException:
            continue  # not an address anything is stored for
        if origin not in sites and (accounts := _page_ways(origin)):
            sites[origin] = accounts
    return {"status": "ok", "sites": [{"origin": o, "accounts": a} for o, a in sites.items()]}


class PageAskIn(AgentSessionIn):
    """A press. The account and the way are named: there is nothing to guess on a page that lists them."""

    asked_on: ClassVar[str] = ask_page.ASKED_ON
    account: str
    browser: str
    how: str


@app.post("/browser/page/ask")
async def browser_page_ask(body: PageAskIn, request: Request):
    if body.guard:
        return {"status": "refused", "detail": IN_A_GUARDED_CHROME}
    _refuse_blocked(body.url)
    origin, _ = _fill_site(body.url)
    if body.how not in next((a["how"] for a in _page_ways(origin) if a["label"] == body.account), []):
        return {"status": "refused", "detail": f"that login cannot be used on {origin} from this page"}
    budget = _broker().page_budget
    if why := budget.refusal(origin):
        return {"status": "unavailable", "detail": f"From this page, {why}. Do not retry; tell the user."}
    out = await _while_agent_waits(request, _for_the_account_chosen(_browser_page_ask, body))
    if out["status"] == "denied":
        for address in {origin, *_broker().agent_fills.denied_at}:
            budget.unanswered(address)
    return {"status": out["status"], "detail": ask_page.for_the_page(out.get("detail", ""))}


NOT_IN_AN_OPEN_TAB = (
    "The page wants something typed. From agent-auth's own page nothing is typed into an open tab, where the agent could read it. "
    "Use the button that signs in instead: it signs in out of sight, and the user answers this on their phone. Nothing was typed"
)


async def _page_step(origin: str, body: PageAskIn) -> dict:
    """What the tab asks now, put to the owner in its own words. Choices and things done elsewhere only (Wish.in_open_tab)."""
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields

    try:
        fields = agents_fields(body.fields, True) if body.fields else None
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    if fields and "boxes" in fields:
        return {"status": "refused", "detail": f"{NOT_IN_AN_OPEN_TAB}. The phone was not asked."}
    try:
        return await _broker().agent_fills.ask(
            origin=origin, url=body.url[:2048], account=body.account, methods=["otp"], reason=body.reason, browser=body.browser,
            asked_on=body.asked_on, step=True, fields=fields,
        )
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


async def _browser_page_ask(body: PageAskIn) -> dict:
    if body.how == "session":
        return await _browser_agent_session(body)
    origin, site = _fill_site(body.url)
    if body.how == "step":
        return await _page_step(origin, body)
    return await _agent_passkey(origin, site, body)


@app.get("/browser/agent-fill/next")
async def browser_agent_fill_next(request: Request, wait: float = 25.0, listener: str = "", name: str = "", guard: str = "", version: str | None = None, developer: str = ""):
    """The extension's long poll: the agent's request to act on, if one arrives. Labels only.

    `extension` in the answer is the version of its files on this computer, so
    that it can reload itself after an update.
    """
    from agent_auth import updates

    fills = _broker().agent_fills
    if version is not None:
        fills.heard_version(name, version, developer)
    wish = await _while_chrome_waits(
        request, None, fills.next(max(0.0, min(wait, 25.0)), listener[:64], name, guard), late=lambda w: w and fills.put_back(w)
    )
    if isinstance(wish, dict):
        wish = None  # that Chrome has closed; whatever this answers, nobody reads it
    return {"status": "ok", "wish": wish.public() if wish else None, "extension": updates.extension_version()}


class AgentFillStep(BaseModel):
    id: str
    url: str
    again: bool = False  # the page did not take the code, or wants a second one
    ask: dict | None = None  # what the page wants at this step, in its own words
    sent: bool = False  # the way the owner just chose has the site send a code
    offer: dict | None = None  # the site can text a code: its button for that, and what it says beside it
    notice: bool = False  # private window, before the login: `ask` is what stands before the form; without `ask`, it is gone


@app.post("/browser/agent-fill/step")
async def browser_agent_fill_step(body: AgentFillStep):
    """The password is in and the page, maybe on another address of the site, asks for a code: go on with that.

    So that the person is asked at once, and the agent does not have to look
    at the page in between and ask again. Answers with what to ask the phone
    for: the stored authenticator code, or one typed there (a texted one).
    Called again once the site was told to text a code, if that was the owner's answer.
    """
    from agent_auth.approvals.agent_fill import MOST_MOVES, AgentFillRefused
    from agent_auth.approvals.fill import page_ask, plain
    from agent_auth.approvals.models import Method
    from agent_auth.policy.same_site import same_site

    _refuse_blocked(body.url)
    origin, site = _fill_site(body.url)
    broker = _broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None:
        return {"status": "refused", "detail": "no such request from the agent is waiting"}
    stored_for = wish.login_origin or wish.origin
    if origin != wish.origin and not same_site(stored_for, origin):
        return {"status": "refused", "detail": f"{origin} is another site than the login's"}
    if _refused_for(origin):
        return {"status": "off", "detail": f"the agent may not ask for fills on {origin}"}
    login = next((a for a in broker.vault.accounts(stored_for) if a.label == wish.account), None)
    offer = None
    if body.offer is not None:
        offer = {k: plain(str(body.offer.get(k) or ""))[:most] for k, most in (("button", 80), ("says", 500))}
    ask = None
    if body.ask is not None and (ask := page_ask(body.ask)) is None:
        return {"status": "refused", "detail": "nothing on that page can be put to the owner"}
    if wish.in_open_tab and (ask is None or ask["inputs"]):
        return {"status": "refused", "detail": NOT_IN_AN_OPEN_TAB, "final": True}
    if body.notice:
        if origin != wish.origin or not site.allows(Method.OTP):
            return {"status": "off", "detail": f"the owner's rules keep {origin} from asking for anything but the login"}
        try:
            return {"status": "ok", "methods": broker.agent_fills.notice(body.id, ask).methods}
        except AgentFillRefused as e:
            return {"status": e.status, "detail": str(e)}
    if wish.moves > MOST_MOVES:
        return {"status": "refused", "detail": "What the site shows kept changing before the user could answer, and the phone was not asked once more", "final": True}
    home = broker.policy.for_origin(stored_for)
    # A second try is typed, or worked out by the phone: the stored code was just turned down.
    has_seed = not body.again and not wish.to_text and offer is None and ask is None and not body.sent and login is not None and login.has_totp
    method = next((m for m, able in ((Method.TOTP, has_seed), (Method.OTP, True)) if able and site.allows(m) and home.allows(m)), None)
    if method is None and not wish.to_text and offer is None and _phone_answers(site, login) and _phone_answers(home, login):
        method = Method.OTP  # texted codes are off here, but this one is the authenticator's
    if method is None or (origin != stored_for and broker.links is None):
        return {"status": "refused", "detail": f"policy does not allow codes on {origin}"}
    try:
        broker.agent_fills.next_step(body.id, origin, [method.value], stored_for if origin != stored_for else "", offer, body.again, ask, body.sent)
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    return {"status": "ok", "methods": [method.value]}


def _site_name(origin: str) -> str:
    """What somebody registered ("ebay.com"), for the extension to know the site's other addresses by. "" if nothing."""
    from agent_auth.policy.same_site import registrable

    return registrable(urlsplit(origin).hostname or "") or ""


class AgentFillWindow(BaseModel):
    id: str
    url: str  # the page of the site that is open in Chrome and has the form
    allowed: bool = False  # Chrome lets the extension do it: go ahead, and not only "may I?"
    instead: bool = False  # begun already, but that address shows a new visitor no form: this one, which leads there


@app.post("/browser/agent-fill/window")
async def browser_agent_fill_window(body: AgentFillWindow):
    """A hand-over that our own browser cannot do. May the extension sign in in its private window instead?

    The password then enters the owner's Chrome, so what they allow of fills counts, and the phone is asked for it.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method

    _refuse_blocked(body.url)
    origin, site = _fill_site(body.url)
    broker = _broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None or wish.origin != origin or wish.guard or not wish.may_go_private:
        return {"status": "refused", "detail": "no such request from the agent is waiting"}
    if body.instead:
        if not wish.privately or wish.claimed or site.login_url:
            return {"status": "refused", "detail": "that page cannot be opened instead"}
        wish.form_at = wish.form_at or wish.url
        wish.url = body.url[:2048]  # the phone names the page that was opened, and where that led
        return {"status": "ok"}
    stored_for = wish.login_origin or origin
    home = broker.policy.for_origin(stored_for)
    account = next((a for a in broker.vault.accounts(stored_for) if a.label == wish.account), None)
    closed = _refused_for(origin) or _refused_for(stored_for) or not home.agent_session or not (site.allows(Method.PASSWORD) and home.allows(Method.PASSWORD))
    if closed or account is None or not account.has_password:
        return {"status": "off", "detail": f"the owner's rules keep the password for {origin} out of this Chrome"}
    if not body.allowed:
        return {"status": "ok", "site": _site_name(origin)}  # nothing begins yet: the extension looks whether it can
    if not wish.follows and (budget := _page_budget(wish)) and (why := budget.spend(origin)):
        return {"status": "refused", "detail": why}  # the page's own limit, not spent yet if the phone has not rung
    methods = [Method.PASSWORD] + [Method.TOTP] * (account.has_totp and site.allows(Method.TOTP) and home.allows(Method.TOTP))
    page = _sign_in_page(origin, body.url)[:2048]
    # The agent names the address our browser looked at. Another one than the tab's says nothing about signing in. With a
    # login stored elsewhere our browser was never there at all.
    same_page = not wish.login_origin and urlsplit(_sign_in_page(origin, wish.url)).path == urlsplit(page).path
    wish.url = page
    try:
        broker.agent_fills.in_private(body.id, [m.value for m in methods])
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    # The tab does show the form (background.js, signInPrivately), so it is our browser that the site does not want.
    if same_page:
        broker.turned_away.note(origin, wish.for_sure)
    return {"status": "ok", "methods": [m.value for m in methods], "url": wish.url, "site": _site_name(origin)}


class AgentFillFormAt(BaseModel):
    id: str
    url: str  # the page in Chrome that has the form


@app.post("/browser/agent-fill/form-at")
async def browser_agent_fill_form_at(body: AgentFillFormAt):
    """The tab with the site's sign-in form is on another of its addresses than the agent named. May it go on there?

    Nothing is linked by this. The phone is asked for that, with both addresses on it, before anything is filled.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method
    from agent_auth.policy.same_site import same_site

    _refuse_blocked(body.url)
    origin, site = _fill_site(body.url)
    broker = _broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None or wish.guard or broker.links is None or not same_site(wish.origin, origin):
        return {"status": "refused", "detail": "that is not another address of the site the agent asked for"}
    account = next((a for a in broker.vault.accounts(wish.origin) if a.label == wish.account), None)
    if account is None or not account.has_password or _refused_for(wish.origin) or _refused_for(origin) or not site.agent_session or not site.allows(Method.PASSWORD):
        return {"status": "off", "detail": f"the owner's rules keep the password for {wish.origin} from {origin}"}
    try:
        broker.agent_fills.form_is_at(body.id, origin, body.url[:2048], _login_methods(site, account))
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    return {"status": "ok"}


class AgentFillOpen(BaseModel):
    id: str


@app.post("/browser/agent-fill/open")
async def browser_agent_fill_open(body: AgentFillOpen):
    """Whether anybody still waits for this request. Asked just before a session is put into the owner's tab."""
    wish = _broker().agent_fills.waiting(body.id)
    return {"status": "ok", "open": wish is not None and not wish.outcome.done() and not wish.gone.is_set()}


class AgentFillMoved(BaseModel):
    id: str


@app.post("/browser/agent-fill/moved")
async def browser_agent_fill_moved(body: AgentFillMoved):
    """The page went on while the phone was asked about it."""
    return {"status": "ok", "known": _broker().agent_fills.moved_on(body.id)}


class AgentFillLost(BaseModel):
    id: str


@app.post("/browser/agent-fill/lost")
async def browser_agent_fill_lost(body: AgentFillLost):
    """The native host saying that the Chrome which took on this request has closed."""
    return {"status": "ok", "known": _broker().agent_fills.lost(body.id)}


class AgentFillDone(BaseModel):
    id: str
    status: str
    detail: str = ""


@app.post("/browser/agent-fill/done")
async def browser_agent_fill_done(body: AgentFillDone):
    """The extension saying how an agent's request ended. Words for the agent; nothing depends on them."""
    if body.status not in _AGENT_DONE:
        raise HTTPException(400, "unknown status")
    fills = _broker().agent_fills
    wish = fills.waiting(body.id)
    known = fills.finish(body.id, body.status, body.detail)
    if known and wish is not None:
        wish.gone.set()  # whatever is still being asked or signed in for it stops, and comes off the phone
    if known and wish is not None and wish.kind == "session" and not wish.privately and body.status in ("signed_in", "not_accepted"):
        if body.status == "signed_in":
            _broker().turned_away.forget(wish.origin)
        else:
            _broker().turned_away.note(wish.origin, True)
    if known and wish is not None and wish.privately and body.status != "signed_in":
        _broker().turned_away.forget(wish.origin)  # the other way did not work either: both are tried the next time
    if known and wish is not None and (wish.kind == "session" or wish.privately) and body.status == "signed_in":
        for page in filter(None, (wish.url, wish.form_at)):
            _page_worked("{0.scheme}://{0.netloc}".format(urlsplit(page)), page)
    return {"status": "ok", "known": known}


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

    with _holding(name, "a passkey registration", secret=True):
        return await _enrol(name, origin, body, holder)


async def _enrol(name: str, origin: str, body: EnrolIn, holder) -> dict:
    from agent_auth.auth.passkey import enroll, rp_id_matches
    from agent_auth.vault.local import NoDevice

    ctx = await _ctx_for(name, headless=False)
    page = await _page_for(ctx, fresh=True)
    await _goto(page, body.url)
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


@op("requests.accounts", Scope.READ, summary="The accounts a request waiting on the phone could be made for instead")
def _admin_requests_accounts(broker, args: dict, ctx) -> dict:
    from agent_auth.approvals.accounts import alternatives

    request, others = alternatives(broker, str(args.get("request_id", "")))
    if request is None:
        raise AdminError("not_found", "that request is no longer waiting")
    return {"account": request.account, "others": [{"label": a.label, "default": _is_default(a)} for a in others]}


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
    asyncio.run_coroutine_threadsafe(_revoke(name), _loop_for_admin).result(timeout=30)
    broker.audit.append("session.revoked", session=name, by=ctx.device_id)
    return {"revoked": name}

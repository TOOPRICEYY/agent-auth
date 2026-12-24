"""The browsers that agent-auth itself runs. Each session gets a browser profile of its own.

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
import os
import re
import signal
import subprocess
import sys
import threading
import weakref
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException
from playwright.async_api import Browser, BrowserContext, Playwright
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeout

from agent_auth import HOME, ensure_home
from agent_auth.daemon import core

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
    if not core.NAME_RE.match(name):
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
            core.log.warning("could not start %s: %s", ch or "chromium", e)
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

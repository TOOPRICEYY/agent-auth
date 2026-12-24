"""What starts and stops with the daemon: Playwright, the admin channel to the phone, and clearing up after a crash."""

from __future__ import annotations

import asyncio
import shutil
import time

from playwright.async_api import async_playwright

from agent_auth import HOME, ensure_home
from agent_auth.daemon import browsing, core, sessions
from agent_auth.hardening import harden_process


@core.app.on_event("startup")
async def _startup():
    browsing._stopping = False
    ensure_home()
    harden_process()
    browsing.pw = await async_playwright().start()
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
        if channel := sessions._relay_channel():
            await channel.cancel_kept()
    except Exception as e:  # no relay, or a file with a mistake in it: the requests run out by themselves
        core.log.warning("could not take old requests off the phone: %s", type(e).__name__)
    for left in browsing._profile("x").parent.glob("handover-*"):
        if left.name not in browsing.live:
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
    if not browsing.ISOLATED or installed is None or not installed.is_service_process():
        return
    profile = ensure_home() / ".warm-up"
    started = time.monotonic()
    try:
        ctx = await browsing._launch_isolated(profile, headless=True)
        try:
            await (ctx.pages[0] if ctx.pages else await ctx.new_page()).goto("about:blank")
        finally:
            await ctx.close()
        core.log.warning("browser ready, %.1f s after the daemon started", time.monotonic() - started)
    except Exception as e:  # offline, say: the first login tries again
        core.log.warning("could not start the browser ahead of time: %s", getattr(e, "detail", None) or type(e).__name__)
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
                        task = asyncio.get_running_loop().create_task(serve(admin_for(core._broker()), *where))
                    current = where
            except Exception as e:
                # A policy or relay file with a mistake in it. Without this the
                # phone could not reach this computer until someone restarted it.
                core.log.warning("admin channel not started: %s", e)
            await asyncio.sleep(ADMIN_RELAY_CHECK_S)
    finally:
        if task is not None:
            task.cancel()


@core.app.on_event("shutdown")
async def _shutdown():
    browsing._stop_download()
    for task in sessions.handoffs.values():
        task.cancel()
    if browsing.ISOLATED:
        for name in list(browsing.live):
            await browsing._close(name)
    elif browsing.system_ctx and not browsing.cdp_browser:
        try:
            await browsing.system_ctx.close()
        except Exception:
            pass
    browsing.system_ctx = None
    browsing.cdp_browser = None
    if browsing.pw:
        await browsing.pw.stop()


@core.app.get("/health")
async def health():
    return {
        "ok": True,
        "browser": browsing.active_channel,
        "isolated": browsing.ISOLATED,
        "sessions": list(browsing._meta()),
        "open": list(browsing.live),
        "signing_in": list(browsing.headed),
    }

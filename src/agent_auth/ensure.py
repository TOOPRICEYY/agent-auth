"""Start the daemon in the background if it is not already up."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import httpx

from agent_auth import BASE, HOME, auth_headers, ensure_home


# Exit status of a daemon that found another one on its port. Not a failure:
# whoever started it waits for the other.
ALREADY_RUNNING = 75

# macOS: the installer has launchd run the broker (scripts/install-separate-user.sh).
# launchd waits ten seconds before starting again what has just stopped.
BOOT_SERVICE = Path("/Library/LaunchDaemons/com.agentauth.broker.plist")
BOOT_SERVICE_WAIT_S = 20.0

# No proxy for localhost, whatever the environment says.
_local = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def daemon_ok() -> bool:
    try:
        req = urllib.request.Request(f"{BASE}/health", headers=auth_headers())
        with _local.open(req, timeout=0.6) as r:
            return r.status == 200
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def ensure_daemon() -> None:
    if daemon_ok():
        return
    from agent_auth import separate

    installed = separate.load()
    if installed and not installed.is_service_process():
        if BOOT_SERVICE.exists() and _soon(BOOT_SERVICE_WAIT_S):
            return  # the system keeps the broker running: it was starting, or starting again
        _start_as_service_user(installed)
        return
    ensure_home()
    log = open(HOME / "daemon.log", "a", buffering=1)
    subprocess.Popen(
        [sys.executable, "-m", "agent_auth", "serve"],
        stdin=subprocess.DEVNULL,  # the native host's is a pipe to Chrome, which should not outlive it here
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    _wait(f"agent-auth daemon failed to start. See {HOME / 'daemon.log'}")


def let_go_of_the_starter() -> None:
    """On a Mac, stop reporting crashes to whoever the starter reported to.

    That port is handed down to every process started. A daemon started by the
    native host has Chrome's, and Chrome's crash helpers stay up for as long as
    anything holds it: for days, after Chrome is closed.
    """
    if sys.platform != "darwin":
        return
    import ctypes
    import platform

    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        mine = ctypes.c_uint32.in_dll(lib, "mach_task_self_")
        crash_resource_guard_corpse = 0b1111 << 10
        no_state = 5 if platform.machine() == "arm64" else 13
        lib.task_set_exception_ports(mine, ctypes.c_uint32(crash_resource_guard_corpse), ctypes.c_uint32(0), ctypes.c_int(1), ctypes.c_int(no_state))
    except (OSError, ValueError, AttributeError):
        pass  # then they stay up, which does no harm


def _soon(seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(0.5)
        if daemon_ok():
            return True
    return False


def _wait(failure: str, proc: subprocess.Popen | None = None) -> None:
    # first run may download Chromium
    for _ in range(180):
        time.sleep(0.5)
        if daemon_ok():
            return
        if proc is not None and proc.poll() not in (None, ALREADY_RUNNING):
            said = proc.stderr.read().decode(errors="replace").strip() if proc.stderr else ""
            raise SystemExit(f"{failure}\n{said}" if said else failure)
    raise SystemExit(failure)


def _start_as_service_user(installed) -> None:
    """Start the broker as its own user. Never falls back to starting one as
    the caller: a broker running as you, with an empty vault of its own, is
    exactly what an agent would want you to store your next password in.

    Its log is written by the daemon itself, in the service account's
    directory (see cli.py, serve). A log opened here would belong to you, and
    so to any agent running as you, to read or to rewrite. Only sudo's own
    complaint, if it refuses, comes back here, through a pipe the daemon
    lets go of as soon as it starts.
    """
    try:
        proc = subprocess.Popen(
            ["sudo", "-n", *installed.sudo("serve")[1:]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as e:
        raise SystemExit(f"Could not run sudo to start the agent-auth daemon as {installed.service_user}: {e}") from e
    _wait(
        f"The agent-auth daemon did not start as {installed.service_user}. If sudo says a password is required, "
        "separate-user mode was installed for a different login user (run `agent-auth doctor`). Otherwise its "
        "log is daemon.log in that account's ~/.agent-auth; read it with sudo.",
        proc,
    )


class AsyncDaemonClient(httpx.AsyncClient):
    """DaemonClient for calls that wait for the phone. Cancelling one drops its connection, which tells the daemon."""

    def __init__(self, headers, **kwargs):
        self._headers_now = headers
        super().__init__(base_url=BASE, headers=headers(), trust_env=False, **kwargs)

    async def request(self, *args, **kwargs) -> httpx.Response:
        try:
            return await super().request(*args, **kwargs)
        except httpx.ConnectError:
            try:
                await asyncio.to_thread(ensure_daemon)
            except (Exception, SystemExit):
                raise httpx.ConnectError("the agent-auth daemon could not be started") from None
            self.headers.update(self._headers_now())
            return await super().request(*args, **kwargs)


class DaemonClient(httpx.Client):
    """Calls to the daemon that start it again if it is not running.

    An agent's tools live as long as the agent does. The daemon may not: it
    can crash, or be stopped by an upgrade. Without this every tool answers
    "not running" until the agent itself is restarted. Only a refused
    connection is tried again, since then nothing was asked yet.
    """

    def __init__(self, headers, **kwargs):
        self._headers_now = headers  # called again after a restart: an upgrade may have renewed the token
        # No proxy from the environment: the token goes to our own daemon only.
        super().__init__(base_url=BASE, headers=headers(), trust_env=False, **kwargs)

    def request(self, *args, **kwargs) -> httpx.Response:
        try:
            return super().request(*args, **kwargs)
        except httpx.ConnectError:
            try:
                ensure_daemon()
            except (Exception, SystemExit):
                raise httpx.ConnectError("the agent-auth daemon could not be started") from None
            self.headers.update(self._headers_now())
            return super().request(*args, **kwargs)

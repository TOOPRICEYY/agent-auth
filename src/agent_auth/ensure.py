"""Start the daemon in the background if it is not already up."""

from __future__ import annotations

import subprocess
import sys
import time
import urllib.error
import urllib.request

from agent_auth import BASE, HOME, auth_headers, ensure_home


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
        _start_as_service_user(installed)
        return
    ensure_home()
    log = open(HOME / "daemon.log", "a", buffering=1)
    subprocess.Popen(
        [sys.executable, "-m", "agent_auth", "serve"],
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    _wait(f"agent-auth daemon failed to start. See {HOME / 'daemon.log'}")


def _wait(failure: str) -> None:
    # first run may download Chromium
    for _ in range(180):
        time.sleep(0.5)
        if daemon_ok():
            return
    raise SystemExit(failure)


def _start_as_service_user(installed) -> None:
    """Start the broker as its own user. Never falls back to starting one as
    the caller: a broker running as you, with an empty vault of its own, is
    exactly what an agent would want you to store your next password in."""
    ensure_home()
    log_path = HOME / "daemon.log"
    log = open(log_path, "a", buffering=1)
    try:
        # -n: never prompt. The sudoers line installed with this mode allows
        # exactly this command without a password, and nothing else.
        subprocess.Popen(
            ["sudo", "-n", *installed.sudo("serve")[1:]],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as e:
        raise SystemExit(f"Could not run sudo to start the agent-auth daemon as {installed.service_user}: {e}") from e
    _wait(
        f"The agent-auth daemon did not start as {installed.service_user}. See {log_path}. "
        "If it says a password is required, separate-user mode was installed for a different login user."
    )

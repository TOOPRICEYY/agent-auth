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
    ensure_home()
    log = open(HOME / "daemon.log", "a", buffering=1)
    subprocess.Popen(
        [sys.executable, "-m", "agent_auth", "serve"],
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    # first run may download Chromium
    for _ in range(180):
        time.sleep(0.5)
        if daemon_ok():
            return
    raise SystemExit(
        f"agent-auth daemon failed to start. See {HOME / 'daemon.log'}"
    )

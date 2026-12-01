from __future__ import annotations

import os
import secrets
from pathlib import Path

HOME = Path(os.environ.get("AGENT_AUTH_HOME", Path.home() / ".agent-auth"))
PORT = int(os.environ.get("AGENT_AUTH_PORT", "19876"))
BASE = f"http://127.0.0.1:{PORT}"


def ensure_home() -> Path:
    HOME.mkdir(parents=True, exist_ok=True)
    HOME.chmod(0o700)  # other users on this machine have no business in here
    (HOME / "profiles").mkdir(exist_ok=True)
    return HOME


def daemon_token() -> str:
    """Bearer token every caller of the local daemon must present.

    Listening on 127.0.0.1 keeps other machines out, but not other users of
    this machine, and not web pages: a site you visit can make your browser
    send requests to localhost. The token lives in a 0600 file, so only
    processes running as you can read it. Created on first use.
    """
    path = ensure_home() / "daemon.token"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    return path.read_text().strip()


def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {daemon_token()}"}

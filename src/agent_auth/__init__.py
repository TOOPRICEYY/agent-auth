from __future__ import annotations

import os
import secrets
from pathlib import Path

HOME = Path(os.environ.get("AGENT_AUTH_HOME", Path.home() / ".agent-auth"))
PORT = int(os.environ.get("AGENT_AUTH_PORT", "19876"))
if not os.environ.get("AGENT_AUTH_PORT"):
    from agent_auth import separate as _separate

    _installed = _separate.load()
    if _installed:
        PORT = _installed.port
BASE = f"http://127.0.0.1:{PORT}"


def ensure_home() -> Path:
    HOME.mkdir(parents=True, exist_ok=True)
    HOME.chmod(0o700)  # other users on this machine have no business in here
    (HOME / "profiles").mkdir(mode=0o700, exist_ok=True)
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


def _token_file(name: str) -> str:
    path = ensure_home() / name
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    return path.read_text().strip()


def admin_token() -> str:
    """Second token, for the few daemon calls that change what the broker holds.

    The agent's token lets it use sessions and ask for logins. It must not let
    it add credentials. In separate-user mode this file sits in the service
    user's directory, where the agent cannot read it; in same-user mode it is
    only a speed bump, like everything else there.
    """
    return _token_file("admin.token")


def auth_headers() -> dict[str, str]:
    """Headers for the agent-level API. In separate-user mode the token comes
    from the copy installed for the login user, not from the service user's
    directory, which the caller cannot read."""
    from agent_auth import separate

    installed = separate.load()
    if installed and not installed.is_service_process():
        return {"Authorization": f"Bearer {separate.client_token(installed)}"}
    return {"Authorization": f"Bearer {daemon_token()}"}


def admin_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token()}"}

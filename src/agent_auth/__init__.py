from __future__ import annotations

import os
import secrets
from pathlib import Path

from agent_auth import separate as _separate

_installed = _separate.load()
if _installed and _installed.is_service_process():
    # The broker's own account. Where its state lives is the account's home as
    # the system records it, never what HOME or AGENT_AUTH_HOME say: both come
    # from whoever started the process, and sudo without -H keeps the
    # caller's HOME. Pointed at a folder the agent owns, the daemon would
    # create a fresh token, key and policy there and serve the agent from
    # them. The environment is corrected too, for the browser it launches.
    _service_home = _separate.home_of(_installed.service_user)
    if _service_home is None:
        raise SystemExit(f"The account {_installed.service_user} has no home directory on record. Reinstall separate-user mode.")
    os.environ["HOME"] = str(_service_home)
    os.environ.pop("AGENT_AUTH_HOME", None)
    HOME = _service_home / ".agent-auth"
else:
    HOME = Path(os.environ.get("AGENT_AUTH_HOME", Path.home() / ".agent-auth"))
PORT = int(os.environ.get("AGENT_AUTH_PORT", "19876"))
if _installed and (_installed.is_service_process() or not os.environ.get("AGENT_AUTH_PORT")):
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
    return _token_file("daemon.token")


def _token_file(name: str) -> str:
    path = ensure_home() / name
    try:
        token = path.read_text().strip()
    except FileNotFoundError:
        token = ""
    if token:
        return token
    # The daemon and every agent's tools can be first here at the same moment.
    # The file appears complete or not at all, and only one of them makes it:
    # a reader that caught it empty would be locked out for as long as it ran.
    from agent_auth.files import locked, write_private

    with locked(path):
        token = path.read_text().strip() if path.exists() else ""
        if not token:
            token = secrets.token_urlsafe(32)
            write_private(path, token)
        return token


def admin_token() -> str:
    """Second token, for the few daemon calls that change what the broker holds.

    The agent's token lets it use sessions and ask for logins. It must not let
    it add credentials. In separate-user mode this file sits in the service
    user's directory, where the agent cannot read it; in same-user mode it is
    only a speed bump, like everything else there.
    """
    return _token_file("admin.token")


def browser_token() -> str:
    """Third token, for the Chrome extension's own calls (through the native host).

    The extension collects what a phone approved: boxes sealed to its key, a
    signed-in session. The agent asks for those things to happen and hears
    how they ended; it has no reason to make the extension's calls itself,
    and with them it could ask for a fill that the phone would show as
    started by the person. So those calls take this token, not the agent's.
    Where the agent runs as the same user as Chrome it can read this file
    too; it separates the two only once they are different accounts.
    """
    return _token_file("browser.token")


def browser_headers() -> dict[str, str]:
    """Headers for the extension's calls. In separate-user mode, the copy installed for the user who runs Chrome."""
    from agent_auth import separate

    installed = separate.load()
    if installed and not installed.is_service_process():
        copy = separate.CONFIG_DIR / "browser.token"
        try:
            return {"Authorization": f"Bearer {copy.read_text().strip()}"}
        except OSError:
            return auth_headers()  # installed before this token existed; the daemon allows that until reinstalled
    return {"Authorization": f"Bearer {browser_token()}"}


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

"""Process and API hardening for the daemon.

The daemon is the one process that ever holds a decrypted secret, briefly,
during an approved login. These measures shrink who can reach it and what a
crash or a debugger can take from it.
"""

from __future__ import annotations

import ctypes
import hmac
import sys

import re

from agent_auth import PORT, admin_token, browser_token, daemon_token

_PR_SET_DUMPABLE = 4


def harden_process() -> list[str]:
    """Best effort; returns what was applied so startup can log it."""
    applied = []
    try:
        import resource  # Unix only; Windows has no core files to turn off

        # No core files: a crash must not write memory, secrets included, to disk.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        applied.append("core dumps off")
    except (ImportError, ValueError, OSError):
        pass
    if sys.platform.startswith("linux"):
        try:
            # Non-dumpable also makes /proc/<pid>/mem and ptrace unavailable to
            # other processes of the same user (they need root or
            # CAP_SYS_PTRACE). That is the "agent with a shell reads the
            # daemon's memory" attack.
            if ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) == 0:
                applied.append("not dumpable, ptrace by same user blocked")
        except (OSError, AttributeError):
            pass
    # TODO(macos): ptrace(PT_DENY_ATTACH) and the hardened runtime do the same job there.
    return applied


def allowed_hosts() -> set[str]:
    return {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}


# Calls that change what the broker holds rather than use it. The agent's
# token is not enough for these.
_ADMIN = [("POST", re.compile(r"^/sessions/[^/]+/passkey$"))]


def needs_admin(method: str, path: str) -> bool:
    return any(method.upper() == m and pattern.match(path) for m, pattern in _ADMIN)


# The Chrome extension's own calls (see agent_auth.browser_token). The two the
# agent makes, to ask, are not among them.
_BROWSER = re.compile(r"^/browser/(accounts|page/sites|page/ask|fill|session|passkey|agent-fill/next|agent-fill/step|agent-fill/window|agent-fill/open|agent-fill/form-at|agent-fill/done|agent-fill/lost|agent-fill/moved)$")


def needs_browser(path: str) -> bool:
    return _BROWSER.match(path) is not None


def _browser_token_installed() -> bool:
    """False only on a separate-user install made before the extension had a token of its own."""
    from agent_auth import separate

    installed = separate.load()
    return installed is None or (separate.CONFIG_DIR / "browser.token").exists()


def check_request(
    host: str | None, authorization: str | None, *, admin: bool = False, signed_call: bool = False, browser: bool = False,
    open_page: bool = False,
) -> str | None:
    """Return None if the request may proceed, else a reason.

    Host check: defeats DNS rebinding, where a web page's own domain is
    re-pointed at 127.0.0.1 so the browser treats our API as same-origin. Such
    a request arrives with the attacker's hostname in Host.
    Token check: defeats every other local caller that is not you. An admin
    call needs the admin token; the agent's token does not open it.
    """
    if (host or "").lower() not in allowed_hosts():
        return "unexpected Host header"
    if signed_call:
        return None  # authenticated by the device signature inside the call, not by a token
    if open_page:
        return None  # the same few words for everyone (approvals/ask_page.py)
    given = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if browser and _browser_token_installed():
        if not hmac.compare_digest(given.encode(), browser_token().encode()):
            return "this call is the Chrome extension's; the agent's token does not open it"
        return None
    expected = admin_token() if admin else daemon_token()
    if not hmac.compare_digest(given.encode(), expected.encode()):
        return "this call needs the administrator token" if admin else "missing or wrong daemon token"
    return None

"""Which installed browser the broker's own account may run.

In separate-user mode everything the broker executes is supposed to be out of
the agent's reach: its code and its Python are installed root-only for that
reason. The browser is a program too. Google Chrome dragged into
/Applications belongs to the person who dragged it, and /Applications itself
is writable by every administrator account, so an agent running as that
person can put a program of its own where Chrome was, and the broker would
run it as its own user, with the vault's folder open to it.

So the broker's account runs an installed browser only if root alone can
change it and every folder above it. Otherwise it uses the Chromium that
Playwright downloads into the broker's own home, which nobody else can touch.
In the ordinary same-user mode nothing is checked: there the agent can already
change the broker itself.
"""

from __future__ import annotations

import sys
from pathlib import Path

from agent_auth import separate

_MAC = {
    "chrome": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "msedge": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
}
_LINUX = {
    "chrome": "/opt/google/chrome/chrome",
    "msedge": "/opt/microsoft/msedge/msedge",
}


def installed_path(channel: str) -> Path | None:
    """Where Playwright looks for this channel's browser on this system."""
    table = _MAC if sys.platform == "darwin" else _LINUX if sys.platform.startswith("linux") else {}
    path = table.get(channel)
    return Path(path) if path else None


def replaceable(channel: str) -> Path | None:
    """The part of this channel's browser that someone other than root could change, or None."""
    path = installed_path(channel)
    if path is None or not path.exists():
        return None
    return separate.root_only(path)


def unsafe_for_service(channel: str) -> str | None:
    """Why the broker's account must not run this browser, or None if it may."""
    installed = separate.load()
    if installed is None or not installed.is_service_process():
        return None
    path = installed_path(channel)
    if path is None:
        return "not a browser agent-auth knows how to check, so the broker's account does not run it"
    if not path.exists():
        return "not installed"
    where = separate.root_only(path)
    if where is not None:
        return f"{where} can be changed by someone other than root, so the broker's account does not run it"
    return None

"""The broker's side of updates: carry the phone's words to the updater, and the updater's words back.

The broker cannot update anything. A small program that runs as root
(scripts/updater.py) does, and it checks the phone's signature itself. What is
here only puts files in its inbox and reads the one it writes. So everything
said here about an update is for showing; nothing here is a safeguard.

docs/UPDATES.md explains the design.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import stat
import sys
from pathlib import Path

from agent_auth import separate
from agent_auth.approvals.canonical import b64u_decode

MAX_STATUS = 512 * 1024


def config() -> dict | None:
    """The updater's settings, or None where updates from the phone are not set up."""
    path = separate.CONFIG_DIR / "update.json"
    if not path.exists() or not separate._trusted(path):  # noqa: SLF001 - same package
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def key_code(public_key: str) -> str:
    """The code a phone shows for itself; the same function is in scripts/updater.py and in the app."""
    text = base64.b32encode(hashlib.sha256(b64u_decode(public_key)).digest()).decode()[:16]
    return "-".join(text[i : i + 4] for i in range(0, 16, 4))


def status(settings: dict) -> dict:
    """What the updater last wrote, and whether something is still waiting for it."""
    state = Path(settings["state"])
    try:
        raw = (state / "outbox/status.json").read_bytes()
        said = json.loads(raw) if len(raw) <= MAX_STATUS else {}
    except (OSError, ValueError):
        said = {}
    try:
        waiting = any(not n.startswith(".") for n in os.listdir(state / "inbox"))
    except OSError:
        waiting = False
    return {**said, "waiting": waiting}


def leave(settings: dict, request: dict) -> None:
    """Put one request in the updater's inbox. It appears there whole, which is what starts the updater."""
    inbox = Path(settings["state"]) / "inbox"
    # Written outside the inbox: a half-written file in it would start the updater too.
    from agent_auth import ensure_home

    draft = ensure_home() / f"update-{secrets.token_hex(8)}.json"
    try:
        fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(request, f)
        os.rename(draft, inbox / draft.name)
    finally:
        draft.unlink(missing_ok=True)


def managed_extension() -> Path | None:
    """The folder root keeps the Chrome extension's files in, where updates are handled that way."""
    installed = separate.load()
    if installed is None:
        return None
    folder = Path(installed.binary).parent.parent / "chrome-extension"
    return folder if (folder / "manifest.json").is_file() else None


def extension_version(folder: Path | None = None) -> str:
    """Which version the extension's files on this computer are, or "" if nobody keeps them up to date."""
    folder = folder or managed_extension()
    try:
        path = folder / "manifest.json" if folder else None
        if path is None or not stat.S_ISREG(path.stat().st_mode):
            return ""
        return str(json.loads(path.read_text()).get("version_name", ""))
    except (OSError, ValueError):
        return ""


def _phones() -> dict:
    """For the installer, run as the broker's account: who could be allowed to update this computer."""
    from agent_auth import ensure_home
    from agent_auth.state import load_broker

    broker = load_broker(ensure_home())
    return {
        "broker_id": broker.broker_id,
        "phones": [
            {"device_id": d.device_id, "name": d.label, "public_key": d.public_key}
            for d in broker.devices.list()
            if d.kind == "phone"
        ],
    }


if __name__ == "__main__":
    json.dump(_phones(), sys.stdout)

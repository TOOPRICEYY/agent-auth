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
from agent_auth.approvals.devices import RegistryCorrupt, endorsement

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


def _updater(settings: dict) -> Path | None:
    """The updater, if it is one that takes phones this way: an update can fail to replace it."""
    program = Path(settings["prefix"]) / "updater/updater.py"
    try:
        return program if b"\ndef pair(" in program.read_bytes() else None
    except OSError:
        return None


def pair_command() -> list[str] | None:
    """How a person here pairs a phone so that it may approve updates as well, or None where updates are not set up."""
    settings = config()
    program = _updater(settings) if settings else None
    return ["sudo", settings["python"], "-I", str(program), "pair"] if program else None


def vouched_phones(settings: dict, devices) -> list[dict]:
    """Phones that a phone on the updater's list signed for, and that are not on it yet, each after its signer.

    The updater checks the signatures itself; what is left out here only saves it work.
    """
    may = {a["device_id"]: a["public_key"] for a in settings["approvers"]}
    removed = {r["public_key"]: r["at"] for r in settings.get("removed", [])}
    waiting = [
        d for d in devices.list()
        if d.kind == "phone" and d.endorsement_sig and may.get(d.device_id) != d.public_key and d.endorsed_at > removed.get(d.public_key, -1)
    ]
    out: list[dict] = []
    while ready := [d for d in waiting if (by := devices.known(d.endorser_id)) and may.get(d.endorser_id) == by.public_key]:
        for d in ready:
            out.append({"endorsement": endorsement(d, d.endorser_id, d.endorsed_at), "sig": d.endorsement_sig})
            may[d.device_id] = d.public_key
            waiting.remove(d)
    return out


def tell_phones(devices, gone: list[str] = ()) -> bool:
    """Have the updater's list of phones follow the broker's, as far as it can check. True if something was handed over.

    `gone`: the keys of phones just removed. Named whether the updater lists them or not: it may be about to.
    """
    try:
        settings = config()
        if settings is None or _updater(settings) is None:
            return False
        request = {"kind": "phones", "add": vouched_phones(settings, devices)[:10], "gone": list(gone)}
        if not request["add"] and not request["gone"]:
            return False
        leave(settings, request)
        return True
    except (OSError, KeyError, RegistryCorrupt) as e:
        print(f"the updater was not told about a phone: {e!r}", file=sys.stderr, flush=True)
        return False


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

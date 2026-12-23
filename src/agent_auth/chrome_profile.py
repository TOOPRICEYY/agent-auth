"""Whether Chrome's Developer mode is on, for the Chrome that started this process.

An extension that is not from Chrome's store runs only while Developer mode is
on. With it off, one that is running keeps running, but if it reloads itself
Chrome does not start it again until a person turns the mode on, at the
computer. The extension cannot ask Chrome about it, so the native host reads
Chrome's own settings files. That only decides whether to reload now, and what
the phone is told: nothing that protects a secret depends on it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

# How each browser of native_host.BROWSERS shows among the running programs: the app on macOS, the folder it is in on Linux.
PROGRAMS = {
    "chrome": ("Google Chrome", "/google/chrome/"),
    "chromium": ("Chromium", "/chromium"),
    "brave": ("Brave Browser", "/brave.com/"),
    "edge": ("Microsoft Edge", "/microsoft/msedge/"),
}


def _command(pid: int) -> tuple[int, str]:
    """The parent and the command line of a process."""
    r = subprocess.run(["/bin/ps", "-ww", "-o", "ppid=,args=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    parent, _, args = r.stdout.strip().partition(" ")
    return int(parent or 0), args.strip()


def data_dir() -> Path | None:
    """The folder with the profiles of the Chrome that this process descends from."""
    from agent_auth.native_host import BROWSERS

    base = Path.home() / ("Library/Application Support" if sys.platform == "darwin" else ".config")
    pid = os.getppid()
    for _ in range(5):
        if pid <= 1:
            break
        pid, args = _command(pid)
        if found := re.search(r"--user-data-dir=(.+?)(?= --|$)", args):
            return Path(found[1])
        program = args.split(" --")[0]
        for name, (mac, linux) in BROWSERS.items():
            if sys.platform == "darwin" and f"/{PROGRAMS[name][0]}.app/" in program:
                return base / mac
            if sys.platform != "darwin" and PROGRAMS[name][1] in program:
                return base / linux
    return None


def _read(path: Path) -> dict:
    try:
        found = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def _at(tree: dict, *keys: str):
    for k in keys:
        tree = tree.get(k) if isinstance(tree, dict) else None
    return tree


def developer_mode(folder: Path, extension_id: str) -> bool | None:
    """True or False where every profile that may be the one agrees on it; None where that cannot be told."""
    profiles = []
    for prefs in folder.glob("*/Preferences"):
        # On macOS and Windows Chrome keeps protected settings, this one included, in a second file.
        plain, secure = _read(prefs), _read(prefs.with_name("Secure Preferences"))
        has = any(_at(p, "extensions", "settings", extension_id) for p in (secure, plain))
        on = [v for p in (secure, plain) if isinstance(v := _at(p, "extensions", "ui", "developer_mode"), bool)]
        profiles.append((has, on[0] if on else False))
    said = {on for has, on in profiles if has} or {on for _, on in profiles}
    return said.pop() if len(said) == 1 else None


def here(extension_id: str) -> str:
    """"on", "off", or "" where it cannot be told."""
    try:
        folder = data_dir()
        return {True: "on", False: "off", None: ""}[developer_mode(folder, extension_id) if folder else None]
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""

"""Separate-user mode: the broker runs as its own operating-system user.

Why. Everything else in this project assumes the broker can keep things from
the agent: its signing key, the list of approvers, the policy file, its own
code. When the agent can run commands as you and the broker also runs as you,
that assumption is false. The operating system makes no distinction between
two programs of the same user, so the agent can read and rewrite all of it.
No amount of cryptography inside the broker repairs that, because whatever the
broker can read or sign with, the agent can too.

The operating system does distinguish between users. So in this mode:

  * A dedicated account (the "service user") owns the vault, the keys, the
    policy, the audit log and the browser profiles, in a directory nobody
    else can open.
  * The code is installed where only root can change it.
  * You may start the daemon as that account and nothing else: one sudoers
    line allows exactly `<binary> serve`, with a cleaned environment.
  * The agent talks to the daemon over the same local API as before, with a
    token that grants the agent's tools and no administration.
  * Administration (storing a login, pairing, policy) is done as the service
    user, which takes your password: `sudo -u <service user> <binary> ...`.

This file is the part both sides read: where the configuration lives and how
to tell which side of the line the current process is on.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("AGENT_AUTH_SYSTEM_CONFIG", "/etc/agent-auth"))


@dataclass(frozen=True)
class SeparateUser:
    service_user: str
    binary: str
    port: int

    @property
    def client_token_path(self) -> Path:
        return CONFIG_DIR / "client.token"

    def is_service_process(self) -> bool:
        """True when this process is the service user (the daemon, or you administering it)."""
        return _current_user() == self.service_user

    def sudo(self, *args: str) -> list[str]:
        # -H: take the service user's home, so its state directory is used and
        # not the caller's. -n is added by callers that must not prompt.
        return ["sudo", "-H", "-u", self.service_user, self.binary, *args]


def _current_user() -> str:
    try:
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return ""


def home_of(user: str) -> Path | None:
    """The account's home directory as the system records it."""
    try:
        import pwd

        return Path(pwd.getpwnam(user).pw_dir)
    except (ImportError, KeyError):
        return None


def root_only(path: Path) -> Path | None:
    """None if only root can change what is at `path`; otherwise the first part of it someone else could.

    For programs the broker's account runs. A program is only as fixed as
    every folder on the way to it: whoever can write a folder can rename
    what is in it and put something else under the old name.
    """
    try:
        real = Path(os.path.realpath(path))
        for p in (real, *real.parents):
            st = p.stat()
            if st.st_uid != 0 or st.st_mode & 0o022:
                return p
    except OSError:
        return Path(path)
    return None


def _trusted(path: Path) -> bool:
    """Only a file the agent could not have written may switch behaviour.

    The config says which program to run through sudo and as whom, so it must
    be owned by root and writable by no one else, and so must its directory.
    """
    try:
        for p in (path, path.parent):
            st = p.stat()
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
        return True
    except OSError:
        return False


def load() -> SeparateUser | None:
    """The installed configuration, or None when running in the ordinary same-user mode."""
    if sys.platform == "win32":
        return None
    path = CONFIG_DIR / "client.json"
    if not path.exists():
        return None
    if not _trusted(path):
        raise SystemExit(
            f"{path} exists but is not owned by root, or is writable by others. Refusing to use it: "
            "it decides which program is run as the broker. Reinstall separate-user mode."
        )
    try:
        raw = json.loads(path.read_text())
        return SeparateUser(str(raw["service_user"]), str(raw["binary"]), int(raw.get("port", 19876)))
    except (ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"{path} is damaged ({e}). Reinstall separate-user mode.") from e


def client_token(config: SeparateUser) -> str:
    try:
        return config.client_token_path.read_text().strip()
    except OSError as e:
        raise SystemExit(
            f"Cannot read {config.client_token_path}: {e}. Separate-user mode was installed for a different "
            "login user; rerun the installer with --user for this one."
        ) from e

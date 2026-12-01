"""`agent-auth doctor`: say plainly which isolation level this installation gives.

Run it as yourself (the user the agent runs as), because the question is what
that user can reach. Every check is something an agent with a shell could try.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from agent_auth import separate


def _can_read(path: Path) -> bool:
    try:
        if path.is_dir():
            next(iter(path.iterdir()), None)
        else:
            path.open("rb").close()
        return True
    except OSError:
        return False


def _writable_part(path: Path) -> Path | None:
    """The first of `path` or its parents that the current user could change."""
    for p in (path, *path.parents):
        try:
            if os.access(p, os.W_OK):
                return p
        except OSError:
            continue
    return None


def _service_home(user: str) -> Path | None:
    try:
        import pwd

        return Path(pwd.getpwnam(user).pw_dir)
    except (ImportError, KeyError):
        return None


def _sudo(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)


def run() -> int:
    installed = separate.load()
    if installed is None:
        print("Isolation level 1: the broker runs as you.")
        print("  An agent that can run commands as you can read and change the broker's files:")
        print("  add an approver of its own, forge a request to your phone, or alter the code.")
        print("  It still cannot open the vault without an approval. To close the rest, install")
        print("  separate-user mode: sudo scripts/install-separate-user.sh (see docs/SEPARATE_USER.md).")
        return 1
    if installed.is_service_process():
        print(f"You are {installed.service_user}, the broker's own user. Run doctor as the user the agent runs as.")
        return 2

    problems: list[str] = []
    notes: list[str] = []

    home = _service_home(installed.service_user)
    if home is None:
        problems.append(f"the service user {installed.service_user} does not exist")
    else:
        state = home / ".agent-auth"
        if _can_read(home) or _can_read(state):
            problems.append(f"you can read {home}; the vault, keys and policy are not protected from the agent")
        else:
            notes.append(f"{state} cannot be opened by you")

    binary = Path(installed.binary)
    if not binary.exists():
        problems.append(f"{binary} is missing")
    else:
        # The code that runs as the broker: the launcher, and the environment it lives in.
        for target in {binary, binary.resolve(), binary.resolve().parent.parent}:
            where = _writable_part(target)
            if where is not None:
                problems.append(f"you can change {where}, which is part of the broker's program; an agent could replace it")
                break
        else:
            notes.append(f"{binary} and its directories cannot be changed by you")

    try:
        if _sudo("true").returncode == 0:
            problems.append(
                "you can run anything as root without a password (sudo -n true works), so the agent can too; "
                "separate users give no protection until sudo asks for a password"
            )
        else:
            notes.append("sudo asks for a password, except for starting the broker")
        if _sudo("-u", installed.service_user, "true").returncode == 0:
            problems.append(
                f"you can run any command as {installed.service_user} without a password; "
                "the sudoers rule should allow only the daemon"
            )
        listing = _sudo("-l", "-u", installed.service_user, installed.binary, "serve")
        if listing.returncode != 0:
            problems.append("you are not allowed to start the broker (sudoers rule missing for this user)")
        else:
            notes.append("you may start the broker, and only that, without a password")
        if _sudo("-l", "-u", installed.service_user, installed.binary, "vault", "list").returncode == 0:
            problems.append("administration commands run without a password; they should ask for one")
    except (OSError, subprocess.SubprocessError) as e:
        problems.append(f"could not check sudo: {e}")

    if not _can_read(installed.client_token_path):
        problems.append(f"you cannot read {installed.client_token_path}, so the agent's tools cannot reach the broker")

    for line in notes:
        print(f"  ok       {line}")
    for line in problems:
        print(f"  PROBLEM  {line}")
    if problems:
        print("Separate-user mode is installed but NOT giving its protection. Fix the problems above.")
        return 1
    print(f"Isolation level 2: the broker runs as {installed.service_user}, out of the agent's reach.")
    print(f"  Administer it with:  sudo -H -u {installed.service_user} {installed.binary} <command>")
    print("  Type that path yourself. An `agent-auth` found on your PATH could have been put there by the agent.")
    return 0

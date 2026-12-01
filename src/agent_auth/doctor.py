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


def _first_writable(root: Path) -> Path | None:
    """The first thing at, above or inside `root` that the current user could change."""
    root = Path(os.path.realpath(root))
    for p in (root, *root.parents):
        if os.access(p, os.W_OK):
            return p
    if root.is_dir():
        for base, _dirs, files in os.walk(root):
            for name in ("", *files):
                path = os.path.join(base, name) if name else base
                if not os.path.islink(path) and os.access(path, os.W_OK):
                    return Path(path)
    return None


def _service_home(user: str) -> Path | None:
    try:
        import pwd

        return Path(pwd.getpwnam(user).pw_dir)
    except (ImportError, KeyError):
        return None


def _sudo(*args: str) -> subprocess.CompletedProcess:
    # -k: ignore a password typed in the last few minutes. Without it, running
    # doctor just after any sudo command reports "no password needed" falsely.
    return subprocess.run(["sudo", "-n", "-k", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)


def _relay(home: Path, install: str) -> tuple[list[str], list[str]]:
    from agent_auth import relay_service

    config = relay_service.load(home)
    if config is None:
        return [f"no relay is installed on this computer (fine if yours runs elsewhere; else: {install})"], []
    return relay_service.check(config)


def run() -> int:
    installed = separate.load()
    if installed is None:
        from agent_auth import ensure_home

        notes, problems = _relay(ensure_home(), "agent-auth relay install")
        for line in notes:
            print(f"  ok       {line}")
        for line in problems:
            print(f"  PROBLEM  {line}")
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
        # Everything the broker executes: its launcher, its environment, and
        # the interpreter and standard library that environment points at.
        # The last is the easy one to miss: a Homebrew or pyenv Python belongs
        # to you, so the agent could edit a standard-library module in it.
        roots = [binary, binary.resolve(), binary.resolve().parent.parent]
        try:
            # A Python with a prefix of its own is checked whole. The system
            # Python shares /usr with everything else, so there only Python's
            # own directories are. Same rule as the installer.
            probe = (
                "import sys, sysconfig\n"
                "base = sys.base_prefix\n"
                "shared = base in ('/usr', '/usr/local')\n"
                "ver = 'python%d.%d' % sys.version_info[:2]\n"
                "paths = {sysconfig.get_path('stdlib'), sysconfig.get_path('platstdlib'),"
                " sysconfig.get_config_var('DESTSHARED'), base + '/lib/' + ver} if shared else {base}\n"
                "print('\\n'.join(sorted(p for p in paths if p)))"
            )
            found = subprocess.run(
                [str(binary.resolve().parent / "python"), "-I", "-c", probe],
                capture_output=True, text=True, timeout=15, env={},
            ).stdout.split("\n")
            if not any(found):
                problems.append("could not ask the broker's Python where its standard library is")
            roots += [Path(line) for line in found if line and Path(line).exists()]
        except (OSError, subprocess.SubprocessError):
            problems.append("could not ask the broker's Python where its standard library is")
        where = next((w for w in (_first_writable(r) for r in roots) if w), None)
        if where is not None:
            problems.append(f"you can change {where}, which the broker runs; an agent could replace it")
        else:
            notes.append("the broker's program, its Python and its libraries cannot be changed by you")

    from agent_auth import browsers

    for channel in ("chrome", "msedge"):
        path = browsers.installed_path(channel)
        if path is None or not path.exists():
            continue
        where = browsers.replaceable(channel)
        if where is None:
            notes.append(f"{path} can be changed only by root; the broker may use it")
        else:
            # Not a problem: the broker refuses it and uses its own Chromium.
            notes.append(
                f"{where} is not root-only, so the broker does not run that browser; it uses its own Chromium instead"
            )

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
        # `sudo -l <command>` succeeds whenever the command is allowed at all,
        # password or not, so it cannot answer this. Running a harmless one
        # with -n can: it works only if no password is needed.
        if _sudo("-u", installed.service_user, installed.binary, "--help").returncode == 0:
            problems.append("administration commands run without a password; they should ask for one")
    except (OSError, subprocess.SubprocessError) as e:
        problems.append(f"could not check sudo: {e}")

    if not _can_read(installed.client_token_path):
        problems.append(f"you cannot read {installed.client_token_path}, so the agent's tools cannot reach the broker")

    relay_notes, relay_problems = _relay(separate.CONFIG_DIR, "run the installer again without --no-relay")
    notes += relay_notes
    problems += relay_problems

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

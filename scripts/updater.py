#!/usr/bin/env python3
"""The updater: the one part of agent-auth that runs as root, and only when your phone says so.

It installs a new version of agent-auth when, and only when, both hold:

  1. The version is the newest commit on one branch of one repository, both
     written in a file only root can change (/etc/agent-auth/update.json).
  2. A phone named in that same file signed an approval for exactly those
     bytes: computer, old commit, new commit, SHA-256 of the archive.

The signature is checked HERE. The broker carries the phone's answer over but
is not believed about it, so neither an agent, nor a program running as you,
nor the relay, nor a broker that was taken over can start an update. And
whoever takes over the repository cannot either: they can only publish
something, which then waits for you to look at it and say yes.

Rules this file keeps:

  * Python's standard library only. A dependency would be code that arrived
    through an update and ran as root.
  * Nothing from a new version runs as root. It is unpacked and built by an
    account that owns nothing else, then handed to root as plain files. The
    exception is this file itself, which an update may replace; the approval
    must then say so, and the phone shows it.
  * What comes from another account's folder is data to be checked, never a
    path to follow or a program to run.

docs/UPDATES.md explains the design. Commands: `run` (what launchd or systemd
starts), `enroll` (what the installer calls), `selftest`.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

AT_JOBS = ("/private/var/at/jobs", "/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs")
CONFIG = Path("/etc/agent-auth/update.json")
UPDATER_PATH = "scripts/updater.py"
# Files whose change the phone points out, by what they are.
WATCHED = {
    "dependencies": ("requirements.lock", "requirements-build.lock"),
    "installer": ("scripts/install-separate-user.sh",),
    "updater": (UPDATER_PATH,),
}
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_REQUEST = 16 * 1024
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_UNPACKED = 400 * 1024 * 1024
MAX_JSON = 20 * 1024 * 1024
MAX_SKEW_S = 120
MAX_WINDOW_S = 600
BUILD_LIMIT_S = 15 * 60
HEALTH_LIMIT_S = 150
COMMITS_SHOWN = 60
BROKER_LABEL = "com.agentauth.broker"
RELAY_LABEL = "com.agentauth.relay"
CLEAN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
MAC = sys.platform == "darwin"


class Refused(Exception):
    """Not done, and why, in words for the phone."""


# -- the signature -----------------------------------------------------------------


def canonical(obj: dict) -> bytes:
    """The bytes that get signed: as src/agent_auth/approvals/canonical.py makes them."""

    def check(v) -> None:
        if v is None or isinstance(v, (str, bool)):
            return
        if isinstance(v, int) and abs(v) <= 2**53 - 1:
            return
        raise Refused("the approval holds something that cannot be signed")

    for k, v in obj.items():
        if not isinstance(k, str) or not k.isascii():
            raise Refused("the approval has a field name that cannot be signed")
        check(v)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64u(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise Refused("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def der_signature(raw: bytes) -> bytes:
    if len(raw) != 64:
        raise Refused("the signature has the wrong length")

    def integer(b: bytes) -> bytes:
        b = b.lstrip(b"\0") or b"\0"
        if b[0] & 0x80:
            b = b"\0" + b
        return b"\x02" + bytes([len(b)]) + b

    body = integer(raw[:32]) + integer(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


# DER for "an elliptic-curve public key on P-256, uncompressed point follows".
_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def verify(public_key: str, message: bytes, sig: str) -> bool:
    """ECDSA P-256 with SHA-256, by the system's own openssl: not by a library an update could have replaced."""
    point = b64u(public_key)
    if len(point) != 65 or point[0] != 4:
        return False
    der = der_signature(b64u(sig))
    pem = "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(_P256 + point).decode() + "-----END PUBLIC KEY-----\n"
    with tempfile.TemporaryDirectory(prefix="aa-verify-") as d:
        key, s = Path(d, "key.pem"), Path(d, "sig")
        key.write_text(pem)
        s.write_bytes(der)
        r = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(s)],
            input=message, capture_output=True, env={"PATH": CLEAN_PATH}, timeout=30,
        )
    return r.returncode == 0 and r.stdout.strip() == b"Verified OK"


def key_code(public_key: str) -> str:
    """16 letters that stand for a phone's key: 80 bits of its SHA-256. The phone shows the same."""
    text = base64.b32encode(hashlib.sha256(b64u(public_key)).digest()).decode()[:16]
    return "-".join(text[i : i + 4] for i in range(0, 16, 4))


APPROVAL = {
    "v": int, "kind": str, "id": str, "broker_id": str, "device_id": str, "action": str, "repo": str,
    "from_commit": str, "to_commit": str, "digest": str, "updater_changes": bool, "issued_at": int, "expires_at": int,
}


def check_approval(config: dict, request: dict, *, now: int, used: dict) -> dict:
    """The approval inside `request`, if one of this computer's phones signed it, for now, for the first time."""
    approval, sig = request.get("approval"), request.get("sig")
    if not isinstance(approval, dict) or not isinstance(sig, str):
        raise Refused("there is no signed approval in it")
    if set(approval) != set(APPROVAL) or any(type(approval[k]) is not t for k, t in APPROVAL.items()):
        raise Refused("the approval does not have the expected fields")
    if approval["v"] != 1 or approval["kind"] != "update_approval" or approval["action"] not in ("install", "rollback"):
        raise Refused("this is not an approval of an update")
    phone = next((a for a in config["approvers"] if a["device_id"] == approval["device_id"]), None)
    if phone is None:
        raise Refused("that phone may not update this computer")
    if not verify(phone["public_key"], canonical(approval), sig):
        raise Refused("the signature is not that phone's")
    if approval["broker_id"] != config["broker_id"]:
        raise Refused("the approval is for another computer")
    if approval["repo"] != config["repo"]:
        raise Refused("the approval is for another repository")
    if not 16 <= len(approval["id"]) <= 64:
        raise Refused("the approval has no usable id")
    issued, expires = approval["issued_at"], approval["expires_at"]
    if abs(issued - now) > MAX_WINDOW_S or issued - now > MAX_SKEW_S or expires <= now or expires - issued > MAX_WINDOW_S:
        raise Refused("the approval has run out. Approve again")
    if approval["id"] in used:
        raise Refused("the approval was used before")
    return approval


# -- files -------------------------------------------------------------------------


def write_file(path: Path, data: bytes, mode: int = 0o600, group: int = -1) -> None:
    """All of it or nothing, in a folder only root writes to."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".new-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.fchown(f.fileno(), -1, group)
            os.fchmod(f.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def load_config(path: Path = CONFIG, *, owner: int = 0) -> dict:
    for p in (path, path.parent):
        st = p.lstat()
        if st.st_uid != owner or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"{p} could have been written by someone other than root; refusing to use it")
    return json.loads(path.read_text())


def member(archive: bytes, name: str) -> bytes | None:
    """One file out of the downloaded archive, read in memory: nothing is unpacked, no path in it is followed."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            total = 0
            for m in tar:
                total += m.size
                if total > MAX_UNPACKED:
                    raise Refused("the download unpacks to more than it should")
                if m.isfile() and m.name.partition("/")[2] == name:
                    f = tar.extractfile(m)
                    return f.read() if f else None
    except (tarfile.TarError, OSError, EOFError) as e:
        raise Refused("the download is damaged") from e
    return None


def archive_commit(archive: bytes) -> str:
    """The commit git wrote into the archive when it made it."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            tar.next()
            return str(tar.pax_headers.get("comment", ""))
    except (tarfile.TarError, OSError, EOFError) as e:
        raise Refused("the download is damaged") from e


# -- the machine -------------------------------------------------------------------


class Machine:
    """What this does to the computer. Kept apart so that the decisions above it can be tested without root."""

    def __init__(self, config: dict):
        self.c = config
        self.prefix = Path(config["prefix"])
        self.state = Path(config["state"])
        self.build = self.state / "build"

    def as_user(self, user: str, args: list[str], *, cwd: str = "/", home: str = "/", stdin: bytes | None = None,
                limit_s: float = 60, limit_out: int = MAX_JSON, extra: dict | None = None) -> bytes:
        """Run a program as another account, with nothing of root's: no groups, no environment, no open files."""
        who = pwd.getpwnam(user)
        env = {"PATH": CLEAN_PATH, "HOME": home, "TMPDIR": home if home != "/" else "/tmp", "LANG": "C.UTF-8", **(extra or {})}
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            p = subprocess.Popen(
                args, cwd=cwd, env=env, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL, stdout=out, stderr=err,
                user=who.pw_uid, group=who.pw_gid, extra_groups=[], start_new_session=True, umask=0o022,
            )
            try:
                p.communicate(stdin, timeout=limit_s)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                raise Refused(f"{Path(args[0]).name} took longer than {int(limit_s)} seconds") from None
            if p.returncode != 0:
                err.seek(max(0, err.seek(0, 2) - 1500))
                said = err.read().decode("utf-8", "replace").strip().splitlines()
                if not said:
                    out.seek(max(0, out.seek(0, 2) - 1500))
                    said = out.read().decode("utf-8", "replace").strip().splitlines()
                raise Refused(f"{Path(args[0]).name} failed: {said[-1][:300] if said else p.returncode}")
            if out.seek(0, 2) > limit_out:
                raise Refused("a download was larger than it should be")
            out.seek(0)
            return out.read()

    def as_builder(self, args: list[str], **k) -> bytes:
        return self.as_user(self.c["build_user"], args, cwd=str(self.build), home=str(self.build), extra=self.c.get("env"), **k)

    def fetch(self, path: str, *, limit: int = MAX_JSON) -> bytes:
        """One address under the repository's API, by the system's curl, as the build account."""
        base = self.c.get("api", "https://api.github.com")
        return self.as_builder(
            ["/usr/bin/curl" if Path("/usr/bin/curl").exists() else "curl",
             "--disable", "--fail", "--silent", "--show-error", "--location", "--max-redirs", "3",
             "--proto", "=https" if base.startswith("https:") else "=http,https", "--max-time", "120", "--max-filesize", str(limit),
             "--user-agent", "agent-auth-updater", "--header", "Accept: application/vnd.github+json",
             f"{base}/repos/{self.c['repo']}/{path}"],
            limit_s=130, limit_out=limit,
        )

    def clear_build(self) -> None:
        """An empty folder for the build account, and none of its programs left that could write there later."""
        self.stop_builder()
        discard(self.build)
        self.build.mkdir(mode=0o700)
        who = pwd.getpwnam(self.c["build_user"])
        os.chown(self.build, who.pw_uid, who.pw_gid)

    def stop_builder(self) -> None:
        """Nothing of the build account runs, and nothing it left makes the system start something of it later."""
        user = self.c["build_user"]

        def running() -> bool:
            return subprocess.run(["/usr/bin/pgrep", "-U", user], capture_output=True).returncode == 0

        for _ in range(50):
            subprocess.run(["/usr/bin/pkill", "-KILL", "-U", user], capture_output=True)
            if not running():
                # In this order: only a program of its own could leave another job behind.
                self._drop_jobs(user)
                if not running():
                    return
            time.sleep(0.1)
        raise Refused("a program of the build account would not stop")

    def _drop_jobs(self, user: str) -> None:
        """What an account without rights can have started later: cron, at, and its own corner of launchd or systemd."""
        uid = pwd.getpwnam(user).pw_uid

        def quietly(*args: str) -> None:
            if Path(args[0]).exists():
                try:
                    subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
                except subprocess.TimeoutExpired:
                    pass

        quietly("/usr/bin/crontab", "-u", user, "-r")
        for spool in AT_JOBS:
            try:
                for job in Path(spool).iterdir():
                    if job.lstat().st_uid == uid:
                        job.unlink()
            except OSError:
                pass
        if MAC:
            for domain in ("user", "gui"):
                quietly("/bin/launchctl", "bootout", f"{domain}/{uid}")
        elif Path("/run/systemd/system").is_dir():
            quietly("/usr/bin/loginctl", "disable-linger", user)
            quietly("/usr/bin/loginctl", "terminate-user", user)

    def make(self, archive: bytes, name: str) -> Path:
        """Build the version as the build account; what comes back belongs to root and nothing in it is special."""
        versions = self.prefix / "versions"
        target = versions / name
        discard(target)
        self.clear_build()
        who = pwd.getpwnam(self.c["build_user"])
        (self.build / "src").mkdir(mode=0o700)
        os.chown(self.build / "src", who.pw_uid, who.pw_gid)
        self.as_builder(["/usr/bin/tar" if Path("/usr/bin/tar").exists() else "/bin/tar", "-xzf", "-", "--strip-components", "1", "-C", str(self.build / "src")], stdin=archive, limit_s=120)
        target.mkdir(mode=0o755)
        try:
            os.chown(target, who.pw_uid, who.pw_gid)
            src, py = self.build / "src", str(target / "venv/bin/python")
            pip = [py, "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-cache-dir", "--no-input"]
            deadline = time.time() + BUILD_LIMIT_S
            for args in (
                [self.c["python"], "-I", "-m", "venv", "--copies", str(target / "venv")],
                [*pip, "--require-hashes", "-r", str(src / "requirements.lock"), "-r", str(src / "requirements-build.lock")],
                [*pip, "--no-deps", "--no-build-isolation", str(src), str(src / "services/relay")],
                [py, "-I", "-m", "compileall", "-q", str(target / "venv")],
                # Does it start at all? Asked now, while the old version still runs.
                [py, "-I", "-c", "import agent_auth.cli, agent_auth.daemon, agent_auth_relay.app"],
            ):
                self.as_builder(args, limit_s=max(1, deadline - time.time()))
            self.stop_builder()
            seal(target)
        except BaseException:
            self.stop_builder()
            discard(target)
            raise
        finally:
            discard(self.build)
        return target

    def current(self) -> str:
        try:
            return Path(os.readlink(self.prefix / "venv")).parent.name
        except OSError:
            return ""

    def switch(self, name: str) -> None:
        """Make a built version the one that runs: one link replaced, so there is no moment without one."""
        venv = self.prefix / "versions" / name / "venv"
        if not (venv / "bin/agent-auth").exists():
            raise Refused("that version is not on this computer any more")
        place_extension(venv, self.prefix, name)
        link = self.prefix / ".venv-new"
        link.unlink(missing_ok=True)
        link.symlink_to(Path("versions") / name / "venv")
        os.replace(link, self.prefix / "venv")

    def keep(self, names: set[str]) -> None:
        for d in (self.prefix / "versions").iterdir():
            if d.name not in names:
                shutil.rmtree(d, ignore_errors=True)

    def _stop(self, user: str, pattern: str) -> bool:
        def running() -> bool:
            return subprocess.run(["/usr/bin/pgrep", "-U", user, "-f", pattern], capture_output=True).returncode == 0

        was = running()
        subprocess.run(["/usr/bin/pkill", "-TERM", "-U", user, "-f", pattern], capture_output=True)
        for _ in range(60):
            if not running():
                return was
            time.sleep(0.25)
        subprocess.run(["/usr/bin/pkill", "-KILL", "-U", user, "-f", pattern], capture_output=True)
        return was

    def restart(self) -> None:
        here = re.escape(str(self.prefix))
        if self.c.get("relay_user"):
            if MAC:
                subprocess.run(["/bin/launchctl", "kickstart", "-k", f"system/{RELAY_LABEL}"], capture_output=True)
            elif Path("/run/systemd/system").is_dir():
                subprocess.run(["/usr/bin/systemctl", "restart", "agent-auth-relay.service"], capture_output=True)
        self._stop(self.c["service_user"], f"{here}/.* serve( --wait)?$")
        if MAC:
            subprocess.run(["/bin/launchctl", "kickstart", f"system/{BROKER_LABEL}"], capture_output=True)
        else:
            # There is no boot service for it on Linux; the phone would hear nothing until an agent started one.
            who = pwd.getpwnam(self.c["service_user"])
            subprocess.Popen(
                [str(self.prefix / "bin/agent-auth"), "serve"], cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": CLEAN_PATH, "HOME": who.pw_dir}, user=who.pw_uid, group=who.pw_gid, extra_groups=[], start_new_session=True,
            )

    def healthy(self) -> bool:
        """Broker and relay answer, and still do a few seconds later."""
        ports = [(self.c["port"], "/health")]
        if self.c.get("relay_user") and (MAC or Path("/run/systemd/system").is_dir()):
            ports.append((self.c["relay_port"], "/healthz"))
        end, since = time.time() + self.c.get("health_limit_s", HEALTH_LIMIT_S), 0.0
        while time.time() < end:
            if all(answers(port, path) for port, path in ports):
                since = since or time.time()
                if time.time() - since >= 6:
                    return True
            else:
                since = 0.0
            time.sleep(1)
        return False

    def replace_updater(self, code: bytes) -> None:
        """Only a version that starts and still checks signatures right may take this one's place."""
        path = self.prefix / "updater/updater.py"
        trial = path.with_name("next.py")
        write_file(trial, code, 0o644)
        try:
            self.clear_build()
            self.as_builder([self.c["python"], "-I", str(trial), "selftest"], limit_s=60)
            os.replace(trial, path)
        finally:
            trial.unlink(missing_ok=True)
            self.stop_builder()
            discard(self.build)


def answers(port: int, path: str) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        opener.open(f"http://127.0.0.1:{port}{path}", timeout=3)
        return True
    except urllib.error.HTTPError as e:
        return e.code == 401  # it is up, and asks who is calling
    except (OSError, ValueError):
        return False


def unlock(path: str, st: os.stat_result) -> None:
    """macOS: take off marks such as "cannot be changed", which the owner of a file may set and which stop root too."""
    if getattr(st, "st_flags", 0):
        os.chflags(path, 0, follow_symlinks=False)


def discard(root: Path) -> None:
    """Delete a tree another account may have built, whatever it did to keep it."""
    if not os.path.lexists(root):
        return
    for base, dirs, files in os.walk(root):
        for p in [base] + [os.path.join(base, n) for n in dirs + files]:
            st = os.lstat(p)
            if st.st_uid:  # a second name for a file of root's keeps its marks; the name goes all the same
                unlock(p, st)
    shutil.rmtree(root)


def seal(root: Path) -> None:
    """Give a tree another account built to root. Refuse what could reach out of it."""
    found: list[tuple[str, os.stat_result]] = []
    for base, dirs, files in os.walk(root):
        for name in ["."] + dirs + files:
            p = os.path.join(base, name) if name != "." else base
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                real = os.path.realpath(p)
                if os.path.commonpath([real, os.path.realpath(root)]) != os.path.realpath(root):
                    raise Refused(f"the build left a link out of its folder: {os.path.relpath(p, root)}")
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    raise Refused(f"the build left a file with a second name: {os.path.relpath(p, root)}")
            elif not stat.S_ISDIR(st.st_mode):
                raise Refused(f"the build left something that is not a file: {os.path.relpath(p, root)}")
            found.append((p, st))
    # Only now, when nothing in it is also something else's, is anything changed.
    for p, st in found:
        unlock(p, st)
        os.lchown(p, os.getuid(), os.getgid())
        if not stat.S_ISLNK(st.st_mode):
            os.chmod(p, stat.S_IMODE(st.st_mode) & 0o755 | 0o444 | (0o111 if stat.S_ISDIR(st.st_mode) else 0))
    if MAC:
        # Access control lists: a second set of permissions, which ls -l hardly shows and chmod 755 leaves in
        # place. One that said "the build account may write" would outlive the change of owner.
        for i in range(0, len(found), 500):
            subprocess.run(["/bin/chmod", "-h", "-N", *(p for p, _ in found[i : i + 500])], check=True, capture_output=True)


def place_extension(venv: Path, prefix: Path, name: str) -> None:
    """The Chrome extension's files, in a folder that stays where it is: Chrome remembers the folder it loaded.

    Its version name says which version these files are. The extension compares
    that with what it is running and reloads itself when they differ.
    """
    found = sorted(venv.glob("lib/python3*/site-packages/agent_auth/chrome_extension"))
    if not found:
        raise Refused("the new version has no Chrome extension in it")
    place, new, old = prefix / "chrome-extension", prefix / ".chrome-extension-new", prefix / ".chrome-extension-old"
    shutil.rmtree(new, ignore_errors=True)
    shutil.copytree(found[0], new, ignore=shutil.ignore_patterns("__pycache__"))
    manifest = json.loads((new / "manifest.json").read_text())
    manifest["version_name"] = f"{manifest['version']} ({name})"
    (new / "manifest.json").write_text(json.dumps(manifest, indent=2))
    shutil.rmtree(old, ignore_errors=True)
    if place.exists():
        os.rename(place, old)
    os.rename(new, place)
    shutil.rmtree(old, ignore_errors=True)


# -- what it does ------------------------------------------------------------------


class Updater:
    def __init__(self, config: dict, machine: Machine | None = None, clock=time.time):
        self.c, self.m, self.clock = config, machine or Machine(config), clock
        self.dir = Path(config["state"])
        self.group = config.get("service_gid", -1)
        # Kept across runs, root's alone: what is installed, what was offered, which approvals were used.
        self.s = read_json(self.dir / "state.json", {})
        self.s.setdefault("installed", {"commit": "", "name": self.m.current(), "at": 0})
        for k, v in (("previous", None), ("offer", None), ("used", {}), ("last", None), ("pending", None), ("parts", {})):
            self.s.setdefault(k, v)

    def save(self, phase: str = "idle", error: str = "") -> None:
        write_file(self.dir / "state.json", json.dumps(self.s).encode())
        offer = self.s["offer"]
        write_file(
            self.dir / "outbox/status.json",
            json.dumps({
                "v": 1, "phase": phase, "at": int(self.clock()), "error": error, "repo": self.c["repo"], "branch": self.c["branch"],
                "installed": self.s["installed"], "previous": self.s["previous"], "offer": offer, "last": self.s["last"],
                "checked_at": self.s.get("checked_at", 0),
            }).encode(),
            0o640, self.group,
        )

    # -- looking

    def _api(self, path: str):
        try:
            return json.loads(self.m.fetch(path))
        except ValueError as e:
            raise Refused("GitHub's answer could not be read") from e

    def check(self) -> None:
        """What is newest, and how it differs from what is here. Downloads it too, so what is approved is what is here."""
        self.save("checking")
        self.m.clear_build()
        head = self._api(f"commits/{self.c['branch']}")
        commit = str(head.get("sha", "")) if isinstance(head, dict) else ""
        if not SHA.fullmatch(commit):
            raise Refused("GitHub did not name a newest version")
        here = self.s["installed"]["commit"]
        self.s["checked_at"] = int(self.clock())
        if commit == here:
            self.s["offer"] = None
            return
        offer = {"commit": commit, "from": here, "ancestry": "unknown", "commits": [], "total": 0, "files": 0}
        if here:
            offer.update(self._changes(here, commit))
        archive = self.m.fetch(f"tarball/{commit}", limit=MAX_ARCHIVE)
        if archive_commit(archive) != commit:
            raise Refused("the download is not the version GitHub named")
        offer["digest"] = hashlib.sha256(archive).hexdigest()
        offer["size"] = len(archive)
        parts = self._parts(archive)
        offer["changed"] = sorted(kind for kind, files in WATCHED.items() if any(parts.get(f) != self.s["parts"].get(f) for f in files))
        offer["updater_changes"] = self._updater_changes(archive)
        offer["min_phone_build"] = self._phone_build(archive)
        offer["checks"] = self._checks(commit)
        for old in (self.dir / "staged").iterdir():
            old.unlink()
        write_file(self.dir / "staged" / f"{commit}.tgz", archive)
        self.s["offer"] = offer

    def _changes(self, here: str, commit: str) -> dict:
        try:
            diff = self._api(f"compare/{here}...{commit}")
        except Refused as e:
            if "404" in str(e):  # what runs here was never published: a version put together on this computer
                return {}
            raise
        how = diff.get("status")
        if how != "ahead":
            # The branch no longer contains what is installed: it was rewound or rewritten.
            raise Refused(
                "the newest version on GitHub does not build on the one installed here. "
                "That is what putting back an old, weaker version looks like, so it is not offered"
            )
        rows = diff.get("commits") or []
        return {
            "ancestry": "newer",
            "total": int(diff.get("total_commits") or len(rows)),
            "files": len(diff.get("files") or []),
            "commits": [
                {
                    "sha": str(r.get("sha", ""))[:40],
                    "title": str((r.get("commit") or {}).get("message", "")).split("\n")[0][:140],
                    "by": str(((r.get("commit") or {}).get("author") or {}).get("name", ""))[:60],
                    "at": str(((r.get("commit") or {}).get("committer") or {}).get("date", ""))[:25],
                }
                for r in reversed(rows[-COMMITS_SHOWN:])
            ],
        }

    def _checks(self, commit: str) -> str:
        try:
            runs = self._api(f"commits/{commit}/check-runs?per_page=100").get("check_runs") or []
        except Refused:
            return "unknown"
        ends = {r.get("conclusion") for r in runs}
        if not runs:
            return "none"
        if ends & {"failure", "timed_out", "cancelled", "action_required", "startup_failure"}:
            return "failed"
        return "running" if None in ends else "passed"

    @staticmethod
    def _parts(archive: bytes) -> dict:
        found = {name: member(archive, name) for names in WATCHED.values() for name in names}
        return {name: hashlib.sha256(data).hexdigest() for name, data in found.items() if data is not None}

    def _updater_changes(self, archive: bytes) -> bool:
        new = member(archive, UPDATER_PATH)
        if new is None:
            raise Refused("that version cannot be updated from the phone again, so it is not offered")
        return new != (self.m.prefix / "updater/updater.py").read_bytes()

    @staticmethod
    def _phone_build(archive: bytes) -> int:
        try:
            n = json.loads(member(archive, "compat.json") or b"{}").get("min_phone_build", 0)
            return n if isinstance(n, int) and 0 <= n < 10**6 else 0
        except (ValueError, AttributeError):
            return 0

    # -- doing

    def apply(self, request: dict) -> None:
        now = int(self.clock())
        used = {k: v for k, v in self.s["used"].items() if v > now}
        approval = check_approval(self.c, request, now=now, used=used)
        # Used from here on, whatever comes of it, also if the power fails next.
        self.s["used"] = {**used, approval["id"]: approval["expires_at"] + MAX_WINDOW_S}
        self.save("installing")
        if approval["from_commit"] != self.s["installed"]["commit"]:
            raise Refused("this computer is no longer on the version the approval was given for")
        if approval["action"] == "rollback":
            return self._back(approval)
        offer = self.s["offer"]
        if not offer or offer["commit"] != approval["to_commit"] or offer["digest"] != approval["digest"]:
            raise Refused("the version approved is not the one waiting here. Check again, and approve what you see")
        archive = (self.dir / "staged" / f"{offer['commit']}.tgz").read_bytes()
        if hashlib.sha256(archive).hexdigest() != approval["digest"]:
            raise Refused("the files waiting here are not the ones approved")
        if self._updater_changes(archive) is not approval["updater_changes"]:
            raise Refused("the approval does not say that the updater itself changes")
        name = offer["commit"][:12]
        if name == self.m.current():
            name += "-again"
        self.m.make(archive, name)
        before = self.s["installed"]
        after = {"commit": offer["commit"], "name": name, "at": now}
        self._go(before, after, "install", self._parts(archive))
        if approval["updater_changes"] and self.s["last"]["ok"]:
            try:
                self.m.replace_updater(member(archive, UPDATER_PATH) or b"")
            except Refused as e:
                self.s["last"]["detail"] = f"Installed, but its new updater did not pass its own check, so the old one stays: {e}"
        self.s["offer"] = None
        (self.dir / "staged" / f"{after['commit']}.tgz").unlink(missing_ok=True)

    def _back(self, approval: dict) -> None:
        before, to = self.s["installed"], self.s["previous"]
        if not to or to["commit"] != approval["to_commit"] or approval["digest"] != "" or approval["updater_changes"]:
            raise Refused("that is not the version this computer had before")
        self._go(before, {**to, "at": int(self.clock())}, "rollback", to.get("parts", {}))

    def _go(self, before: dict, after: dict, action: str, parts: dict) -> None:
        """Change over, and change back by itself if the new one does not answer."""
        self.s["pending"] = {"before": before, "after": after, "action": action, "parts": parts}
        self.save("installing")
        self.m.switch(after["name"])
        self.m.restart()
        self._settle()

    def _settle(self) -> None:
        p = self.s["pending"]
        before, after, action = p["before"], p["after"], p["action"]
        ok = self.m.current() == after["name"] and self.m.healthy()
        if ok:
            self.s["installed"] = after
            # Only one step back: the version before, and only after going forward.
            self.s["previous"] = {**before, "parts": self.s["parts"]} if action == "install" else None
            self.s["parts"] = p["parts"]
            if action == "rollback":
                self.s["offer"] = None
        elif self.m.current() != before["name"]:
            self.m.switch(before["name"])
            self.m.restart()
            self.m.healthy()
        self.s["pending"] = None
        self.s["last"] = {
            "action": action, "ok": ok, "from": before["commit"], "to": after["commit"], "at": int(self.clock()),
            "detail": "" if ok else "The new version did not answer, so the one before it is running again.",
        }
        self.m.keep({n["name"] for n in (self.s["installed"], self.s["previous"]) if n} | {self.m.current()})

    def recover(self) -> None:
        """A run that was cut off (a power cut) half way through changing over."""
        if p := self.s["pending"]:
            if self.m.current() == p["after"]["name"]:
                self.m.restart()  # it may still be the old one that is running
            self._settle()
        # Started with nothing to do, it repeats what the last run told the phone.
        said = read_json(self.dir / "outbox/status.json", {})
        self.save("idle", said.get("error", "") if said.get("phase") == "idle" else "")

    def handle(self, request: dict) -> None:
        kind = request.get("kind")
        error = ""
        try:
            if kind == "check":
                self.check()
            elif kind == "apply":
                self.apply(request)
            else:
                raise Refused("that is not something the updater does")
        except (Refused, OSError, KeyError, subprocess.SubprocessError) as e:
            error = str(e) if isinstance(e, Refused) else f"it could not be done ({type(e).__name__})"
            print(f"{kind}: {error}: {e!r}", file=sys.stderr, flush=True)
            if kind == "check":
                self.s["offer"] = None
            elif kind == "apply":
                self.s["last"] = {"action": "refused", "ok": False, "from": self.s["installed"]["commit"], "to": "", "at": int(self.clock()), "detail": error}
        self.save("idle", error)


def take_requests(inbox: Path) -> list[dict]:
    """What the broker left, oldest first, removed as it is read. The folder is another account's: trust no name or link in it."""
    out = []
    folder = os.open(inbox, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in sorted(os.listdir(folder))[:50]:
            try:
                st = os.stat(name, dir_fd=folder, follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_REQUEST:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
                    with os.fdopen(fd, "rb") as f:
                        found = json.loads(f.read(MAX_REQUEST))
                    if isinstance(found, dict):
                        out.append(found)
            except (OSError, ValueError, RecursionError):
                pass
            try:
                (os.rmdir if stat.S_ISDIR(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode) else os.unlink)(name, dir_fd=folder)
            except OSError:
                pass
    finally:
        os.close(folder)
    return out


def run() -> int:
    config = load_config()
    state = Path(config["state"])
    lock = os.open(state / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0  # another is at work, and looks again before it ends
    updater = Updater(config)
    updater.recover()
    while requests := take_requests(state / "inbox"):
        checked = False
        for request in requests:
            if request.get("kind") == "check":
                if checked:
                    continue
                checked = True
            updater.handle(request)
            if (Path(config["prefix"]) / "updater/updater.py").read_bytes() != Path(__file__).read_bytes():
                return 0  # replaced by the update just made: the next request starts the new one
    return 0


# -- setting it up (the installer, as root) -------------------------------------------


def enroll(argv: list[str]) -> int:
    """Write the settings. Reads the broker's list of phones on stdin; keeps the one whose code was typed by the person.

    The list comes from the broker's account. What makes it trustworthy is the
    code: it is shown by the phone, on its own screen, and typed here.
    """
    import argparse

    p = argparse.ArgumentParser(prog="updater.py enroll")
    p.add_argument("--code", default="", help="the code the phone shows; without it, keep the phone enrolled before")
    p.add_argument("--set", action="append", default=[], metavar="NAME=VALUE")
    p.add_argument("--commit", default="")
    args = p.parse_args(argv)
    read = json.loads(sys.stdin.read())
    given = {**read["broker"], "parts": read["parts"]}
    old = load_config() if CONFIG.exists() else {}
    config = {"v": 1, "repo": "TOOPRICEYY/agent-auth", "branch": "main", **{k: old[k] for k in ("repo", "branch", "api", "env", "health_limit_s") if k in old}}
    for pair in args.set:
        k, _, v = pair.partition("=")
        config[k] = int(v) if k in ("port", "relay_port") else v
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", config["repo"]) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", config["branch"]):
        raise SystemExit("That is not a repository and branch.")
    broker_id = given["broker_id"]
    if args.code:
        want = re.sub(r"[^A-Z2-7]", "", args.code.upper())
        found = [d for d in given["phones"] if key_code(d["public_key"]).replace("-", "") == want]
        if len(want) != 16 or not found:
            raise SystemExit(
                "No phone paired with this computer has that code. In the app: the computer, then Updates. "
                "The phone has to be paired first."
            )
        d = found[0]
        config["approvers"] = [{"device_id": str(d["device_id"]), "name": str(d["name"])[:80], "public_key": d["public_key"]}]
    elif old.get("approvers") and old.get("broker_id") == broker_id:
        config["approvers"] = old["approvers"]
    else:
        raise SystemExit("Say which phone may update this computer: --updates-from CODE")
    config["broker_id"] = broker_id
    config["service_gid"] = pwd.getpwnam(config["service_user"]).pw_gid
    CONFIG.parent.mkdir(exist_ok=True)
    write_file(CONFIG, json.dumps(config, indent=2).encode(), 0o644)
    # What is installed now: by hand, so whatever an earlier update remembered no longer holds.
    state = Path(config["state"])
    prefix = Path(config["prefix"])
    kept = read_json(state / "state.json", {})
    src = given.get("parts") or {}
    write_file(state / "state.json", json.dumps({
        "installed": {"commit": args.commit if SHA.fullmatch(args.commit) else "", "name": Machine(config).current(), "at": int(time.time())},
        "used": kept.get("used", {}), "parts": {k: v for k, v in src.items() if isinstance(v, str) and DIGEST.fullmatch(v)},
    }).encode())
    assert (prefix / "updater/updater.py").exists()
    Updater(config).save()
    print(f"    this computer updates only when {config['approvers'][0]['name']} approves it")
    return 0


# A P-256 key made for this test, a message and its signature.
SELFTEST = ("BE0iiIdY2rUGtwamFMNTajKGKR7wTi-0lGoBO-yed8ndBPO5YkExFPBARDyseZ6b6XbuoC457lUQ6cPjWIPnekM", "HvlY4T5Pcvow212ivqOhu2tJ6Jpph8BBkMkp0FnMqwiRX2APVYyZUjCFC82iTJKTKOmlavfeffKfHGB5vx3F8g")


def selftest() -> int:
    key, sig = SELFTEST
    message = canonical({"kind": "selftest", "text": "é", "n": 1, "yes": True})
    ok = verify(key, message, sig) and not verify(key, message + b" ", sig)
    print("ok" if ok else "signature checks do not work here")
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    command = argv[0] if argv else ""
    if command == "selftest":
        return selftest()
    if command == "place-extension":  # the installer: prefix, version name
        place_extension(Path(argv[1]) / "venv", Path(argv[1]), argv[2])
        return 0
    if command == "parts":  # the installer: the watched files of the checkout it installs from
        found = {n: Path(argv[1], n) for names in WATCHED.values() for n in names}
        print(json.dumps({n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in found.items() if p.is_file()}))
        return 0
    if command in ("run", "enroll"):
        if os.geteuid() != 0:
            print("This runs as root, started by the system.", file=sys.stderr)
            return 1
        return run() if command == "run" else enroll(argv[1:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""The updater: the one part of agent-auth that runs as root, and only when your phone says so.

It installs a new version of agent-auth when, and only when, both hold:

  1. The version is the newest commit on one branch of one repository, both
     written in a file only root can change (/etc/agent-auth/update.json).
  2. A phone named in that same file signed an approval for exactly those
     bytes: computer, old commit, new commit, SHA-256 of the archive.

A phone gets into that file in one of two ways, neither of which takes the
broker's word: it scanned a code this program made and showed at the computer
(`pair`), or a phone already in the file signed for it after scanning it.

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
starts), `pair` (what `agent-auth pair` calls, with sudo), `build` and `enroll`
(what the installer calls), `selftest`.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import http.client
import io
import json
import os
import pwd
import re
import secrets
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
MAX_PHONES = 20
MAX_REMOVED = 1000
PAIRING_S = 330  # a little more than the broker waits (pairing.PAIRING_TTL_S)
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


# -- which phones ------------------------------------------------------------------

ENDORSEMENT = {
    "v": int, "kind": str, "device_id": str, "name": str, "public_key": str, "enc_public_key": str, "device_kind": str,
    "machine_id": str, "endorser_id": str, "endorsed_at": int,
}


def usable_key(public_key: str) -> bool:
    try:
        return len(raw := b64u(public_key)) == 65 and raw[0] == 4
    except (ValueError, Refused):
        return False


def vouched_for(config: dict, given: object, now: int) -> dict:
    """The phone a phone of this list signed for: its owner scanned the new one's code from its screen, and used Face ID.

    That is the signature which also makes the new phone an approver of sign-ins
    (`endorsement` in src/agent_auth/approvals/devices.py). The broker hands it over and cannot make one.
    """
    e, sig = (given.get("endorsement"), given.get("sig")) if isinstance(given, dict) else (None, None)
    if not isinstance(e, dict) or not isinstance(sig, str) or set(e) != set(ENDORSEMENT) or any(type(e[k]) is not t for k, t in ENDORSEMENT.items()):
        raise Refused("that is not a phone another phone signed for")
    if e["v"] != 1 or e["kind"] != "approver_endorsement" or e["device_kind"] != "phone" or not usable_key(e["public_key"]) or not 1 <= len(e["device_id"]) <= 64:
        raise Refused("only a phone can be signed for here")
    signer = next((a for a in config["approvers"] if a["device_id"] == e["endorser_id"]), None)
    if signer is None or e["endorser_id"] == e["device_id"]:
        raise Refused("the phone that signed may not update this computer itself")
    if not verify(signer["public_key"], canonical(e), sig):
        raise Refused("the signature is not that phone's")
    removed = config.get("removed", [])
    if e["endorsed_at"] > now + MAX_SKEW_S:
        raise Refused("it was signed later than now")  # or it would outlast a removal
    if len(removed) >= MAX_REMOVED:
        raise Refused("too many phones were removed to tell whether this one was. Pair it at the computer")
    if any(r["public_key"] == e["public_key"] and e["endorsed_at"] <= r["at"] for r in removed):
        raise Refused("that phone was removed after it was signed for")
    return {"device_id": e["device_id"], "name": printable(e["name"]), "public_key": e["public_key"]}


def with_phone(config: dict, phone: dict) -> dict:
    others = [a for a in config["approvers"] if a["device_id"] != phone["device_id"]]
    if len(others) >= MAX_PHONES:
        raise Refused(f"{MAX_PHONES} phones may update this computer already")
    return {**config, "approvers": [*others, phone], "removed": [r for r in config.get("removed", []) if r["public_key"] != phone["public_key"]]}


def without_key(config: dict, public_key: str, now: int, most: int = MAX_REMOVED) -> dict:
    """That phone is off the list, and what was signed for it until now does not bring it back, whether it was on the list or not.

    This needs no signature: the broker could as well not pass on what that phone says. None is ever
    forgotten to make room, or the broker could have an old one forgotten (`vouched_for` stops when it is full).
    """
    removed = [r for r in config.get("removed", []) if r["public_key"] != public_key]
    if len(removed) < most:
        removed.append({"public_key": public_key, "at": now})
    return {**config, "approvers": [a for a in config["approvers"] if a["public_key"] != public_key], "removed": removed}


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
                limit_s: float = 60, limit_out: int = MAX_JSON, extra: dict | None = None, into=None) -> bytes:
        """Run a program as another account, with nothing of root's: no groups, no environment, no open files.

        What it prints is returned, or left in the file `into`."""
        who = pwd.getpwnam(user)
        env = {"PATH": CLEAN_PATH, "HOME": home, "TMPDIR": home if home != "/" else "/tmp", "LANG": "C.UTF-8", **(extra or {})}
        with contextlib.nullcontext(into) if into else tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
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
            return b"" if into else out.read()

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

    def write_config(self, config: dict) -> None:
        write_file(CONFIG, json.dumps(config, indent=2).encode(), 0o644)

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

    def stay_awake(self) -> None:
        """A Mac must not fall asleep half way. Ends by itself when this program does."""
        if MAC:
            subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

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
        # Root's folder, which only the build account may enter: no other account can change what is built, or swap it
        # for a link, while root works with it. The addresses inside have to be the final ones, so it is built in place.
        target.mkdir(mode=0o700)
        os.chown(target, -1, who.pw_gid)
        os.chmod(target, 0o710)
        venv = target / "venv"
        try:
            venv.mkdir(mode=0o700)
            os.chown(venv, who.pw_uid, who.pw_gid)
            src, py = self.build / "src", str(venv / "bin/python")
            pip = [py, "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-cache-dir", "--no-input"]
            deadline = time.monotonic() + BUILD_LIMIT_S
            for args in (
                [self.c["python"], "-I", "-m", "venv", "--copies", str(venv)],
                [*pip, "--require-hashes", "-r", str(src / "requirements.lock"), "-r", str(src / "requirements-build.lock")],
                [*pip, "--no-deps", "--no-build-isolation", str(src), str(src / "services/relay")],
                # Does it start at all? Asked now, while the old version still runs.
                [py, "-I", "-c", "import agent_auth.cli, agent_auth.daemon, agent_auth_relay.app"],
            ):
                self.as_builder(args, limit_s=max(1, deadline - time.monotonic()))
            try:
                self.as_builder([py, "-I", "-m", "compileall", "-q", str(venv)], limit_s=max(1, deadline - time.monotonic()))
            except Refused:
                pass  # some package ships a file that does not compile; the installer does not mind either
            # It comes back as data, and root writes the files. So nothing the build account did to its own ones (owner,
            # permissions, access control lists, a file it still holds open) is true of those that will run.
            with tempfile.TemporaryFile(dir=self.state / "staged") as packed:
                self.as_builder([self.c["python"], "-I", "-c", PACK, str(venv)], limit_s=300, limit_out=MAX_UNPACKED, into=packed)
                self.stop_builder()
                discard(venv)
                packed.seek(0)
                unpack(packed, venv)
            os.chown(target, -1, os.getgid())
            os.chmod(target, 0o755)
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

    def switch(self, name: str, *, back: bool = False) -> None:
        """Make a built version the one that runs: one link replaced, so there is no moment without one.

        Going `back`, that link is all that has to work: a full disk must not
        keep a version that does not run in place for the extension's sake.
        """
        venv = self.prefix / "versions" / name / "venv"
        if not (venv / "bin/agent-auth").exists():
            raise Refused("that version is not on this computer any more")
        if not back:
            place_extension(venv, self.prefix, name)
        link = self.prefix / ".venv-new"
        link.unlink(missing_ok=True)
        link.symlink_to(Path("versions") / name / "venv")
        os.replace(link, self.prefix / "venv")
        if back:
            self.mend_extension()

    def mend_extension(self) -> None:
        """The extension's folder is there and belongs to the version that runs, also after a run that was cut off."""
        name = self.current()
        try:
            manifest = read_json(self.prefix / "chrome-extension/manifest.json", {})
            if name and not str(manifest.get("version_name", "")).endswith(f"({name})"):
                place_extension(self.prefix / "versions" / name / "venv", self.prefix, name)
        except Exception as e:  # noqa: BLE001 - never a reason not to go on
            print(f"the extension's folder: {e!r}", file=sys.stderr, flush=True)

    def keep(self, names: set[str]) -> None:
        for d in (self.prefix / "versions").iterdir():
            if d.name not in names:
                discard(d)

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
        # The broker first: the new relay must hear only from the new broker, or `reached` would be true of the old one.
        self._stop(self.c["service_user"], f"{here}/.* serve( --wait)?$")
        if self.c.get("relay_user"):
            if MAC:
                subprocess.run(["/bin/launchctl", "kickstart", "-k", f"system/{RELAY_LABEL}"], capture_output=True)
            elif Path("/run/systemd/system").is_dir():
                subprocess.run(["/usr/bin/systemctl", "restart", "agent-auth-relay.service"], capture_output=True)
        if MAC:
            subprocess.run(["/bin/launchctl", "kickstart", f"system/{BROKER_LABEL}"], capture_output=True)
        else:
            # There is no boot service for it on Linux; the phone would hear nothing until an agent started one.
            who = pwd.getpwnam(self.c["service_user"])
            subprocess.Popen(
                [str(self.prefix / "bin/agent-auth"), "serve"], cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": CLEAN_PATH, "HOME": who.pw_dir}, user=who.pw_uid, group=who.pw_gid, extra_groups=[], start_new_session=True,
            )

    def has_relay(self) -> bool:
        return bool(self.c.get("relay_user")) and (MAC or Path("/run/systemd/system").is_dir())

    def reached(self) -> bool:
        """The broker takes its phones' calls from the relay of this computer: the way every update is asked for."""
        said = answer(self.c["relay_port"], "/healthz") if self.has_relay() else None
        return bool(said) and said.get("broker") is True

    def healthy(self, reached: bool = False) -> bool:
        """Broker and relay answer, and still do a few seconds later. With `reached`, the broker also takes calls from
        the relay again: without that no phone could ask for anything here any more. (Where another computer's broker
        uses this relay too, it is not told apart.) Not by the clock on the wall, which can be set right meanwhile."""
        end, since = time.monotonic() + self.c.get("health_limit_s", HEALTH_LIMIT_S), 0.0
        while time.monotonic() < end:
            if (
                answer(self.c["port"], "/health") is not None
                and (not self.has_relay() or answer(self.c["relay_port"], "/healthz") is not None)
                and (not reached or self.reached())
            ):
                since = since or time.monotonic()
                if time.monotonic() - since >= 6:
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


def answer(port: int, path: str) -> dict | None:
    """What a service on this computer says; {} if it is up and asks who is calling, None if it is not well."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}{path}", timeout=3) as r:
            said = json.loads(r.read(MAX_REQUEST))
            return said if isinstance(said, dict) else {}
    except urllib.error.HTTPError as e:
        return {} if e.code == 401 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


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


# Run as the build account, in the Python the settings name: its tree as a tar on stdout.
PACK = "import sys, tarfile; t = tarfile.open(fileobj=sys.stdout.buffer, mode='w|'); t.add(sys.argv[1], '.'); t.close()"


def unpack(packed, root: Path) -> None:
    """Write out a tree another account packed, as our own plain files. Refuse what could reach out of it.

    `root` is new, in a folder no other account can write to. Every folder in
    it is one made here, so no path leads through a link.
    """
    os.mkdir(root, 0o755)
    top, folders, links, size = os.path.realpath(root), {""}, [], 0
    try:
        with tarfile.open(fileobj=packed, mode="r|") as tar:
            for m in tar:
                name = os.path.normpath(m.name)
                name = "" if name == "." else name
                parent, _, last = name.rpartition("/")
                if name.startswith("/") or ".." in name.split("/") or (name and parent not in folders):
                    raise Refused(f"the build left a path that leads elsewhere: {m.name[:200]}")
                size += m.size
                if size > MAX_UNPACKED:
                    raise Refused("what was built is larger than it should be")
                path = os.path.join(top, name)
                if m.isdir():
                    if name:
                        os.mkdir(path, 0o755)
                        folders.add(name)
                elif m.isreg():
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        shutil.copyfileobj(tar.extractfile(m), f)
                        os.fchmod(f.fileno(), 0o755 if m.mode & 0o100 else 0o644)
                    os.utime(path, (m.mtime, m.mtime))  # Python compares it with what its compiled files say
                elif m.issym():
                    os.symlink(m.linkname, path)
                    links.append(path)
                elif m.islnk():
                    raise Refused(f"the build left a file with a second name: {name[:200]}")
                else:
                    raise Refused(f"the build left something that is not a file: {name[:200]}")
    except (tarfile.TarError, OSError, EOFError, ValueError) as e:
        raise Refused(f"what was built could not be taken over ({type(e).__name__})") from e
    for path in links:
        if os.path.commonpath([os.path.realpath(path), top]) != top:
            raise Refused(f"the build left a link out of its folder: {os.path.relpath(path, top)}")


def place_extension(venv: Path, prefix: Path, name: str) -> None:
    """The Chrome extension's files, in a folder that stays where it is: Chrome remembers the folder it loaded.

    Its version name says which version these files are. The extension compares
    that with what it is running and reloads itself when they differ.
    """
    found = sorted(venv.glob("lib/python3*/site-packages/agent_auth/chrome_extension"))
    if not found:
        raise Refused("the new version has no Chrome extension in it")
    if any(p.is_symlink() for p in found[0].rglob("*")):  # one to its own folder would be copied without end
        raise Refused("the new version's Chrome extension has links in it")
    place, new, old = prefix / "chrome-extension", prefix / ".chrome-extension-new", prefix / ".chrome-extension-old"
    shutil.rmtree(new, ignore_errors=True)
    shutil.copytree(found[0], new, ignore=shutil.ignore_patterns("__pycache__"))
    manifest = json.loads((new / "manifest.json").read_text())
    manifest["version_name"] = f"{manifest['version']} ({name})"
    (new / "manifest.json").write_text(json.dumps(manifest, indent=2))
    shutil.rmtree(old, ignore_errors=True)
    if place.exists():
        os.rename(place, old)
    os.sync()  # all of its files before its name: nobody looks inside them again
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
        for k, v in (("previous", None), ("offer", None), ("used", {}), ("last", None), ("pending", None), ("finish", None), ("phase", "idle"), ("parts", {})):
            self.s.setdefault(k, v)

    def save(self, phase: str = "idle", error: str = "") -> None:
        self.s["phase"] = phase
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
            self.s["installed"]["published"] = True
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
            if "404" not in str(e):
                raise
            if self.s["installed"].get("published"):
                raise Refused(
                    "GitHub no longer knows the version installed here, which came from there. The repository was replaced "
                    "or its history was removed, so nobody can tell whether this is newer, and it is not offered"
                ) from e
            return {}  # it was never published: a version put together on this computer
        how = diff.get("status")
        if how != "ahead":
            # The branch no longer contains what is installed: it was rewound or rewritten.
            raise Refused(
                "the newest version on GitHub does not build on the one installed here. "
                "That is what putting back an old, weaker version looks like, so it is not offered"
            )
        self.s["installed"]["published"] = True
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
        after = {"commit": offer["commit"], "name": name, "at": now, "published": True}
        self._go(before, after, "install", self._parts(archive), approval["digest"] if approval["updater_changes"] else "")

    def _back(self, approval: dict) -> None:
        before, to = self.s["installed"], self.s["previous"]
        if not to or to["commit"] != approval["to_commit"] or approval["digest"] != "" or approval["updater_changes"]:
            raise Refused("that is not the version this computer had before")
        self._go(before, {**to, "at": int(self.clock())}, "rollback", to.get("parts", {}))

    def _go(self, before: dict, after: dict, action: str, parts: dict, updater: str = "") -> None:
        """Change over, and change back by itself if the new one does not answer.

        `updater`: the digest of the archive that a new updater comes from, if one was approved."""
        self.s["pending"] = {"before": before, "after": after, "action": action, "parts": parts, "reached": self.m.reached(), "updater": updater}
        os.sync()  # the new files before the word that they are to be used
        self.save("installing")
        try:
            self.m.switch(after["name"])
            self.m.restart()
        except Exception as e:  # noqa: BLE001 - whatever it was, what matters now is that one of the two runs
            print(f"changing over: {e!r}", file=sys.stderr, flush=True)
        self._settle()

    def _settle(self) -> None:
        p = self.s["pending"]
        before, after, action = p["before"], p["after"], p["action"]
        ok = self.m.current() == after["name"] and self.m.healthy(p.get("reached", False))
        detail = ""
        if ok:
            self._now_runs(p)
        elif self.m.current() == before["name"]:
            detail = "It could not be put in place, so nothing changed."
            self.m.mend_extension()
        else:
            detail = "The new version did not answer, so the one before it is running again."
            try:
                self.m.switch(before["name"], back=True)
                self.m.restart()
                self.m.healthy()
            except Exception as e:  # noqa: BLE001
                print(f"going back: {e!r}", file=sys.stderr, flush=True)
                if self.m.current() != before["name"]:
                    self._now_runs(p)
                    detail = "It did not answer as it should, and going back did not work either. It is still in place."
        if action == "install":
            self.s["offer"] = None
        self.s["pending"] = None
        self.s["finish"] = {"commit": after["commit"], "updater": p.get("updater", "") if ok else ""}
        self.s["last"] = {"action": action, "ok": ok, "from": before["commit"], "to": after["commit"], "at": int(self.clock()), "detail": detail}
        # Written down first: what is deleted next must not be what this still says is there.
        self.save("installing")
        self._finish()

    def _finish(self) -> None:
        """What is left once it is settled which version runs. Not "idle" before that: the phone stops looking then."""
        self._tidy()
        done = self.s["finish"]
        staged = self.dir / "staged" / f"{done['commit']}.tgz"
        if done["updater"]:
            try:
                archive = staged.read_bytes()
                if hashlib.sha256(archive).hexdigest() != done["updater"]:
                    raise Refused("the files waiting here are not the ones approved")
                self.m.replace_updater(member(archive, UPDATER_PATH) or b"")
            except Exception as e:  # noqa: BLE001 - the version itself is in and runs
                self.s["last"]["detail"] = f"Installed, but its new updater did not pass its own check, so the old one stays: {e}"
        self.s["finish"] = None
        self.save("idle")
        if self.s["last"]["action"] == "install":
            staged.unlink(missing_ok=True)

    def _now_runs(self, p: dict) -> None:
        self.s["installed"] = p["after"]
        # Only one step back: the version before, and only after going forward.
        self.s["previous"] = {**p["before"], "parts": self.s["parts"]} if p["action"] == "install" else None
        self.s["parts"] = p["parts"]
        if p["action"] == "rollback":
            self.s["offer"] = None

    def _tidy(self) -> None:
        names = {n["name"] for n in (self.s["installed"], self.s["previous"]) if n} | {self.m.current()}
        try:
            self.m.keep(names)
        except OSError as e:
            print(f"old versions: {e!r}", file=sys.stderr, flush=True)

    def recover(self) -> None:
        """At every start: finish or undo what an earlier run was cut off in (a power cut, a crash), so that the next
        request finds this ready. It never fails, or no phone could ask for anything again."""
        phase, error = self.s["phase"], ""
        if phase == "idle":
            error = read_json(self.dir / "outbox/status.json", {}).get("error", "")
        else:
            # Can anything be written? If not, end here: the system tries again soon, and must not stop the broker each time.
            self.save("installing" if self.s["pending"] or self.s["finish"] else phase)
        try:
            if self.s["pending"]:
                try:
                    self.m.restart()  # what runs may still be the other one
                except Exception as e:  # noqa: BLE001 - whether it runs is looked at next
                    print(f"starting again: {e!r}", file=sys.stderr, flush=True)
                self._settle()
            elif self.s["finish"]:
                self._finish()
            elif phase == "installing":
                self.m.clear_build()  # what was building may still be at it
                error = "it was interrupted before anything changed. Approve it again"
                self.s["last"] = {"action": "refused", "ok": False, "from": self.s["installed"]["commit"], "to": "", "at": int(self.clock()), "detail": error}
                self._tidy()
            self.m.mend_extension()
        except Exception as e:  # noqa: BLE001
            print(f"recovering: {e!r}", file=sys.stderr, flush=True)
            self.s["pending"] = self.s["finish"] = None
            error = f"an interrupted update could not be tidied up ({type(e).__name__})"
        # Started with nothing to do, it repeats what the last run told the phone.
        self.save("idle", error)

    def phones(self, request: dict) -> None:
        """Phones another phone signed for, and phones that were removed. In this order: one may have signed before it was."""
        new = self.c
        add, gone = (v if isinstance(v := request.get(k), list) else [] for k in ("add", "gone"))
        for given in add[:MAX_PHONES]:
            try:
                new = with_phone(new, vouched_for(new, given, int(self.clock())))
            except Refused as e:
                print(f"phones: {e}", file=sys.stderr, flush=True)
        for key in gone[:MAX_PHONES]:
            with contextlib.suppress(Refused):
                if usable_key(key):
                    new = without_key(new, key, int(self.clock()))
        if new != self.c:
            self.m.write_config(new)
            self.c = self.m.c = new

    def handle(self, request: dict) -> None:
        kind = request.get("kind")
        if kind == "phones":
            try:
                self.phones(request)
            except Exception as e:  # noqa: BLE001 - as below; what the phone was last told about updates stays
                print(f"phones: {e!r}", file=sys.stderr, flush=True)
            return
        error = ""
        try:
            if kind == "check":
                self.check()
            elif kind == "apply":
                self.save("installing")  # at once, or the phone takes the empty inbox for the end of it
                self.m.stay_awake()
                self.apply(request)
            else:
                raise Refused("that is not something the updater does")
        except Exception as e:  # noqa: BLE001 - it must be there for the next request, whatever was in this one
            if self.s["pending"] or self.s["finish"]:
                raise  # in the middle of changing over: the system starts this again, and `recover` finds out how it stands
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
                # Whatever it is has to go: while something is in there the system starts this again and again.
                (shutil.rmtree if stat.S_ISDIR(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode) else os.unlink)(name, dir_fd=folder)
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
    config = load_config()  # as it is now that nobody else changes it
    me = Path(__file__).read_bytes()
    updater = Updater(config)
    updater.recover()
    # Replaced by an update (one cut off before, or one made just now): the next request starts the new one.
    replaced = lambda: (Path(config["prefix"]) / "updater/updater.py").read_bytes() != me  # noqa: E731
    while not replaced() and (requests := take_requests(state / "inbox")):
        checked = False
        for request in requests:
            if request.get("kind") == "check":
                if checked:
                    continue
                checked = True
            updater.handle(request)
            if replaced():
                return 0
    return 0


# -- pairing (a person at the computer, with sudo) ---------------------------------------

DRAW = "import io,sys,qrcode;q=qrcode.QRCode(border=1);q.add_data(sys.stdin.read());o=io.StringIO();q.print_ascii(out=o,invert=True);sys.stdout.buffer.write(o.getvalue().encode())"
OFFER = ("v", "relay", "mailbox", "device_token", "broker_id", "broker_pub", "broker_machine")
SCANNED = ("device_id", "name", "public_key", "enc_public_key", "kind", "machine_id")


@contextlib.contextmanager
def alone(config: dict, wait: bool = True):
    """While nothing else of the updater is at work."""
    fd = os.open(Path(config["state"]) / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError:
            raise Refused("an update is under way here. Try again in a few minutes") from None
        yield
    finally:
        os.close(fd)


def own_offer(link: str, secret: str, broker_id: str) -> str:
    """The broker's pairing code with a secret the broker does not know."""
    start = "agentauth://pair#"
    try:
        body = json.loads(b64u(link[len(start):])) if link.startswith(start) else None
        body = {k: body[k] for k in OFFER}
    except (ValueError, KeyError, TypeError):
        raise Refused("the broker gave no pairing code that can be used") from None
    if body["broker_id"] != broker_id:
        raise Refused("the broker has another identity than when agent-auth was installed. Run the installer again first")
    text = json.dumps({**body, "secret": secret}, separators=(",", ":")).encode()
    return start + base64.urlsafe_b64encode(text).decode().rstrip("=")


def scanned(secret: str, given: object) -> dict | None:
    """The device that scanned the code with this secret in it, or None. The same proof as in src/agent_auth/pairing.py."""
    if not isinstance(given, dict) or not isinstance(given.get("proof"), str):
        return None
    device = {"kind": "phone", "machine_id": "", **{k: given[k] for k in SCANNED if k in given}}
    if set(device) != set(SCANNED) or not all(isinstance(v, str) for v in device.values()):
        return None
    try:
        want = hmac.new(b64u(secret), canonical(device), hashlib.sha256).digest()
        return device if hmac.compare_digest(want, b64u(given["proof"])) else None
    except (ValueError, Refused):
        return None


def pair() -> int:
    """Pair a phone, and let it approve updates in the same scan.

    The broker does the pairing. Only the secret in the code on the screen is
    made here, and the broker gets it after a device has answered. From then on
    the broker could answer for a phone of its own, so no other answer counts.
    """

    def too_late(*_) -> None:
        raise Refused("it took too long")

    config = load_config()
    signal.signal(signal.SIGALRM, too_late)
    signal.setitimer(signal.ITIMER_REAL, PAIRING_S, 1)  # and again, should it land where a Refused is dealt with
    machine, who = Machine(config), pwd.getpwnam(config["service_user"])
    secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    broker = subprocess.Popen(
        [str(machine.prefix / "bin/agent-auth"), "pair", "--witness"], cwd="/", env={"PATH": CLEAN_PATH, "HOME": who.pw_dir, "LANG": "C.UTF-8"},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        user=who.pw_uid, group=who.pw_gid, extra_groups=[], start_new_session=True, umask=0o077,
    )
    phone = None
    answered = False
    try:
        while line := broker.stdout.readline(MAX_REQUEST):
            if not line.endswith(b"\n"):
                raise Refused("the broker said more than it should")
            word, _, rest = line.decode("utf-8", "replace").rstrip("\n").partition(" ")
            if word == "@offer":
                link = own_offer(rest, secret, config["broker_id"])
                with alone(config, wait=False):
                    # Drawn by an account that is neither the broker's nor the agent's.
                    machine.clear_build()
                    code = machine.as_builder([str(machine.prefix / "venv/bin/python"), "-I", "-c", DRAW], stdin=link.encode()).decode("utf-8", "replace")
                print("Scan this with the agent-auth app (Pair a computer). The phone can then approve sign-ins and updates here.\n")
                print("".join(c for c in code if c in " \u00a0\u2580\u2584\u2588\n"))
                print(f"{link}\n\nWaiting for the phone...", flush=True)  # the link is for a Mac, which has no camera to scan with
            elif word == "@device":
                try:
                    device = None if answered else scanned(secret, json.loads(rest))
                except (ValueError, RecursionError):
                    device = None
                if device:
                    answered = True
                    if device["kind"] == "phone" and usable_key(device["public_key"]) and 1 <= len(device["device_id"]) <= 64:
                        phone = {"device_id": device["device_id"], "name": printable(device["name"]), "public_key": device["public_key"]}
                broker.stdin.write((secret if device else "").encode() + b"\n")
                broker.stdin.flush()
            else:
                said = printable(line.decode("utf-8", "replace").rstrip("\n"), 400)
                print("broker: " + "".join(c for c in said if not "\u2580" <= c <= "\u259f"), flush=True)
        result = broker.wait(10)
        signal.alarm(0)
        if phone and result == 0:
            with alone(config):
                machine.write_config(with_phone(load_config(), phone))
            print(f"{phone['name']} (code {key_code(phone['public_key'])}) may approve updates of this computer, each with Face ID.")
    except (Refused, OSError, subprocess.TimeoutExpired) as e:
        print(f"Not paired: {e}.", file=sys.stderr)
        result = 1
    except KeyboardInterrupt:
        result = 130
    finally:
        signal.alarm(0)
        if broker.poll() is None:
            os.killpg(broker.pid, signal.SIGKILL)
    return result


# -- setting it up (the installer, as root) -------------------------------------------


def build(prefix: str, name: str, python: str, build_user: str, scratch: str) -> int:
    """The installer's checkout, packed on stdin, made into a version the way an update is. Prints its watched files' hashes."""
    archive = sys.stdin.buffer.read(MAX_ARCHIVE + 1)
    env = {k: v for k, v in os.environ.items() if k != "PATH"}  # how to reach the package index; the installer passes nothing else
    try:
        if len(archive) > MAX_ARCHIVE:
            raise Refused("the checkout is larger than it should be")
        parts = Updater._parts(archive)  # noqa: SLF001
        Machine({"prefix": prefix, "state": scratch, "python": python, "build_user": build_user, "env": env}).make(archive, name)
    except Refused as e:
        print(f"The build failed: {printable(str(e), 500)}", file=sys.stderr)
        return 1
    print(json.dumps(parts))
    return 0


def printable(text: str, limit: int = 80) -> str:
    """What another account said (a phone's name, a build's error), for root's terminal: nothing in it moves the cursor or starts a line."""
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def enroll(argv: list[str]) -> int:
    """Write the settings, with the phones that were allowed before.

    With --code, instead of those the phone whose code was typed by the person.
    The broker's list of phones comes on stdin, from the broker's account. What
    makes one of them trustworthy is the code: it is shown by the phone, on its
    own screen, and typed here. The rest of that list is not believed.
    Returns 3 when the settings are written but that code was nobody's.
    """
    import argparse

    p = argparse.ArgumentParser(prog="updater.py enroll")
    p.add_argument("--code", default="", help="the code the phone shows; without it, keep the phones allowed before")
    p.add_argument("--set", action="append", default=[], metavar="NAME=VALUE")
    p.add_argument("--commit", default="")
    p.add_argument("--parts", default="{}", help="what `build` printed")
    args = p.parse_args(argv)
    try:
        given = json.loads(sys.stdin.read())
    except ValueError:
        raise SystemExit("The broker did not say which phones it knows.") from None
    old = load_config() if CONFIG.exists() else {}
    config = {"v": 1, "repo": "TOOPRICEYY/agent-auth", "branch": "main", **{k: old[k] for k in ("repo", "branch", "api", "env", "health_limit_s") if k in old}}
    for pair in args.set:
        k, _, v = pair.partition("=")
        config[k] = int(v) if k in ("port", "relay_port") else v
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", config["repo"]) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", config["branch"]):
        raise SystemExit("That is not a repository and branch.")
    broker_id = given["broker_id"]
    kept_phone = old.get("approvers") if old.get("broker_id") == broker_id else None
    trouble = ""
    if args.code:
        want = re.sub(r"[^A-Z2-7]", "", args.code.upper())
        found = [d for d in given["phones"] if key_code(d["public_key"]).replace("-", "") == want]
        if len(want) != 16 or not found:
            trouble = (
                "No phone paired with this computer has that code. In the app: the computer, then Updates. "
                "The phone has to be paired first."
            )
            config["approvers"] = kept_phone or []  # and all the rest is written below: the code here did change
        else:
            d = found[0]
            config["approvers"] = [{"device_id": str(d["device_id"]), "name": printable(str(d["name"])), "public_key": d["public_key"]}]
    else:
        config["approvers"] = kept_phone or []
    # Whatever the broker says its identity is: a phone's signature for another names no computer.
    now = {a["public_key"] for a in config["approvers"]}
    config["removed"] = [r for r in old.get("removed", []) if r["public_key"] not in now]
    if args.code and not trouble:
        for a in old.get("approvers", []):
            if a["public_key"] not in now:  # replaced by the one whose code was typed, because it was lost, say
                config = without_key(config, a["public_key"], int(time.time()), sys.maxsize)
    config["broker_id"] = broker_id
    config["service_gid"] = pwd.getpwnam(config["service_user"]).pw_gid
    CONFIG.parent.mkdir(exist_ok=True)
    write_file(CONFIG, json.dumps(config, indent=2).encode(), 0o644)
    # What is installed now: by hand, so whatever an earlier update remembered no longer holds.
    state = Path(config["state"])
    prefix = Path(config["prefix"])
    kept = read_json(state / "state.json", {})
    src = json.loads(args.parts)
    write_file(state / "state.json", json.dumps({
        "installed": {"commit": args.commit if SHA.fullmatch(args.commit) else "", "name": Machine(config).current(), "at": int(time.time())},
        "used": kept.get("used", {}), "parts": {k: v for k, v in src.items() if isinstance(v, str) and DIGEST.fullmatch(v)},
    }).encode())
    assert (prefix / "updater/updater.py").exists()
    Updater(config).save()
    if not config["approvers"]:
        if trouble:
            print(trouble, file=sys.stderr)
            return 3
        print("    no phone may approve updates of this computer yet; pairing one with `agent-auth pair` allows it")
        return 0
    who = " or ".join(f"{printable(a['name'])} (code {key_code(a['public_key'])})" for a in config["approvers"])
    if trouble:
        print(f"{trouble} {who} may still update it, as before.", file=sys.stderr)
        return 3
    print(f"    this computer updates only when {who} approves it")
    return 0


# A P-256 key made for this test, a message and its signature.
SELFTEST = ("BE0iiIdY2rUGtwamFMNTajKGKR7wTi-0lGoBO-yed8ndBPO5YkExFPBARDyseZ6b6XbuoC457lUQ6cPjWIPnekM", "HvlY4T5Pcvow212ivqOhu2tJ6Jpph8BBkMkp0FnMqwiRX2APVYyZUjCFC82iTJKTKOmlavfeffKfHGB5vx3F8g")


def selftest() -> int:
    key, sig = SELFTEST
    message = canonical({"kind": "selftest", "text": "é", "n": 1, "yes": True})
    if not verify(key, message, sig) or verify(key, message + b" ", sig):
        print("signature checks do not work here")
        return 1

    class Nothing(Machine):  # a run from start to end on a computer that is not there
        def current(self): return "one"
        def clear_build(self): pass
        def mend_extension(self): pass
        def fetch(self, path, *, limit=0): return json.dumps({"sha": "1" * 40}).encode()

    with tempfile.TemporaryDirectory(prefix="aa-selftest-") as d:
        for name in ("inbox", "outbox", "staged"):
            Path(d, name).mkdir()
        # This computer's own settings, where it has them: a new updater has to understand those.
        config = {"prefix": d, "repo": "a/b", "branch": "main", "approvers": [], "broker_id": "", **(load_config() if CONFIG.exists() else {}), "state": d, "service_gid": -1}
        write_file(Path(d, "state.json"), json.dumps({"installed": {"commit": "1" * 40, "name": "one", "at": 0}}).encode())
        Path(d, "inbox/1.json").write_text('{"kind": "check"}')
        updater = Updater(config, Nothing(config))
        updater.recover()
        for request in take_requests(Path(d, "inbox")):
            updater.handle(request)
        said = read_json(Path(d, "outbox/status.json"), {})
    if said.get("phase") != "idle" or said.get("error") or not said.get("checked_at"):
        print(f"a run does not work here: {said.get('error')}")
        return 1
    print("ok")
    return 0


def main(argv: list[str]) -> int:
    command = argv[0] if argv else ""
    if command == "selftest":
        return selftest()
    if command == "place-extension":  # the installer: prefix, version name
        place_extension(Path(argv[1]) / "venv", Path(argv[1]), argv[2])
        return 0
    if command == "build":
        return build(*argv[1:])
    if command in ("run", "enroll", "pair"):
        if os.geteuid() != 0:
            print("This runs as root.", file=sys.stderr)
            return 1
        return enroll(argv[1:]) if command == "enroll" else {"run": run, "pair": pair}[command]()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

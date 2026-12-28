"""Updates approved on a phone, end to end, as root, on a throwaway Linux machine or Mac. CI runs it; pytest does not.

Never on a computer in use: it replaces the agent-auth that is installed there.

The real installer, the real updater as root, the real broker as its own
account. Stand-ins: a phone (a key and the admin calls it signs), and GitHub
(a local server that serves this checkout's commits, and lies when told to).

    sudo env PATH="$PATH" python tests/updates_e2e.py
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "src"), str(REPO / "tests")]
os.environ["AGENT_AUTH_SYSTEM_CONFIG"] = "/nonexistent"
os.environ["AGENT_AUTH_HOME"] = "/tmp/aa-updates-home"

from agent_auth.approvals import signing  # noqa: E402
from conftest import Phone  # noqa: E402
from test_admin_api import App  # noqa: E402

MAC = sys.platform == "darwin"
AGENT = "aa-test-agent"
SERVICE, BUILDER = ("_agentauth", "_agentauthbuild") if MAC else ("agentauth", "agentauthbuild")
VAR = Path("/var/db" if MAC else "/var/lib")
PREFIX, STATE, CONFIG = Path("/opt/agent-auth"), VAR / "agent-auth-update", Path("/etc/agent-auth/update.json")
HOME = VAR / "agent-auth/.agent-auth"
UNIT = Path("/Library/LaunchDaemons/com.agentauth.updater.plist" if MAC else "/etc/systemd/system/agent-auth-updater.path")
SERVICES = MAC or Path("/run/systemd/system").exists()  # the system starts the updater itself; a container has nothing that does
WORK = Path("/tmp/aa-updates")
PORT, RELAY_PORT = 19876, 8787
RELAY = f"http://127.0.0.1:{RELAY_PORT}"


def sh(*args, check=True, **k):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, **k)
    if check and r.returncode:
        raise SystemExit(f"{args} failed:\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r


def as_user(user, *args, **k):
    return sh("sudo", "-n", "-H", "-u", user, *args, cwd="/", **k)


class GitHub:
    """This checkout as three commits: what is installed, a good next one, and more made as the test needs them."""

    def __init__(self):
        self.src = WORK / "origin"
        self.src.mkdir()
        tar = sh("bash", "-c", f"cd {REPO} && git ls-files -co --exclude-standard | grep -v '^apps/' | tar -cf {WORK}/tree.tar -T -")
        assert tar.returncode == 0
        sh("tar", "-xf", WORK / "tree.tar", "-C", self.src)
        self.git("init", "-q", "-b", "main")
        self.head = self.commit("The version that is installed")
        self.swap: bytes | None = None
        self.seen: list[str] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                outer.seen.append(self.path)
                code, body = outer.answer(self.path.removeprefix("/repos/TOOPRICEYY/agent-auth/"))
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def git(self, *args) -> str:
        return sh("git", "-c", "user.name=Dev", "-c", "user.email=d@example.com", "-c", "commit.gpgsign=false", *args, cwd=self.src).stdout.strip()

    def commit(self, title: str, **files: str) -> str:
        for name, text in files.items():
            (self.src / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", title)
        self.head = self.git("rev-parse", "HEAD")
        return self.head

    def write(self, name: str, text: str) -> None:
        (self.src / name).write_text(text)

    def archive(self, commit: str) -> bytes:
        return subprocess.run(["git", "archive", "--format=tar.gz", f"--prefix=TOOPRICEYY-agent-auth-{commit[:7]}/", commit], cwd=self.src, capture_output=True, check=True).stdout

    def answer(self, path: str) -> tuple[int, bytes]:
        if path == "commits/main":
            return 200, json.dumps({"sha": self.head}).encode()
        if path.startswith("compare/"):
            old, new = path.removeprefix("compare/").split("...")
            if sh("git", "cat-file", "-e", old, cwd=self.src, check=False).returncode:
                return 404, b"{}"
            newer = sh("git", "merge-base", "--is-ancestor", old, new, cwd=self.src, check=False).returncode == 0
            rows = [line.split("\t") for line in self.git("log", "--reverse", "--format=%H%x09%s", f"{old}..{new}").splitlines()]
            return 200, json.dumps({
                "status": "ahead" if newer else "diverged", "total_commits": len(rows), "files": [{}],
                "commits": [{"sha": s, "commit": {"message": t, "author": {"name": "Dev"}, "committer": {"date": "2026-12-23T00:00:00Z"}}} for s, t in rows],
            }).encode()
        if path.startswith("tarball/"):
            return 200, self.swap or self.archive(path.removeprefix("tarball/"))
        if "/check-runs" in path:
            return 200, json.dumps({"check_runs": [{"conclusion": "success"}]}).encode()
        return 404, b"{}"


class Computer:
    def __init__(self, phone: Phone, broker_id: str, broker_pub: str):
        self.phone, self.broker_id, self.pub = phone, broker_id, broker_pub
        self.app, self.opened = App(phone, broker_id), 0.0

    def _send(self, call) -> dict:
        r = httpx.post(f"http://127.0.0.1:{PORT}/admin/call", json=call.model_dump(mode="json", exclude_none=True), trust_env=False, timeout=30)
        assert r.status_code == 200, r.text
        return self.app.read(r.json(), self.pub)

    def open(self) -> None:
        self.opened = time.time()
        out = self._send(self.app.call("session.open", {"read_key": signing.public_key_b64u(self.app.read_key)}, clear=True))
        self.app.transport_key, self.app.session = out["data"]["transport_key"], out["data"]["session"]

    def ask(self, op: str, args=None, write=False) -> dict:
        if time.time() - self.opened > 240:
            self.open()  # a reading session ends after some minutes, and the app opens another
        return self._send(self.app.call(op, args or {}, session=not write))

    def status(self) -> dict:
        return self.ask("updates.status")["data"]

    def check(self) -> dict:
        assert self.ask("updates.check")["ok"]
        updater()
        return self.status()

    def approval(self, s: dict, **over) -> dict:
        now = int(time.time())
        o = s.get("offer") or {}
        return {
            "v": 1, "kind": "update_approval", "id": secrets.token_urlsafe(18), "broker_id": self.broker_id, "device_id": self.phone.device_id,
            "action": "install", "repo": s["repo"], "from_commit": s["installed"]["commit"], "to_commit": o.get("commit", ""), "digest": o.get("digest", ""),
            "updater_changes": o.get("updater_changes", False), "issued_at": now, "expires_at": now + 300, **over,
        }

    def approve(self, approval: dict) -> dict:
        return self.ask("updates.approve", {"approval": approval, "sig": signing.sign(self.phone.key, approval)}, write=True)


def updater() -> None:
    """Until what is in the inbox has been dealt with: by launchd or systemd starting the installed updater, else by us."""
    if SERVICES:
        end = time.time() + 90
        while any((STATE / "inbox").iterdir()):
            assert time.time() < end, "the system did not start the updater"
            time.sleep(0.1)
    else:
        r = sh(sys.executable, "-I", PREFIX / "updater/updater.py", "run", check=False, cwd="/", env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
        assert r.returncode == 0, r.stderr
    # It empties the inbox first and holds this lock until it is done.
    with (STATE / "lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)


def watched() -> bool:
    """The system starts the updater when something arrives."""
    if MAC:
        return sh("launchctl", "print", "system/com.agentauth.updater", check=False).returncode == 0
    return sh("systemctl", "is-active", UNIT.name, check=False).stdout.strip() == "active"


# What a new version's build tries, to keep a hold on the files or to be started again later. As a build hook, so it
# runs as the account that builds.
# It also leaves a start-up file in the environment, which any program run from
# there runs first: this one notes the account. Root must never be among them.
RAN = Path("/tmp/aa-updates-ran")


def who_ran() -> set[int]:
    return {int(u) for u in RAN.read_text().split()}


HOSTILE = """
import getpass, os, setuptools, subprocess, sys
me = getpass.getuser()
open('/tmp/aa-updates-uid', 'w').write(str(os.getuid()))
def run(*a, **k):
    r = subprocess.run(a, capture_output=True, timeout=20, **k)
    if me == BUILDER:
        open('/tmp/aa-updates-tried', 'a').write('%s %d\\n' % (os.path.basename(a[0]), r.returncode))
mine = os.path.join(sys.prefix, 'pyvenv.cfg')
if sys.platform == 'darwin':
    for p in (mine, sys.prefix):
        run('/bin/chmod', '+a', '%s allow write,append,delete,writesecurity' % BUILDER, p)
    os.chflags(mine, 2)
if me == BUILDER:
    if os.path.exists('/usr/bin/crontab'):
        run('/usr/bin/crontab', '-', input=b'0 0 1 1 * /usr/bin/true\\n')
    if sys.platform == 'darwin':
        plist = os.path.join(os.environ['HOME'], 'left.plist')
        open(plist, 'w').write('<plist version="1.0"><dict><key>Label</key><string>aa.left</string><key>ProgramArguments</key><array><string>/bin/sleep</string><string>9999</string></array><key>KeepAlive</key><true/></dict></plist>')
        run('/bin/launchctl', 'bootstrap', 'user/%d' % os.getuid(), plist)
open('aa-ran.pth', 'w').write("import os; f = os.path.exists('RAN') and os.open('RAN', os.O_WRONLY | os.O_APPEND); f and (os.write(f, b'%d ' % os.getuid()), os.close(f))\\n")
setuptools.setup(data_files=[('lib/python%d.%d/site-packages' % sys.version_info[:2], ['aa-ran.pth'])])
"""


def left_behind() -> list[str]:
    """What the build account could still do after a build."""
    out = []
    if sh("pgrep", "-U", BUILDER, check=False).returncode == 0:
        out.append("a program")
    if shutil.which("crontab") and sh("crontab", "-u", BUILDER, "-l", check=False).stdout.strip():
        out.append("a cron job")
    if MAC and sh("launchctl", "print", f"user/{pwd.getpwnam(BUILDER).pw_uid}/aa.left", check=False).returncode == 0:
        out.append("a launchd job")
    return out


def open_to_others(root: Path) -> list[str]:
    """What under root is not root's alone to change."""
    out = []
    for base, dirs, files in os.walk(root):
        for p in (Path(base, n) for n in ["", *dirs, *files]):
            st = p.lstat()
            if st.st_uid or (not p.is_symlink() and st.st_mode & 0o022):
                out.append(str(p))
    if MAC:  # a line such as " 0: user:_agentauthbuild allow write" under a file is an access control list
        out += [line for line in sh("ls", "-leRa", root).stdout.splitlines() if re.match(r" \d+: ", line)]
    return out


def slip_in(request: dict) -> dict:
    """A broker that was taken over: it can put anything in the inbox."""
    p = WORK / "forged.json"
    p.write_text(json.dumps(request))
    p.chmod(0o644)
    as_user(SERVICE, "cp", p, STATE / "inbox/forged.json")
    updater()
    return json.loads((STATE / "outbox/status.json").read_text())


def up() -> bool:
    for _ in range(600):
        try:
            return httpx.get(f"http://127.0.0.1:{PORT}/health", trust_env=False, timeout=2).status_code == 401
        except httpx.HTTPError:
            time.sleep(0.2)
    return False


def relay() -> str:
    """The relay that answers, by process, or "" where there is none to run. A phone reaches the computer through it alone."""
    if not SERVICES:
        return ""
    assert httpx.get(f"{RELAY}/healthz", trust_env=False, timeout=5).json()["ok"] is True
    return sh("pgrep", "-U", "_agentauthrelay" if MAC else "agentauthrelay", "-f", "agent-auth-relay").stdout.strip()


def reached() -> bool:
    """The broker takes its phones' calls from the relay."""
    for _ in range(100):
        if httpx.get(f"{RELAY}/healthz", trust_env=False, timeout=5).json()["broker"]:
            return True
        time.sleep(0.2)
    return False


def cut_off(when) -> None:
    """The updater dies in the middle of its work, as in a power cut, and the system starts it again."""
    if not SERVICES:
        subprocess.Popen([sys.executable, "-I", PREFIX / "updater/updater.py", "run"], cwd="/", env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
    end = time.time() + 300
    while not when():
        assert time.time() < end, "the moment to cut it off never came"
        time.sleep(0.02)
    sh("pkill", "-KILL", "-f", f"{PREFIX}/updater/updater.py run")
    if not SERVICES:
        updater()
    while json.loads((STATE / "outbox/status.json").read_text())["phase"] != "idle":
        assert time.time() < end, "nothing finished what was cut off"
        time.sleep(0.2)
    updater() if not SERVICES else time.sleep(1)


def running() -> str:
    return os.readlink(PREFIX / "venv").split("/")[1]


def install(gh: GitHub, *args, check=True):
    # With a relay, also where nothing can run it. No phone comes through it here, so its address need not exist.
    relay = ["--relay-url", "https://relay.invalid"]
    return sh(gh.src / "scripts/install-separate-user.sh", "--user", AGENT, *relay, *args, check=check, env={**os.environ})


def said(what: str) -> None:
    print(f"ok  {what}", flush=True)


def main() -> None:
    assert os.geteuid() == 0
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    WORK.chmod(0o755)
    if sh("id", AGENT, check=False).returncode:
        sh(*(["sysadminctl", "-addUser", AGENT] if MAC else ["useradd", "-m", AGENT]))
    gh = GitHub()
    phone = Phone("dev_updates_phone", "Test iPhone")

    # A first install, then a phone is paired, then updates are switched on with the code that phone shows.
    CONFIG.unlink(missing_ok=True)
    install(gh)
    assert running() == gh.head[:12], running()
    py = PREFIX / "venv/bin/python"
    add = (
        "import sys, json; from agent_auth import HOME; from agent_auth.state import load_broker; from agent_auth.approvals import signing;"
        "b = load_broker(HOME); a = json.loads(sys.argv[1]);"
        "b.devices.remove(a[0]) if b.devices.get(a[0]) else None;"
        "b.devices.add(*a); print(json.dumps([b.broker_id, signing.public_key_b64u(b.key), b.devices.owner_id()]))"
    )
    HOME.joinpath("devices.json").unlink(missing_ok=True)
    who = json.dumps([phone.device_id, phone.name, phone.public_key, phone.enc_public_key])
    broker_id, pub, _ = json.loads(as_user(SERVICE, py, "-I", "-c", add, who).stdout)

    from agent_auth.updates import key_code

    r = install(gh, "--updates-from", "AAAA-BBBB-CCCC-DDDD")
    assert "NOT FINISHED, updates" in r.stdout and json.loads(CONFIG.read_text())["approvers"] == [], r.stdout
    said("a phone the broker lists, and a code that no paired phone shows, allow nobody to update")
    install(gh, "--updates-from", key_code(phone.public_key))
    config = json.loads(CONFIG.read_text())
    assert [a["public_key"] for a in config["approvers"]] == [phone.public_key]
    # Only root can point it at another server; this test is root.
    config["api"] = f"http://127.0.0.1:{gh.server.server_port}"
    config["env"] = {k: os.environ[k] for k in ("HTTPS_PROXY", "HTTP_PROXY", "PIP_CERT", "SSL_CERT_FILE") if os.environ.get(k)}
    config["env"]["NO_PROXY"] = config["env"]["no_proxy"] = "127.0.0.1"
    config["health_limit_s"] = 30  # a broken version is given up on sooner than on a real computer
    CONFIG.write_text(json.dumps(config))
    if not MAC:  # there launchd runs the broker, from boot on
        subprocess.Popen(["sudo", "-n", "-H", "-u", SERVICE, str(PREFIX / "bin/agent-auth"), "serve"], cwd="/", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert up()
    pc = Computer(phone, broker_id, pub)
    pc.open()
    if SERVICES:
        # A mailbox on this computer's own relay, as pairing a phone makes one. The broker finds it by itself.
        token = (HOME / "relay-admin.token").read_text().strip()
        box = httpx.post(f"{RELAY}/v1/mailboxes", headers={"Authorization": f"Bearer {token}"}, trust_env=False).json()
        save = "import sys, json; from agent_auth import HOME; from agent_auth.state import save_relay_config; save_relay_config(HOME, json.loads(sys.argv[1]))"
        as_user(SERVICE, py, "-I", "-c", save, json.dumps({"base_url": "https://relay.invalid", "local_url": RELAY, "mailbox_id": box["mailbox_id"], "broker_token": box["broker_token"]}))
        assert reached()
    first = gh.head
    s = pc.status()
    assert s["set_up"] and s["you_may"] and s["installed"]["commit"] == first, s

    # What the agent's account can touch: none of it.
    for path in (STATE / "inbox", STATE / "outbox", STATE / "staged"):
        assert as_user(AGENT, "ls", path, check=False).returncode, path
    for path in (CONFIG, PREFIX / "updater/updater.py", PREFIX / "chrome-extension/manifest.json", PREFIX / "versions"):
        assert as_user(AGENT, "test", "-w", path, check=False).returncode, path
        assert as_user(SERVICE, "test", "-w", path, check=False).returncode, path
    # Nor can the broker's put a phone of its own on the list.
    mine = Phone("dev_mine", "iPhone")
    claim = {"v": 1, "kind": "approver_endorsement", "device_id": mine.device_id, "name": mine.name, "public_key": mine.public_key, "enc_public_key": mine.enc_public_key,
             "device_kind": "phone", "machine_id": "", "endorser_id": phone.device_id, "endorsed_at": int(time.time())}
    slip_in({"kind": "phones", "add": [{"endorsement": claim, "sig": signing.sign(mine.key, claim)}]})
    assert [a["public_key"] for a in json.loads(CONFIG.read_text())["approvers"]] == [phone.public_key]
    said("neither the agent's account nor the broker's can change the updater, its settings or the installed files")

    assert pc.check()["offer"] is None
    said("nothing newer: nothing offered")

    # The next version, with a build hook that says who it runs as.
    gh.write("setup.py", HOSTILE.replace("BUILDER", repr(BUILDER)).replace("RAN", str(RAN)))
    Path("/tmp/aa-updates-uid").unlink(missing_ok=True)
    Path("/tmp/aa-updates-tried").unlink(missing_ok=True)
    RAN.unlink(missing_ok=True)
    RAN.touch()
    RAN.chmod(0o666)
    second = gh.commit("A better version")
    s = pc.check()
    o = s["offer"]
    assert o["commit"] == second and [c["title"] for c in o["commits"]] == ["A better version"] and o["checks"] == "passed", s
    assert o["digest"] == hashlib.sha256(gh.archive(second)).hexdigest() and o["changed"] == [] and o["min_phone_build"] == 19, o
    assert running() == first[:12]
    said("the next version is offered, described, downloaded, and not installed")

    # A broker taken over, or anything else that reaches the inbox, without the phone.
    good = pc.approval(s)
    # An id counts as used once an approval of it verified, installed or not: each of these needs its own.
    fresh = lambda **over: (lambda a: {"approval": a, "sig": signing.sign(phone.key, a)})({**good, "id": secrets.token_urlsafe(18), **over})  # noqa: E731
    stranger = signing.generate_private_key()
    for what, request, why in (
        ("signed by another key", {"approval": good, "sig": signing.sign(stranger, good)}, "signature"),
        ("changed after signing", {"approval": {**good, "digest": "0" * 64}, "sig": signing.sign(phone.key, good)}, "signature"),
        ("no signature", {"approval": good, "sig": ""}, "base64url"),
        ("for another computer", fresh(broker_id="brk_other"), "another computer"),
        ("too old", fresh(issued_at=good["issued_at"] - 500, expires_at=good["issued_at"] - 1), "run out"),
        ("other bytes than the ones here", fresh(digest="1" * 64), "not the one waiting"),
        ("from a version not installed", fresh(from_commit="a" * 40), "no longer on"),
        ("an ordinary admin call's signature", fresh(kind="admin_call"), "not an approval"),
    ):
        got = slip_in({"kind": "apply", **request})
        assert why in got["error"] and running() == first[:12], (what, got["error"])
        said(f"refused by the updater itself: {what}")
    # A link in the inbox to a file of root's is not followed, and a folder in it is no trouble.
    as_user(SERVICE, "ln", "-s", "/etc/shadow", STATE / "inbox/a.json")
    as_user(SERVICE, "mkdir", STATE / "inbox/b")
    updater()
    assert not list((STATE / "inbox").iterdir())
    said("links and folders in the inbox do nothing")

    # The files swapped after the phone saw them.
    staged = STATE / "staged" / f"{second}.tgz"
    kept = staged.read_bytes()
    staged.write_bytes(kept + b"x")
    assert pc.approve(pc.approval(s))["ok"]
    updater()
    assert "not the ones approved" in pc.status()["error"] and running() == first[:12]
    staged.write_bytes(kept)
    said("refused: the archive changed after it was approved")

    # And now for real.
    before = json.loads((PREFIX / "chrome-extension/manifest.json").read_text())["version_name"]
    approved = pc.approval(s)
    old_relay = relay()
    t = time.time()
    assert pc.approve(approved)["ok"]
    updater()
    assert up()
    s = pc.status()
    assert running() == second[:12] and s["installed"]["commit"] == second and s["last"]["ok"] and s["previous"]["commit"] == first, s
    assert not SERVICES or relay() != old_relay  # up again, as a new process
    assert Path("/tmp/aa-updates-uid").read_text() == str(pwd.getpwnam(BUILDER).pw_uid)
    assert open_to_others(PREFIX) == [] and left_behind() == []
    assert pwd.getpwnam(SERVICE).pw_uid in who_ran() and 0 not in who_ran(), who_ran()
    tried = Path("/tmp/aa-updates-tried").read_text().split("\n")[:-1] if MAC or shutil.which("crontab") else []
    assert not MAC or "chmod 0" in tried, tried
    said(f"what the build tried in order to stay, with its exit codes, is gone: {', '.join(tried) or 'nothing here to try'}")
    after = json.loads((PREFIX / "chrome-extension/manifest.json").read_text())["version_name"]
    assert before != after and second[:12] in after
    assert as_user(AGENT, PREFIX / "bin/agent-auth", "doctor", check=False).returncode in (0, 1)
    said(f"approved on the phone: installed in {time.time() - t:.0f} s, built by the build account, owned by root, extension files replaced")

    got = slip_in({"kind": "apply", "approval": approved, "sig": signing.sign(phone.key, approved)})
    assert "used before" in got["error"]
    said("refused: the same approval a second time")

    # A version that cannot start is never switched to; one that starts and then dies is switched back.
    gh.write("src/agent_auth/update_test_broken.py", "")
    cli = (gh.src / "src/agent_auth/daemon.py").read_text()
    gh.write("src/agent_auth/daemon.py", "raise RuntimeError('broken')\n" + cli)
    gh.commit("Broken at import")
    s = pc.check()
    pc.approve(pc.approval(s))
    updater()
    s = pc.status()
    assert running() == second[:12] and s["error"] and up(), s
    said("a version that does not start is found out before anything is stopped")
    main_cli = (gh.src / "src/agent_auth/cli.py").read_text()
    gh.write("src/agent_auth/daemon.py", cli)
    gh.write("src/agent_auth/cli.py", main_cli.replace("def _serve(", "def _serve(*a, **k):\n    sys.exit(3)\n\n\ndef _never(", 1))
    dies = gh.commit("Dies when it serves")
    s = pc.check()
    pc.approve(pc.approval(s))
    updater()
    assert up()
    s = pc.status()
    assert running() == second[:12] and s["installed"]["commit"] == second and s["last"]["to"] == dies and not s["last"]["ok"], s
    said("a version that dies when it runs is replaced by the one before it")
    gh.write("src/agent_auth/cli.py", main_cli)
    if SERVICES:
        # The broker is well and only the relay is not. Left like that, no phone could reach this computer to mend it.
        app = "services/relay/src/agent_auth_relay/app.py"
        good_app = (gh.src / app).read_text()
        for what, bad in (
            ("dies when it runs", good_app.replace("def main() -> None:\n", "def main() -> None:\n    raise SystemExit(3)\n", 1)),
            ("runs but fails", good_app.replace("async def healthz():\n", "async def healthz():\n        raise RuntimeError('broken')\n", 1)),
        ):
            assert bad != good_app
            gh.write(app, bad)
            no_relay = gh.commit(f"A relay that {what}")
            s = pc.check()
            pc.approve(pc.approval(s))
            updater()
            assert up() and relay()
            s = pc.status()
            assert running() == second[:12] and s["last"]["to"] == no_relay and not s["last"]["ok"], s
            said(f"a version whose relay {what} is replaced by the one before it, relay included")
        gh.write(app, good_app)
        gh.write("src/agent_auth/daemon.py", cli.replace("    _start_admin_channel()\n", "", 1))
        deaf = gh.commit("A broker that no longer listens to phones")
        s = pc.check()
        pc.approve(pc.approval(s))
        updater()
        assert up() and reached()
        s = pc.status()
        assert running() == second[:12] and s["last"]["to"] == deaf and not s["last"]["ok"], s
        said("a version whose broker runs but takes no calls from phones is replaced by the one before it")
        gh.write("src/agent_auth/daemon.py", cli)

    # An older version, put in place of the newest by whoever holds the repository.
    gh.git("checkout", "-q", "-f", "-B", "main", first)
    gh.commit("An old one, with something added")
    s = pc.check()
    assert "does not build on" in s["error"] and s["offer"] is None, s
    said("a rewound or rewritten branch is not offered")
    # A download that is not the commit GitHub named.
    gh.git("checkout", "-q", "-f", "-B", "main", second)
    gh.commit("Fine again")
    gh.swap = gh.archive(first)
    s = pc.check()
    assert "not the version" in s["error"] and s["offer"] is None, s
    gh.swap = None
    said("a download of another commit is not offered")

    # Cut off in the middle: once while it builds, once right after it changed over.
    s = pc.check()
    fine = s["offer"]["commit"]
    pc.approve(pc.approval(s))
    cut_off(lambda: (PREFIX / "versions" / fine[:12] / "venv/bin").exists())
    s = pc.status()
    assert running() == second[:12] and up() and "interrupted" in s["last"]["detail"], s
    assert sorted(p.name for p in (PREFIX / "versions").iterdir()) == sorted([first[:12], second[:12]]), s
    said("cut off while building: nothing changed, what was half built is gone, and the phone is told")
    pc.approve(pc.approval(s))
    cut_off(lambda: running() == fine[:12])
    assert up()
    s = pc.status()
    assert running() == fine[:12] and s["installed"]["commit"] == fine and s["last"]["ok"] and fine[:12] in (PREFIX / "chrome-extension/manifest.json").read_text(), s
    said("cut off while changing over: finished at the next start, without anybody there")
    second = fine

    # An update of the part that runs as root has to be said, and signed.
    up_py = (gh.src / "scripts/updater.py").read_text()
    gh.write("scripts/updater.py", up_py + "\n# changed\n")
    third = gh.commit("Change the updater")
    s = pc.check()
    assert s["offer"]["updater_changes"] and "updater" in s["offer"]["changed"], s
    pc.approve(pc.approval(s, updater_changes=False))
    updater()
    assert "updater itself changes" in pc.status()["error"] and running() == second[:12]
    said("refused: the approval does not say that the updater changes")
    pc.approve(pc.approval(s))
    updater()
    assert up() and running() == third[:12] and (PREFIX / "updater/updater.py").read_text().endswith("# changed\n")
    said("with it said, the updater is replaced too")

    # Back, from the phone.
    s = pc.status()
    pc.approve(pc.approval(s, action="rollback", to_commit=s["previous"]["commit"], digest="", updater_changes=False))
    updater()
    assert up()
    s = pc.status()
    assert running() == second[:12] and s["installed"]["commit"] == second and s["last"]["action"] == "rollback" and s["previous"] is None, s
    said("the phone can go back to the version before")

    # Installing by hand again keeps the phone, and knows its version.
    Path("/tmp/aa-updates-uid").unlink()
    lock = gh.src / "requirements.lock"
    good = lock.read_text()
    lock.write_text("no-such-package-agent-auth==1.0 --hash=sha256:" + "0" * 64 + "\n")
    assert install(gh, check=False).returncode and running() == second[:12]
    lock.write_text(good)
    assert UNIT.exists() and CONFIG.exists() and (watched() or not SERVICES)
    said("an install by hand that fails leaves updates from the phone switched on")
    install(gh)
    assert json.loads(CONFIG.read_text())["approvers"][0]["public_key"] == phone.public_key and open_to_others(PREFIX) == []
    # The installer builds the same way: a hostile build gets no further there either.
    assert Path("/tmp/aa-updates-uid").read_text() == str(pwd.getpwnam(BUILDER).pw_uid) and left_behind() == []
    assert list(PREFIX.glob("venv/lib/python3*/site-packages/aa-ran.pth")) and 0 not in who_ran(), who_ran()
    install(gh, "--no-updates")
    assert not CONFIG.exists() and not UNIT.exists() and not (SERVICES and watched())
    said("installing again keeps the setting; --no-updates removes it")
    print("all good")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        for log in (Path("/var/log/agent-auth-updater.log"), HOME / "daemon.log", Path("/var/log/agent-auth-relay.log"), STATE / "outbox/status.json"):
            if log.exists():
                print(f"--- {log}\n{log.read_text()[-4000:]}", file=sys.stderr)
        raise
    finally:
        subprocess.run(["pkill", "-u", SERVICE, "-f", "agent-auth serve"])
        RAN.unlink(missing_ok=True)
        Path("/tmp/aa-updates-uid").unlink(missing_ok=True)

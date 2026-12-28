"""An install in use, upgraded with this checkout's installer, and taken back again, as root, on a throwaway machine.

Never on a computer in use: it replaces the agent-auth that is installed there.

The version it starts from is the one that was in use before updates approved
on the phone existed (OLD). It gets what such an install holds: a paired phone,
logins, a passkey, a linked Chrome, a linked address, settings changed from the
phone, and push through Apple. After each step the same things have to be there
and sign-ins have to work. The stand-ins are the sandbox's (sandbox/README.md):
the app's own code as a phone, HTTPS in front of the relay, websites. Apple's
push service is made unreachable: its settings are checked, no push is sent.

    (cd apps/mobile && npm ci && node sandbox/build.mjs)
    sudo env PATH="$PATH" PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers python -m playwright install chromium
    sudo env PATH="$PATH" python tests/upgrade_e2e.py
"""

from __future__ import annotations

import base64
import faulthandler
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
os.environ.setdefault("SANDBOX_WORK", "/tmp/aa-upgrade")
sys.path[:0] = [str(REPO / "src"), str(REPO / "tests"), str(REPO / "sandbox")]
os.environ["AGENT_AUTH_SYSTEM_CONFIG"] = "/nonexistent"
os.environ["AGENT_AUTH_HOME"] = "/tmp/aa-upgrade-home"

import httpx  # noqa: E402
import test_40_chrome_extension as chrome_test  # noqa: E402
import world as w  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fakesite import PASSWORD, USERNAME, Site  # noqa: E402
from test_import import fido_entry  # noqa: E402

from agent_auth.approvals.signing import public_key_b64u  # noqa: E402
from agent_auth.pairing import new_secret, proof  # noqa: E402
from agent_auth.updates import key_code  # noqa: E402

for name in ("AGENT_AUTH_SYSTEM_CONFIG", "AGENT_AUTH_HOME"):
    del os.environ[name]  # for this script's own imports only, not for what it starts

OLD = "d14a0b314bedd3e31cd3992a49ab308912d5d2ec"
SERVICES = w.MAC or Path("/run/systemd/system").exists()  # else nothing here starts a relay, and this script does
CONFIG = Path("/etc/agent-auth")
RELAY_HOME = w.S_HOME.parent.parent / "agent-auth-relay"
RELAY_UNIT = Path("/Library/LaunchDaemons/com.agentauth.relay.plist") if w.MAC else w.RELAY_UNIT
UPDATER = [Path(f"/Library/LaunchDaemons/com.agentauth.updater.plist")] if w.MAC else [
    Path("/etc/systemd/system/agent-auth-updater.path"), Path("/etc/systemd/system/agent-auth-updater.service")]
KEY_ID, TEAM = "ABCDE12345", "TEAM123456"
DEVICE_TOKEN = "ab" * 32
# What must come through every step byte for byte.
SAME = ("vault.json", "devices.json", "broker.json", "broker_key.pem", "relay.json", "policy.toml", "links.json")


def show_logs() -> None:
    for log in (w.S_HOME / "daemon.log", Path("/var/log/agent-auth-relay.log"), RELAY_HOME / "relay.log", *w.OUT.glob("*.log")):
        if log.exists():
            print(f"--- {log}\n{log.read_text(errors='replace')[-3000:]}", file=sys.stderr)


def stuck() -> None:
    """A step that hangs says where, instead of using up the machine's hour without a word."""
    faulthandler.dump_traceback()
    show_logs()
    sys.stderr.flush()
    os._exit(1)


watch: threading.Timer | None = None


def expect_a_step_within(seconds: int) -> None:
    global watch
    if watch:
        watch.cancel()
    watch = threading.Timer(seconds, stuck)
    watch.daemon = True
    watch.start()


def said(what: str) -> None:
    print(f"ok  {what}", flush=True)
    expect_a_step_within(600)


def tree(name: str, commit: str | None = None) -> Path:
    """A checkout: an old commit, or this one as it stands."""
    to = w.WORK / name
    to.mkdir()
    if commit:
        w.run(f"git -C {REPO} archive {commit} | tar -xf - -C {to}")
    else:
        w.run(f"cd {REPO} && git ls-files -co --exclude-standard | grep -v '^apps/' | tar -cf - -T - | tar -xf - -C {to}")
    git = ["git", "-c", "user.name=Dev", "-c", "user.email=d@example.com", "-c", "commit.gpgsign=false", "-C", str(to)]
    w.run([*git, "init", "-q"])
    w.run([*git, "add", "-A"])
    w.run([*git, "commit", "-q", "-m", name])
    return to


def left_beside() -> list[str]:
    return sorted(p.name for p in Path("/opt").glob("agent-auth?*"))


class Machine:
    def __init__(self):
        self.ca, cert, key = w.make_ca(w.WORK / "pki")
        self.front = w.TlsFront(cert, key)
        self.relay: subprocess.Popen | None = None
        self.n = 0

    def install(self, src: Path, *args: str, check=True) -> str:
        """The installer, and what a real computer has without help: a relay address whose certificate is trusted."""
        if self.relay:
            self.relay.terminate()
            self.relay = None
        r = w.run([str(src / "scripts/install-separate-user.sh"), "--user", w.AGENT, "--relay-url", w.RELAY_URL, *args], check=False, timeout=1200)
        out = r.stdout + r.stderr
        (w.OUT / f"install-{time.time():.0f}.log").write_text(out)
        assert not check or r.returncode == 0, out[-3000:]
        assert check or r.returncode != 0, "this version should not have been accepted"
        self.after_install()
        return out

    def cut_off(self, src: Path, *signals: int) -> None:
        """The installer, stopped once the new version's files are in place and before anything of it is known to work."""
        if self.relay:
            self.relay.terminate()
            self.relay = None
        log = w.OUT / f"cut-off-{time.time():.0f}.log"
        with log.open("w") as out:
            p = subprocess.Popen(
                [str(src / "scripts/install-separate-user.sh"), "--user", w.AGENT, "--relay-url", w.RELAY_URL],
                stdout=out, stderr=out, start_new_session=True, cwd="/")
            step = "==> 5/5" if SERVICES else "==> 3/5"  # with nothing to start, the last step is over in no time
            w.until(lambda: step in log.read_text() or p.poll() is not None, 900, "the installer's last steps", every=0.02)
            for s in signals:
                assert p.poll() is None, log.read_text()[-2000:]
                os.killpg(p.pid, s)
                time.sleep(0.3)
            assert p.wait(120) in (130, -signal.SIGKILL), log.read_text()[-2000:]

    def cut_off_early(self, src: Path) -> None:
        """Ctrl-C while the installer is stopping the broker in use, before any file is changed (macOS: its boot service)."""
        log = w.OUT / "cut-off-early.log"
        with log.open("w") as out:
            p = subprocess.Popen(
                [str(src / "scripts/install-separate-user.sh"), "--user", w.AGENT, "--relay-url", w.RELAY_URL],
                stdout=out, stderr=out, start_new_session=True, cwd="/")
            w.until(lambda: not broker_answers() or p.poll() is not None, 120, "the broker being stopped", every=0.02)
            os.killpg(p.pid, signal.SIGINT)
            assert p.wait(120) == 130, log.read_text()[-2000:]
        w.until(broker_answers, 60, "the broker, back after Ctrl-C")

    def after_install(self) -> None:
        w.trust_ca_in_certifi(self.ca)
        if not SERVICES:
            self.relay = w.start_relay(1)
        w.until(lambda: httpx.get("http://127.0.0.1:8787/healthz", trust_env=False).json()["ok"], 120, "the relay")
        self.restart()

    def restart(self) -> None:
        if w.MAC:
            w.run(["launchctl", "kickstart", "-k", "system/com.agentauth.broker"])
        else:
            w.stop_daemon()
            w.as_agent(f"{w.VENV_PY} -I -c 'from agent_auth.ensure import ensure_daemon; ensure_daemon()'")
        w.until(lambda: httpx.get("http://127.0.0.1:8787/healthz", trust_env=False).json().get("broker", True), 60, "the broker at the relay")


def broker_answers() -> bool:
    try:
        return httpx.get("http://127.0.0.1:19876/health", trust_env=False, timeout=3).status_code in (200, 401)
    except httpx.HTTPError:
        return False


def forget_prompts() -> None:
    """These sign-ins ring the phone more often than the broker allows in ten minutes (policy/budget.py)."""
    (w.S_HOME / "prompts.json").unlink(missing_ok=True)


def holds() -> dict[str, object]:
    """What the install holds: its files, and what its own commands and settings say."""
    files = {n: w.S_HOME.joinpath(n).read_bytes() for n in SAME}
    boxes = json.loads((RELAY_HOME / "mailboxes.json").read_text())
    unit = RELAY_UNIT.read_text()
    env = dict(re.findall(r"<key>(\w+)</key><string>(.*?)</string>", unit) if w.MAC else re.findall(r'^Environment="([^=]+)=(.*)"$', unit, re.M))
    pushes = sorted(re.findall(r'"(?:push_)?(?:provider|target)": ?"([^"]*)"', json.dumps(boxes)))
    assert DEVICE_TOKEN in json.dumps(boxes), "the relay does not know where to ring the phone"
    return {
        **files,
        "vault list": w.as_service("vault", "list").stdout,
        "devices": w.as_service("devices").stdout,
        "relay address": json.loads((CONFIG / "relay.json").read_text())["url"],
        "push settings": (CONFIG / "relay-apns").read_text(),
        "push key": (RELAY_HOME / f"AuthKey_{KEY_ID}.p8").read_bytes(),
        "push of the relay": {k: v for k, v in env.items() if "APNS" in k or "PUSH" in k},
        "where to ring": pushes,
        "tokens": [(CONFIG / n).read_text() for n in ("client.token", "browser.token")],
    }


def same(before: dict, after: dict, where: str) -> None:
    differs = [k for k in before if before[k] != after.get(k)]
    assert not differs, f"{where}: changed: {differs}\n" + "\n".join(f"{k}:\n  {str(before[k])[:1500]}\n  {str(after.get(k))[:1500]}" for k in differs)
    said(f"{where}: phone, logins, passkey, links, relay address, push and settings as they were")


def sign_ins(m: Machine, site: Site, key_site: Site, phone: w.VirtualPhone, where: str) -> None:
    """Password and code, passkey, and the linked Chrome, each with a tap on the phone."""
    m.n += 1
    forget_prompts()
    agent = w.Agent()
    try:
        site.posts.clear()
        pending = agent.call_async("login", name=f"password{m.n}", url=f"{site.origin}/login", reason="Reading the dashboard", account=USERNAME)
        phone.decide(phone.wait_for("approval", origin=site.origin, account=USERNAME, timeout=120)["id"])
        answer = agent.text(pending, 400)
        assert "signed" in answer.lower() and PASSWORD not in answer, answer
        assert [p for p, _ in site.posts] == ["/login", "/login/totp"], site.posts
        assert "Welcome back" in agent.call("browse", name=f"password{m.n}", url=f"{site.origin}/home")
        said(f"{where}: signed in with password and code, approved on the phone")

        pending = agent.call_async("login", name=f"passkey{m.n}", url=f"{key_site.origin}/signin", reason="Reading the dashboard", account=USERNAME)
        phone.decide(phone.wait_for("approval", origin=key_site.origin, account=USERNAME, timeout=120)["id"])
        answer = agent.text(pending, 400)
        assert "signed" in answer.lower(), answer
        said(f"{where}: signed in with the passkey")

        forget_prompts()
        chrome = m.chrome = chrome_test.Chrome(None)
        if m.n == 1:
            phone.scan(chrome.card)
            m.card = chrome.card
        assert chrome.card == m.card, "Chrome has another key: it would have to be linked again"
        site.posts.clear()
        chrome.context.clear_cookies()
        chrome.page.goto(f"{site.origin}/login")
        pending = agent.call_async("fill_in_my_browser", url=f"{site.origin}/login", fill="login", reason="Reading your invoices.", account=USERNAME)
        phone.decide(phone.wait_for("fill", origin=site.origin, timeout=60)["id"])
        chrome.page.wait_for_url("**/home", timeout=60000)
        assert agent.text(pending).startswith("filled") and [p for p, _ in site.posts] == ["/login", "/login/totp"], site.posts
        said(f"{where}: signed the linked Chrome in")
    finally:
        agent.close()
        if getattr(m, "chrome", None):
            m.chrome.close()
            m.chrome = None


def allowed_phones() -> list[str]:
    return [a["name"] for a in json.loads((CONFIG / "update.json").read_text())["approvers"]]


def pair_at_the_computer(phone: w.VirtualPhone) -> str:
    """What `agent-auth pair` runs once the person gave their password, and the phone scanning the code."""
    said = w.as_agent(f"PATH=/nowhere:/usr/bin:/bin {w.B} pair 2>&1", check=False).stdout  # no password here: it only says what it would run
    settings = json.loads((CONFIG / "update.json").read_text())
    command = [settings["python"], "-I", "/opt/agent-auth/updater/updater.py", "pair"]
    assert "sudo " + " ".join(command) in said, said
    p = subprocess.Popen(command, cwd="/", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines, link = [], ""
    for line in p.stdout:
        lines.append(line)
        if line.startswith("agentauth://pair#"):
            link = line.strip()
            offer = json.loads(base64.urlsafe_b64decode(link.partition("#")[2] + "=="))
            # First somebody who knows all the broker knows, but has not seen this code.
            mine = {"device_id": "dev_mine", "name": "iPhone", "public_key": public_key_b64u(ec.generate_private_key(ec.SECP256R1())), "enc_public_key": "", "kind": "phone", "machine_id": ""}
            httpx.post(f"http://127.0.0.1:8787/v1/mailboxes/{offer['mailbox']}/pairing", headers={"Authorization": f"Bearer {offer['device_token']}"},
                       json={**mine, "proof": proof(new_secret(), **mine)}, trust_env=False).raise_for_status()
        elif line.startswith("broker: Rejected"):
            assert len(allowed_phones()) == 2
            phone.pair(link)
    assert p.wait(60) == 0 and any("\u2588" in line for line in lines), "".join(lines)
    return "".join(lines)


def trusted_phones(m: Machine, phone: w.VirtualPhone) -> None:
    """A phone may approve updates once another one confirmed it, or once it is paired at the computer. Nothing else is asked."""
    assert len(allowed_phones()) == 1
    second, third = (w.VirtualPhone(n, w.free_port(), m.ca, "cd" * 32, push="apns") for n in ("second", "third"))
    w.pair_phone(second)  # the broker's own way, which the updater does not hear of
    assert len(allowed_phones()) == 1
    grant = subprocess.Popen(["sudo", "-H", "-u", w.SERVICE, w.B, "devices", "--grant", second.state()["device_id"]], cwd="/",
                             stdout=open(w.OUT / "grant.log", "w"), stderr=subprocess.STDOUT)
    phone.scan(second.card())
    phone.decide(phone.wait_for("transfer", timeout=60)["id"])
    assert grant.wait(60) == 0, (w.OUT / "grant.log").read_text()
    if not SERVICES:
        w.run([json.loads((CONFIG / "update.json").read_text())["python"], "-I", "/opt/agent-auth/updater/updater.py", "run"])
    w.until(lambda: len(allowed_phones()) == 2, 60, "the updater to take up the second phone")
    assert second.admin("updates.status", interactive=True)["result"]["you_may"]
    said("a second phone may approve updates once the first one confirmed it")
    out = pair_at_the_computer(third)
    assert "may approve updates of this computer" in out and len(allowed_phones()) == 3, out
    said("a phone paired at the computer may approve updates, from the same scan")
    for p in (second, third):
        w.as_service("devices", "--remove", p.state()["device_id"])
        if not SERVICES:
            w.run([json.loads((CONFIG / "update.json").read_text())["python"], "-I", "/opt/agent-auth/updater/updater.py", "run"])
        p.close()
    w.until(lambda: len(allowed_phones()) == 1, 60, "the updater to take the removed phones off")
    said("phones that are removed may not approve updates any more")


def main() -> None:
    assert os.geteuid() == 0
    expect_a_step_within(600)
    shutil.rmtree(w.WORK, ignore_errors=True)
    w.OUT.mkdir(parents=True)
    w.WORK.chmod(0o755)
    for user in (w.AGENT, w.PHONE_USER):
        w.ensure_user(user)
    if not w.MAC and any(os.environ.get(v, "").startswith("/root/") for v in w.CA_VARS):
        w.normalise_ca_env()
    w.map_host()
    # The phone's account cannot look into the home folder this checkout may be in.
    (w.WORK / "bin").mkdir()
    shutil.copy(os.path.realpath(shutil.which("node")), w.WORK / "bin/node")
    os.environ["PATH"] = f"{w.WORK}/bin:{os.environ['PATH']}"
    w.PHONE_BUNDLE = shutil.copy(w.PHONE_BUNDLE, w.WORK / "phone.mjs")
    with open("/etc/hosts", "a") as f:
        f.write("127.0.0.1 api.push.apple.com api.sandbox.push.apple.com\n")
    old, new = tree("old", OLD), tree("new")
    m, site, key_site = Machine(), Site(), Site()  # one with a password and a code, one with a passkey only

    # The install in use.
    p8 = w.WORK / f"AuthKey_{KEY_ID}.p8"
    p8.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    p8.chmod(0o644)
    m.install(old, "--relay-apns-key", str(p8), "--relay-apns-team", TEAM)
    phone = w.VirtualPhone("phone", w.free_port(), m.ca, DEVICE_TOKEN, push="apns")
    out, _ = w.pair_phone(phone)
    assert "Paired with" in out, out
    key = ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    cred = "b64." + base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("=")
    login = {"username": USERNAME, "password": PASSWORD, "totp": "JBSWY3DPEHPK3PXP"}
    items = [
        {"type": 1, "name": "work", "login": {**login, "uris": [{"uri": f"{site.origin}/login"}]}},
        {"type": 1, "name": "key", "login": {"username": USERNAME, "uris": [{"uri": f"{key_site.origin}/signin"}], "fido2Credentials": [fido_entry(key, cred, "12", rp="localhost")]}},
        *({"type": 1, "name": f"site {i}", "login": {**login, "uris": [{"uri": f"https://site{i}.example/login"}]}} for i in range(50)),
    ]
    sites = [a for o in (site.origin, key_site.origin, *(f"https://site{i}.example" for i in range(50))) for a in ("--site", o)]
    w.as_service("vault", "import", "-", "--format", "bitwarden", "--yes", *sites, input=json.dumps({"encrypted": False, "items": items}))
    assert w.as_service("vault", "list").stdout.count("example") == 50
    m.restart()
    phone.admin("prompts.set", {"answer_within_s": 900}, write=True)
    w.write_service_file("links.json", json.dumps([{"login": "https://signin.site1.example", "address": "https://accounts.site1.example", "scope": "code", "at": 1}], indent=2))
    was_loaded = Path(w.as_agent(f"{w.B} chrome path").stdout.strip().splitlines()[-1])
    sign_ins(m, site, key_site, phone, "the old version")
    before = holds()

    if w.MAC:
        m.cut_off_early(new)
        assert not left_beside()
        same(before, holds(), "interrupted while the broker was being stopped")

    # Interrupted twice while it puts the new version into service, as an impatient person does.
    m.cut_off(new, signal.SIGINT, signal.SIGINT)
    assert not Path("/opt/agent-auth/versions").exists() and not left_beside()
    m.after_install()
    same(before, holds(), "interrupted twice")

    # A new version that does not work: the one in use has to be back by itself.
    if SERVICES:
        broken = {"relay": "services/relay/src/agent_auth_relay/app.py", **({"broker": "src/agent_auth/daemon.py"} if w.MAC else {})}
        if w.MAC:  # as an agent could: files of its own that even root cannot write to
            w.as_agent(f"/usr/bin/chflags uchg {CONFIG}/client.token {CONFIG}/browser.token")
        for what, file in broken.items():
            bad = tree(f"bad-{what}")
            text = (bad / file).read_text()
            # Only when it is started: the build imports it, and would refuse it there. The broker has opened its port by then.
            (bad / file).write_text(re.sub(r"^((?:def main|async def _startup)\(.*\n)", r"\1    raise SystemExit('broken on purpose')\n", text, count=1, flags=re.M))
            assert (bad / file).read_text() != text
            out = m.install(bad, check=False)
            assert f"new version's {what} does not answer" in out and "back in place" in out, out[-2000:]
            assert not Path("/opt/agent-auth/versions").exists() and not left_beside()
            same(before, holds(), f"a new version whose {what} does not start was taken out again")
        sign_ins(m, site, key_site, phone, "after a new version that did not work")
        before = holds()
    else:
        print("--  no systemd or launchd here: a relay or broker that does not start is not tried")

    # A power cut at that point, then the upgrade, with the code the phone shows.
    m.cut_off(new, signal.SIGKILL)
    assert left_beside() == ["agent-auth.installing", "agent-auth.kept", "agent-auth.previous"], left_beside()
    owner = json.loads((w.S_HOME / "devices.json").read_text())
    public_key = re.search(r'"public_key": ?"([^"]+)"', json.dumps(owner))[1]
    out = m.install(new, "--updates-from", key_code(public_key))
    assert not SERVICES or "NOT FINISHED" not in out, out[-2000:]
    assert "was cut off" in out and "back in place" in out and not left_beside(), out[-2000:]
    same(before, holds(), "upgraded, after a power cut in the middle of it")
    assert (was_loaded / "manifest.json").exists(), f"Chrome loaded the extension from {was_loaded}, which is gone"
    said("the folder Chrome loaded the extension from is still there")
    sign_ins(m, site, key_site, phone, "upgraded")
    status = phone.admin("updates.status")["result"]
    assert "NOT SET UP" not in json.dumps(status).upper() and (CONFIG / "update.json").exists() and all(u.exists() for u in UPDATER), status
    said("upgraded: updates from the phone are switched on, and the phone sees them")
    trusted_phones(m, phone)
    before = holds()

    # And back, by hand.
    if w.MAC:
        w.run(["launchctl", "bootout", "system/com.agentauth.updater"])
    elif SERVICES:
        w.run(["systemctl", "disable", "--now", "agent-auth-updater.path", "agent-auth-updater.service"], check=False)
    for f in (*UPDATER, CONFIG / "update.json"):
        f.unlink()
    m.install(old)
    assert not Path("/opt/agent-auth/versions").exists()
    same(before, holds(), "back on the old version")
    sign_ins(m, site, key_site, phone, "back on the old version")
    phone.close()
    print("all good")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        show_logs()
        raise

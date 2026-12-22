"""The daemon as a process: started twice, stopped mid-login, killed, and its browser killed under it.

A real `agent-auth serve` in a home of its own, driving a real Chromium.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import signal
import subprocess
import sys
import time

import httpx
import pytest

from conftest import chromium_path, playwright_browsers_for
from fakesite import Site
from roughnet import free_port

pytestmark = [
    pytest.mark.browser,
    pytest.mark.skipif(chromium_path() is None, reason="no Chromium available"),
    pytest.mark.skipif(not sys.platform.startswith("linux"), reason="looks processes up in /proc"),
]


def children(pid: int) -> list[int]:
    out, todo = [], [pid]
    parents: dict[int, list[int]] = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{p}/stat") as f:
                parents.setdefault(int(f.read().rsplit(")", 1)[1].split()[1]), []).append(int(p))
        except OSError:
            continue
    while todo:
        found = parents.get(todo.pop(), [])
        out += found
        todo += found
    return out


def command(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline") as f:
            return f.read().replace("\0", " ")
    except OSError:
        return ""


class Machine:
    def __init__(self, home):
        self.home, self.port = home, free_port()
        self.env = {**os.environ, "AGENT_AUTH_HOME": str(home), "AGENT_AUTH_PORT": str(self.port), "AGENT_AUTH_CHANNEL": "chromium",
                    "AGENT_AUTH_SYSTEM_CONFIG": str(home.parent / "no-system-config")}
        self.procs: list[subprocess.Popen] = []
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", trust_env=False, timeout=60)

    def python(self, code: str, **kw) -> subprocess.Popen:
        return subprocess.Popen([sys.executable, "-c", code], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)

    def serve(self) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-m", "agent_auth", "serve"], env=self.env, stdout=open(self.home.parent / "daemon.log", "a"), stderr=subprocess.STDOUT
        )
        self.procs.append(proc)
        return proc

    def up(self, timeout=30) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.http.get("/health")  # its first request is what makes the daemon write its token
                token = (self.home / "daemon.token").read_text()
                r = self.http.get("/health", headers={"Authorization": f"Bearer {token}"})
                if r.status_code == 200:
                    self.http.headers["Authorization"] = f"Bearer {token}"
                    return r.json()
            except (OSError, httpx.HTTPError):
                pass
            time.sleep(0.1)
        raise AssertionError("the daemon did not come up:\n" + (self.home.parent / "daemon.log").read_text()[-2000:])

    def daemons(self) -> list[int]:
        """Every daemon on this port, however it was started."""
        found = []
        for p in filter(str.isdigit, os.listdir("/proc")):
            if "agent_auth serve" in command(int(p)):
                try:
                    with open(f"/proc/{p}/environ") as f:
                        if f"AGENT_AUTH_PORT={self.port}\0" in f.read():
                            found.append(int(p))
                except OSError:
                    continue
        return found

    def close(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
        for pid in self.daemons():
            os.kill(pid, signal.SIGKILL)


@pytest.fixture
def machine(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    # The browser is the one Playwright already has here; nothing to download.
    from importlib.metadata import version

    (home / ".chromium").write_text(version("playwright") + "\n")
    m = Machine(home)
    m.env.update(playwright_browsers_for(tmp_path))
    yield m
    m.close()


@pytest.fixture
def site():
    s = Site()
    yield s
    s.close()


def test_agents_starting_together_get_one_daemon(machine):
    """Four agents opened at once on a fresh machine, each starting the daemon."""
    code = "from agent_auth import auth_headers; from agent_auth.ensure import ensure_daemon; h = auth_headers(); ensure_daemon(); print(h['Authorization'])"
    procs = [machine.python(code) for _ in range(4)]
    outs = [p.communicate(timeout=60)[0].strip() for p in procs]
    try:
        assert [p.returncode for p in procs] == [0] * 4, outs
        assert len(set(outs)) == 1 and len(outs[0]) > 20  # all four hold the token the daemon accepts
        machine.up()
        time.sleep(0.5)
        log = (machine.home / "daemon.log").read_text()
        assert log.count("Application startup complete") == 1, log
    finally:
        machine.close()


def test_a_browser_that_dies_is_replaced(machine, site):
    daemon = machine.serve()
    machine.up()
    url = {"url": site.origin + "/home"}
    assert "Welcome back" in machine.http.post("/sessions/s/browse", json=url).json()["text"]
    browsers = [p for p in children(daemon.pid) if "--user-data-dir" in command(p) and "--type=" not in command(p)]
    assert browsers
    for pid in browsers:
        os.kill(pid, signal.SIGKILL)
    time.sleep(0.5)
    r = machine.http.post("/sessions/s/browse", json=url)
    assert r.status_code == 200 and "Welcome back" in r.json()["text"], r.text


def test_a_page_that_crashes_is_replaced(machine, site):
    daemon = machine.serve()
    machine.up()
    url = {"url": site.origin + "/home"}
    machine.http.post("/sessions/s/browse", json=url)
    for pid in children(daemon.pid):
        if "--type=renderer" in command(pid):
            os.kill(pid, signal.SIGKILL)
    time.sleep(0.5)
    r = machine.http.post("/sessions/s/browse", json=url)
    assert r.status_code == 200 and "Welcome back" in r.json()["text"], r.text


def test_a_killed_daemon_leaves_its_sessions_usable(machine, site):
    daemon = machine.serve()
    machine.up()
    url = {"url": site.origin + "/home"}
    machine.http.post("/sessions/s/browse", json=url)
    daemon.kill()
    daemon.wait()
    machine.serve()
    machine.up()
    r = machine.http.post("/sessions/s/browse", json=url)
    assert r.status_code == 200 and "Welcome back" in r.json()["text"], r.text


def test_a_stop_does_not_wait_for_what_is_open(machine):
    daemon = machine.serve()
    machine.up()
    token = "b" * 40
    (machine.home / "browser.token").write_text(token)
    with concurrent.futures.ThreadPoolExecutor() as pool:
        headers = {"Authorization": f"Bearer {token}"}
        # The extension's long poll, always open on a real machine.
        parked = pool.submit(lambda: httpx.get(f"http://127.0.0.1:{machine.port}/browser/agent-fill/next?wait=25",
                                               headers=headers, timeout=40, trust_env=False))
        time.sleep(1)
        assert not parked.done()
        started = time.monotonic()
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(20)
        assert time.monotonic() - started < 8
        parked.exception(20)


def test_a_boot_service_waits_for_the_one_already_running_and_then_takes_over(machine):
    """launchd starts its copy again whenever it exits, every ten seconds. One was found at 161,105 starts."""
    first = machine.serve()
    machine.up()
    standby = subprocess.Popen([sys.executable, "-m", "agent_auth", "serve", "--wait"], env=machine.env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    machine.procs.append(standby)
    time.sleep(2.5)
    assert standby.poll() is None and first.poll() is None
    first.terminate()
    first.wait(20)
    machine.up()
    assert standby.poll() is None


def test_agents_wait_for_the_boot_service_before_starting_a_broker(tmp_path, monkeypatch):
    """A broker started by an agent's tools keeps the boot service out for as long as it lives."""
    from agent_auth import ensure, separate

    class Installed:
        def is_service_process(self):
            return False

    plist = tmp_path / "com.agentauth.broker.plist"
    plist.touch()
    started, answers = [], iter([False, False, True])
    monkeypatch.setattr(ensure, "BOOT_SERVICE", plist)
    monkeypatch.setattr(ensure.time, "sleep", lambda s: None)
    monkeypatch.setattr(ensure, "daemon_ok", lambda: next(answers, True))
    monkeypatch.setattr(separate, "load", lambda: Installed())
    monkeypatch.setattr(ensure, "_start_as_service_user", started.append)
    ensure.ensure_daemon()
    assert started == []

    # It never comes: better one started by hand than none.
    monkeypatch.setattr(ensure, "daemon_ok", lambda: False)
    monkeypatch.setattr(ensure, "BOOT_SERVICE_WAIT_S", 0.05)
    ensure.ensure_daemon()
    assert len(started) == 1


def test_a_long_log_is_cut_back(tmp_path):
    from agent_auth.files import trim_log

    log = tmp_path / "daemon.log"
    log.write_bytes(b"x" * 3000 + b"the end\n")
    with open(log, "a") as held:  # the daemon's own output goes on into the same file
        trim_log(log, 1000)
        held.write("after\n")
    assert log.read_text() == "after\n"
    assert (tmp_path / "daemon.log.1").read_bytes().endswith(b"the end\n")
    trim_log(log, 1000)
    assert log.read_text() == "after\n"


def test_an_agents_tools_start_the_daemon_again(machine):
    """The daemon goes while an agent is running: its next call brings it back."""
    machine.serve()
    machine.up()
    code = (
        "import sys\nsys.stderr = open('/dev/null', 'w')\nfrom agent_auth import mcp_server as m\nprint(m.list_sessions(), flush=True)\nsys.stdin.readline()\nprint(m.list_sessions(), flush=True)"
    )
    agent = machine.python(code, stdin=subprocess.PIPE)
    assert agent.stdout.readline().strip() == "No sessions yet."
    machine.procs[0].terminate()
    machine.procs[0].wait(20)
    out, _ = agent.communicate("\n", timeout=60)
    assert out.strip() == "No sessions yet.", out


def test_a_site_that_cannot_be_reached_is_said_in_words(machine):
    machine.serve()
    machine.up()
    dead = f"https://localhost:{free_port()}/login?token=secret"
    r = machine.http.post("/sessions/s/browse", json={"url": dead})
    assert r.status_code == 502, r.text
    assert "Could not open https://localhost" in r.json()["detail"] and "secret" not in r.text


def test_a_policy_file_with_a_mistake_is_said_and_mending_it_is_enough(machine):
    (machine.home / "policy.toml").write_text("[default\n")
    machine.serve()
    machine.up()
    r = machine.http.get("/accounts")
    assert r.status_code == 503 and "policy" in r.json()["detail"], r.text
    (machine.home / "policy.toml").write_text("")
    assert machine.http.get("/accounts").status_code == 200


def test_an_upgraded_playwright_gets_its_own_browser(machine, tmp_path, monkeypatch):
    """An install from before the marker named a version holds a Chromium the new Playwright cannot drive."""
    from types import SimpleNamespace

    from agent_auth import daemon

    ran = []
    monkeypatch.setattr(daemon, "ensure_home", lambda: machine.home)
    monkeypatch.setattr(daemon.subprocess, "Popen", lambda cmd, **kw: ran.append(cmd) or SimpleNamespace(wait=lambda: 0))
    daemon._ensure_chromium()
    assert ran == []
    (machine.home / ".chromium").write_text("ok\n")
    daemon._ensure_chromium()
    daemon._ensure_chromium()
    assert len(ran) == 1


async def test_stopping_ends_a_browser_download(tmp_path, monkeypatch):
    """It takes minutes, in a thread the process waits for before it exits."""
    import asyncio

    from agent_auth import daemon

    fake = tmp_path / "python"  # stands in for `python -m playwright install`, which starts a program of its own
    fake.write_text("#!/bin/sh\nsleep 60 &\necho $! > \"$0.child\"\nwait\n")
    fake.chmod(0o755)
    monkeypatch.setattr(daemon, "ensure_home", lambda: tmp_path)
    monkeypatch.setattr(daemon.sys, "executable", str(fake))
    monkeypatch.setattr(daemon, "_stopping", False)
    fetching = asyncio.create_task(asyncio.to_thread(daemon._ensure_chromium))
    child = tmp_path / "python.child"
    while not (child.exists() and child.read_text().strip()):
        await asyncio.sleep(0.05)
    daemon._stop_download()
    with pytest.raises(subprocess.CalledProcessError):
        await asyncio.wait_for(fetching, 3)
    await asyncio.sleep(0.2)
    assert "sleep" not in command(int(child.read_text()))
    assert not (tmp_path / ".chromium").exists()
    with pytest.raises(RuntimeError, match="stopping"):  # nor does one start now
        daemon._ensure_chromium()


def test_changes_to_the_device_list_do_not_undo_each_other(tmp_path):
    from agent_auth.approvals import signing
    from agent_auth.approvals.devices import DeviceRegistry

    path = tmp_path / "devices.json"
    key = signing.public_key_b64u(signing.generate_private_key())

    def add(i):
        registry = DeviceRegistry(path)
        registry.add(f"dev_{i}", f"n{i}", key, key)
        registry.rename(f"dev_{i}", f"renamed {i}")

    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        list(pool.map(add, range(24)))
    rows = json.loads(path.read_text())
    assert len(rows) == 24 and all(r["nickname"].startswith("renamed") for r in rows)
    assert sum(r["root"] for r in rows) == 1


def test_an_audit_log_cut_off_mid_line_goes_on(tmp_path):
    from agent_auth.audit.log import AuditLog

    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("one")
    with open(tmp_path / "audit.jsonl", "a") as f:
        f.write('{"event":"tw')
    log.append("three")
    assert [r["event"] for r in log.tail()] == ["one", "three"]
    assert log.verify() == (False, 1)  # it is still reported: the log cannot tell a crash from tampering


async def test_a_browser_cleaned_out_of_the_cache_is_fetched_again(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from agent_auth import daemon

    calls = []

    async def launch(path, **kw):
        calls.append("launch")
        if calls.count("launch") == 1:
            raise RuntimeError("Executable doesn't exist at /somewhere\n╔═══ run playwright install ═══╗")
        return "a browser"

    async def fetch():
        calls.append("fetch" if not (tmp_path / ".chromium").exists() else "have")

    (tmp_path / ".chromium").write_text("1.0\n")
    monkeypatch.setattr(daemon, "HOME", tmp_path)
    monkeypatch.setattr(daemon, "pw", SimpleNamespace(chromium=SimpleNamespace(launch_persistent_context=launch)))
    monkeypatch.setattr(daemon, "_have_chromium", fetch)
    monkeypatch.setenv("AGENT_AUTH_CHANNEL", "chromium")
    assert await daemon._launch_isolated(tmp_path / "p", headless=True) == "a browser"
    assert calls == ["have", "launch", "fetch", "launch"]


async def test_an_installed_broker_starts_its_browser_once_before_anyone_needs_it(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from agent_auth import daemon, separate

    did = []

    async def goto(url):
        did.append(url)

    async def close():
        did.append("closed")

    async def launch(path, *, headless):
        path.mkdir()
        did.append(path.name)
        return SimpleNamespace(pages=[SimpleNamespace(goto=goto)], close=close)

    monkeypatch.setattr(daemon, "ensure_home", lambda: tmp_path)
    monkeypatch.setattr(daemon, "_launch_isolated", launch)
    await daemon._warm_browser()
    assert did == []  # not where the daemon is only one program among the user's own
    monkeypatch.setattr(separate, "load", lambda: SimpleNamespace(is_service_process=lambda: True))
    await daemon._warm_browser()
    assert did == [".warm-up", "about:blank", "closed"] and not (tmp_path / ".warm-up").exists()

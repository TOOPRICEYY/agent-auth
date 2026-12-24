"""The relay as a service: what it saves, where it will listen, and how pairing finds it.

Needs services/relay installed (pip install -e services/relay).
"""

from __future__ import annotations

import base64
import json
import plistlib
import stat
import threading
import time
from pathlib import Path

import httpx
import pytest

relay_app = pytest.importorskip("agent_auth_relay.app")

from agent_auth_relay.store import Store  # noqa: E402

from agent_auth import admin, relay_service, state  # noqa: E402
from ports import free_port  # noqa: E402


# --- the relay itself ----------------------------------------------------------


def test_mailboxes_survive_a_restart_and_tokens_are_never_written(tmp_path):
    path = tmp_path / "relay" / "mailboxes.json"
    first = Store(path)
    box, broker_token, device_token = first.create()
    box.push_provider, box.push_target = "expo", "ExponentPushToken[x]"
    first.save()

    again = Store(path).get(box.id)
    assert again is not None
    assert again.role(broker_token) == "broker" and again.role(device_token) == "device"
    assert (again.push_provider, again.push_target) == ("expo", "ExponentPushToken[x]")
    on_disk = path.read_text()
    assert broker_token not in on_disk and device_token not in on_disk
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_store_without_a_path_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Store().create()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "100.65.210.52", "fd7a:115c:a1e0::1"])
def test_loopback_and_tailnet_addresses_are_accepted(monkeypatch, host):
    monkeypatch.setenv("RELAY_HOST", host)
    monkeypatch.delenv("RELAY_PUBLIC", raising=False)
    assert relay_app.bind_host() == host


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", "203.0.113.9", "localhost"])
def test_any_other_address_is_refused_unless_said_in_so_many_words(monkeypatch, host):
    monkeypatch.setenv("RELAY_HOST", host)
    monkeypatch.delenv("RELAY_PUBLIC", raising=False)
    with pytest.raises(SystemExit):
        relay_app.bind_host()
    if host != "localhost":
        monkeypatch.setenv("RELAY_PUBLIC", "1")
        assert relay_app.bind_host() == host


def test_the_admin_token_is_read_from_a_file_and_an_empty_one_refuses(tmp_path, monkeypatch):
    token = tmp_path / "admin.token"
    token.write_text("s3cret\n")
    monkeypatch.setenv("RELAY_ADMIN_TOKEN_FILE", str(token))
    monkeypatch.setenv("RELAY_ADMIN_TOKEN", "from-the-environment")
    assert relay_app.load_admin_token() == "s3cret"
    token.write_text("")
    with pytest.raises(SystemExit):
        relay_app.load_admin_token()


# --- service definitions ---------------------------------------------------------


def _env(tmp_path):
    return relay_service.relay_env(port=8787, state=tmp_path / "mailboxes.json", token_file=tmp_path / "admin.token", push="none")


def test_the_launchd_job_runs_as_the_relay_account_on_loopback_and_holds_no_secret(tmp_path):
    text = relay_service.launchd_plist(["/opt/agent-auth/venv/bin/agent-auth-relay"], _env(tmp_path), log=tmp_path / "relay.log", user="_agentauthrelay")
    job = plistlib.loads(text.encode())
    assert job["UserName"] == "_agentauthrelay"
    assert job["RunAtLoad"] is True and job["KeepAlive"] is True
    assert job["ProgramArguments"] == ["/opt/agent-auth/venv/bin/agent-auth-relay"]
    env = job["EnvironmentVariables"]
    assert env["RELAY_HOST"] == "127.0.0.1"
    assert "RELAY_ADMIN_TOKEN" not in env and env["RELAY_ADMIN_TOKEN_FILE"].endswith("admin.token")
    assert "UserName" not in plistlib.loads(relay_service.launchd_plist(["x"], _env(tmp_path), log=tmp_path / "l", user=None).encode())


def test_the_systemd_unit_runs_as_the_relay_account_sandboxed(tmp_path):
    text = relay_service.systemd_unit(["/opt/agent-auth/venv/bin/agent-auth-relay"], _env(tmp_path), state_dir=tmp_path, user="agentauthrelay")
    assert "User=agentauthrelay" in text and "NoNewPrivileges=yes" in text and f"ReadWritePaths={tmp_path}" in text
    assert 'Environment="RELAY_HOST=127.0.0.1"' in text and "Restart=always" in text
    assert "RELAY_ADMIN_TOKEN=" not in text
    assert "User=" not in relay_service.systemd_unit(["x"], _env(tmp_path), state_dir=tmp_path, user=None)


# --- HTTPS through Tailscale -------------------------------------------------------


def _fake_tailscale(tmp_path, monkeypatch, *, state="Running", certs=True, funnel=False, serve_fails=False):
    log = tmp_path / "tailscale.log"
    name = "mini.tail1234.ts.net"
    status = {"BackendState": state, "Self": {"DNSName": name + "."}, "CertDomains": [name] if certs else None}
    serve_status = {"AllowFunnel": {f"{name}:8443": True}} if funnel else {}
    exe = tmp_path / "tailscale"
    exe.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> {log}\n'
        f"if [ \"$1\" = status ]; then echo '{json.dumps(status)}'; exit 0; fi\n"
        f"if [ \"$1 $2\" = 'serve status' ]; then echo '{json.dumps(serve_status)}'; exit 0; fi\n"
        + ("echo 'serve is not enabled on your tailnet' >&2; exit 1\n" if serve_fails else "exit 0\n")
    )
    exe.chmod(0o755)
    monkeypatch.setenv("AGENT_AUTH_TAILSCALE", str(exe))
    return log


def test_the_front_is_https_on_the_tailnet_name_pointing_at_loopback(tmp_path, monkeypatch):
    log = _fake_tailscale(tmp_path, monkeypatch)
    assert relay_service.front(8787, 8443) == "https://mini.tail1234.ts.net:8443"
    assert "serve --bg --https=8443 http://127.0.0.1:8787" in log.read_text()


@pytest.mark.parametrize(
    "kwargs, says",
    [
        ({"state": "NeedsLogin"}, "not connected"),
        ({"certs": False}, "HTTPS Certificates"),
        ({"serve_fails": True}, "serve is not enabled"),
        ({"funnel": True}, "Funnel"),
    ],
)
def test_what_is_missing_is_said_in_words(tmp_path, monkeypatch, kwargs, says):
    log = _fake_tailscale(tmp_path, monkeypatch, **kwargs)
    with pytest.raises(relay_service.RelayProblem, match=says):
        relay_service.front()
    if "state" in kwargs or "certs" in kwargs:
        assert "serve --bg" not in log.read_text()  # nothing was changed before the refusal


def test_tailscale_is_never_looked_up_on_path(tmp_path, monkeypatch):
    planted = tmp_path / "tailscale"
    planted.write_text("#!/bin/sh\nexit 0\n")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.delenv("AGENT_AUTH_TAILSCALE", raising=False)
    assert relay_service.find_tailscale() != str(planted)


# --- pairing with no arguments -------------------------------------------------------


@pytest.fixture
def running_relay(tmp_path, monkeypatch):
    import uvicorn

    monkeypatch.setenv("RELAY_ADMIN_TOKEN", "admin-token")
    monkeypatch.setenv("RELAY_PUSH", "none")
    port = free_port()
    store = Store(tmp_path / "mailboxes.json")
    server = uvicorn.Server(uvicorn.Config(relay_app.create_app(store), host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    assert relay_service.wait_healthy(f"http://127.0.0.1:{port}", 10)
    yield port, store
    server.should_exit = True
    thread.join(5)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(admin, "ensure_home", lambda: home)
    return home


def _offer(text: str) -> dict:
    uri = next(line for line in text.splitlines() if line.startswith("agentauth://pair#"))
    raw = uri.split("#", 1)[1]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


def _install(home: Path, port: int, url: str | None = "https://mini.tail1234.ts.net:8443"):
    (home / relay_service.USER_CONFIG_NAME).write_text(json.dumps({"port": port, **({"url": url} if url else {})}))
    (home / relay_service.TOKEN_NAME).write_text("admin-token")


def test_the_relay_says_whether_a_broker_takes_its_calls(running_relay):
    """The updater keeps a new version only if this is so again: without it no phone can reach the computer."""
    port, store = running_relay
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as http:
        box = http.post("/v1/mailboxes", headers={"Authorization": "Bearer admin-token"}).json()
        ask = lambda token: http.get(f"/v1/mailboxes/{box['mailbox_id']}/admin", headers={"Authorization": f"Bearer {token}"}).status_code  # noqa: E731
        assert ask(box["device_token"]) in (401, 403) and http.get("/healthz").json()["broker"] is False
        assert ask(box["broker_token"]) == 204 and http.get("/healthz").json()["broker"] is True


def test_pair_with_no_arguments_uses_the_relay_on_this_computer(home, running_relay, capsys):
    port, store = running_relay
    _install(home, port)
    assert admin.pair(timeout_s=0) == 1  # nobody scans it; what matters is the offer

    offer = _offer(capsys.readouterr().out)
    assert offer["relay"] == "https://mini.tail1234.ts.net:8443"  # what the phone is told
    saved = state.load_relay_config(home)
    assert saved["base_url"] == "https://mini.tail1234.ts.net:8443"
    assert saved["local_url"] == f"http://127.0.0.1:{port}"  # the broker's own way in
    assert store.get(saved["mailbox_id"]) is not None

    # Again: the same mailbox, so a phone that is already paired keeps working.
    assert admin.pair(timeout_s=0) == 1
    assert state.load_relay_config(home)["mailbox_id"] == saved["mailbox_id"]


def test_another_phone_joins_through_the_relay_the_first_was_paired_with(home, running_relay, capsys):
    """`pair --relay URL` once, then "Add a phone" in an app, which runs `pair --start` and names no relay."""
    port, _ = running_relay
    url = f"http://127.0.0.1:{port}"
    admin.pair(url, "admin-token", timeout_s=0)
    first = _offer(capsys.readouterr().out)
    admin.pair(timeout_s=0)  # nor its token: the mailbox is there already
    again = _offer(capsys.readouterr().out)
    assert (again["relay"], again["mailbox"]) == (url, first["mailbox"])

    # A relay that was on this computer and is gone is still said to be missing.
    state.save_relay_config(home, {**state.load_relay_config(home), "local_url": url})
    assert admin.pair(timeout_s=0) == 1
    assert "No relay is installed" in capsys.readouterr().out


def test_pair_makes_a_new_mailbox_when_the_relay_has_forgotten_the_old_one(home, running_relay, capsys):
    port, store = running_relay
    _install(home, port)
    admin.pair(timeout_s=0)
    old = state.load_relay_config(home)["mailbox_id"]
    store._boxes.clear()  # a reinstalled relay
    admin.pair(timeout_s=0)
    new = state.load_relay_config(home)["mailbox_id"]
    assert new != old and store.get(new) is not None


def test_naming_a_relay_drops_the_loopback_address_saved_for_the_local_one(home, running_relay):
    port, _ = running_relay
    url = f"http://127.0.0.1:{port}"
    (home / relay_service.USER_CONFIG_NAME).write_text(json.dumps({"port": port, "url": url}))
    (home / relay_service.TOKEN_NAME).write_text("admin-token")
    admin.pair(timeout_s=0)
    assert state.load_relay_config(home)["local_url"] == url
    admin.pair(url, "admin-token", timeout_s=0)  # the same relay, now named as one elsewhere
    assert "local_url" not in state.load_relay_config(home)


def test_pair_says_what_to_do_when_there_is_no_relay_or_no_https_address(home, running_relay, capsys):
    assert admin.pair(timeout_s=0) == 1
    assert "agent-auth relay install" in capsys.readouterr().out
    _install(home, running_relay[0], url=None)
    assert admin.pair(timeout_s=0) == 1
    assert "no HTTPS address" in capsys.readouterr().out
    assert state.load_relay_config(home) is None  # nothing was created on the way


def test_a_plain_http_relay_is_warned_about(home, running_relay, capsys):
    port, _ = running_relay
    admin.pair(f"http://127.0.0.1:{port}", "admin-token", timeout_s=0)
    assert "plain http" in capsys.readouterr().err


def test_the_broker_talks_to_the_relay_over_loopback(home, running_relay, monkeypatch):
    port, _ = running_relay
    _install(home, port)
    admin.pair(timeout_s=0)
    seen = []
    monkeypatch.setattr(state, "RelayChannel", lambda base, *a, **k: seen.append(base))
    broker = state.load_broker(home)
    broker.approvals._channels  # built when first needed, from relay.json as it is then
    assert seen == [f"http://127.0.0.1:{port}"]


# --- checks -----------------------------------------------------------------------------


def test_check_reports_a_running_relay_and_a_missing_https_address(home, running_relay, monkeypatch):
    monkeypatch.delenv("AGENT_AUTH_TAILSCALE", raising=False)
    port, _ = running_relay
    _install(home, port, url=None)
    notes, problems = relay_service.check(relay_service.load(home))
    assert any("is running" in n for n in notes)
    assert any("no HTTPS address" in p for p in problems)

    _install(home, port, url=f"http://127.0.0.1:{port}")
    _, problems = relay_service.check(relay_service.load(home))
    assert any("not HTTPS" in p for p in problems)


def test_check_reports_push_that_was_set_up_and_is_off(tmp_path, monkeypatch):
    """The relay starts without its APNs key, and every phone stays silent. Someone has to say so."""
    import http.server

    said = {}

    class Healthz(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(said).encode())

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Healthz)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(relay_service.separate, "CONFIG_DIR", tmp_path / "etc")
    (tmp_path / "etc").mkdir()
    _install(tmp_path, server.server_port)
    config = relay_service.load(tmp_path)
    try:
        said.update(ok=True, push=["none"], push_failed=["apns"])
        assert "no phone rings" in relay_service.push_trouble(config)
        assert relay_service.push_trouble(config) in relay_service.check(config)[1]
        said.update(push_failed=[])
        assert relay_service.push_trouble(config) is None  # off because nobody asked for it
        del said["push_failed"]  # an older relay: only the installer's record tells
        (tmp_path / "etc" / "relay-apns").write_text("KEYID TEAM")
        assert "APNs key" in relay_service.push_trouble(config)
        said.update(push=["apns"])
        assert relay_service.push_trouble(config) is None
    finally:
        server.shutdown()


@pytest.mark.parametrize("key", [None, "", "not a key"])
def test_the_installers_check_refuses_an_apns_key_that_does_not_load(tmp_path, capsys, key):
    """Seen on a real Mac: `Unable to load PEM file ... MalformedFraming` in the relay's log, and no phone rang."""
    path = tmp_path / "AuthKey_ABCDEFGHIJ.p8"
    if key is not None:
        path.write_text(key)
    assert relay_service._main(["check-apns", "--key", str(path), "--team", "ABCDEFGHIJ"]) == 1
    assert "not a usable APNs key" in capsys.readouterr().err


@pytest.mark.parametrize("key", [None, "", "not a key"])
def test_a_relay_that_cannot_load_its_apns_key_says_so(tmp_path, monkeypatch, key):
    from fastapi.testclient import TestClient

    path = tmp_path / "AuthKey_ABC.p8"
    if key is not None:
        path.write_text(key)
    monkeypatch.setenv("RELAY_PUSH", "apns")
    for name, value in dict(KEY_FILE=str(path), KEY_ID="ABC", TEAM_ID="TEAM", TOPIC="x.y").items():
        monkeypatch.setenv(f"APNS_{name}", value)
    with TestClient(relay_app.create_app(Store(tmp_path / "m.json"))) as client:
        assert client.get("/healthz").json() == {"ok": True, "push": ["none"], "push_failed": ["apns"], "broker": False}


def test_check_reports_a_relay_that_is_down_and_funnel(home, tmp_path, monkeypatch):
    _fake_tailscale(tmp_path, monkeypatch, funnel=True)
    port = free_port()
    _install(home, port)
    _, problems = relay_service.check(relay_service.load(home))
    assert any("does not answer on http://127.0.0.1" in p for p in problems)
    assert any("Funnel" in p for p in problems)


def test_pair_start_prints_only_the_link_and_finishes_in_the_background(home, running_relay, tmp_path):
    """What the Mac app runs: the link comes back at once, and the device that
    then answers is recorded although the command has long returned."""
    import os
    import subprocess
    import sys

    import httpx

    from agent_auth import pairing as pairing_mod
    from agent_auth.approvals.devices import DeviceRegistry

    port, _ = running_relay
    _install(home, port)
    script = (
        "import sys; from pathlib import Path; from agent_auth import admin; "
        "admin.ensure_home = lambda: Path(sys.argv[1]); sys.exit(admin.pair(start_only=True, timeout_s=20))"
    )
    started = time.time()
    done = subprocess.run([sys.executable, "-c", script, str(home)], capture_output=True, text=True, timeout=15)
    assert done.returncode == 0 and time.time() - started < 10
    assert done.stdout.strip().startswith("agentauth://pair#") and len(done.stdout.strip().splitlines()) == 1
    offer = _offer(done.stdout)

    device = dict(device_id="dev_app", name="Phone", public_key="pk", enc_public_key="ek", kind="phone", machine_id="")
    proof = pairing_mod.proof(offer["secret"], **device)
    r = httpx.post(
        f"http://127.0.0.1:{port}/v1/mailboxes/{offer['mailbox']}/pairing",
        json={**device, "proof": proof},
        headers={"Authorization": f"Bearer {offer['device_token']}"},
        trust_env=False,
    )
    assert r.status_code == 202
    deadline = time.time() + 10
    while time.time() < deadline and DeviceRegistry(home / "devices.json").get("dev_app") is None:
        time.sleep(0.2)
    assert DeviceRegistry(home / "devices.json").get("dev_app") is not None


def test_a_new_pairing_ends_the_one_still_waiting(home, running_relay):
    """Start, abandon, start again (Done, then Start pairing in the Mac app): the
    first listener must not be left to take the answer meant for the second."""
    import os
    import subprocess
    import sys

    port, _ = running_relay
    _install(home, port)
    script = (
        "import sys; from pathlib import Path; from agent_auth import admin; "
        "admin.ensure_home = lambda: Path(sys.argv[1]); sys.exit(admin.pair(start_only=True, timeout_s=30))"
    )

    def start(after: int = 0) -> int:
        subprocess.run([sys.executable, "-c", script, str(home)], capture_output=True, text=True, timeout=15, check=True)
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                pid = int((home / "pairing.pid").read_text())
                if pid != after:
                    return pid
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        raise AssertionError("no new listener recorded itself")

    def alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    first = start()
    assert alive(first)
    second = start(after=first)
    try:
        assert alive(second)
        deadline = time.time() + 5
        while alive(first) and time.time() < deadline:
            time.sleep(0.1)
        assert not alive(first)
    finally:
        if alive(second):
            os.kill(second, 15)


def test_https_checks_trust_certifi_even_where_python_ships_no_certificates(monkeypatch):
    import ssl

    import certifi

    # As on python.org's macOS build before "Install Certificates": the default store is empty.
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", lambda self, purpose=None: None)
    context = relay_service.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.cert_store_stats()["x509_ca"] > 0 and certifi.where()

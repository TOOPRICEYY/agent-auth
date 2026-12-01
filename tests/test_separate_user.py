"""Separate-user mode: the pieces that can be checked without creating accounts.

The real thing (accounts, sudo, file ownership) is exercised by
tests/separate_user_e2e.sh, which CI runs as root.
"""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT, separate
from agent_auth.hardening import needs_admin


def test_no_config_means_same_user_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(separate, "CONFIG_DIR", tmp_path)
    assert separate.load() is None


def write_config(directory, **over):
    body = {"service_user": "agentauth", "binary": "/opt/agent-auth/bin/agent-auth", "port": 19876, **over}
    (directory / "client.json").write_text(json.dumps(body))


@pytest.mark.skipif(os.geteuid() == 0, reason="root owns the test files, so they look trusted")
def test_a_config_the_login_user_could_write_is_refused(tmp_path, monkeypatch):
    """It names the program to run as the broker. Only root may say that."""
    monkeypatch.setattr(separate, "CONFIG_DIR", tmp_path)
    write_config(tmp_path, binary="/tmp/evil")
    with pytest.raises(SystemExit, match="not owned by root"):
        separate.load()


def test_trust_needs_root_ownership_and_no_write_for_others(tmp_path, monkeypatch):
    write_config(tmp_path)
    path = tmp_path / "client.json"

    class Stat:
        def __init__(self, uid, mode):
            self.st_uid, self.st_mode = uid, mode

    def fake(owner, mode):
        monkeypatch.setattr(type(path), "stat", lambda self, **kw: Stat(owner, mode))
        return separate._trusted(path)

    assert fake(0, 0o100644) is True
    assert fake(1000, 0o100644) is False  # owned by a login user
    assert fake(0, 0o100664) is False  # group may write
    assert fake(0, 0o100646) is False  # anyone may write


def test_sudo_command_uses_the_service_home_and_fixed_binary():
    installed = separate.SeparateUser("agentauth", "/opt/agent-auth/bin/agent-auth", 19876)
    assert installed.sudo("serve") == ["sudo", "-H", "-u", "agentauth", "/opt/agent-auth/bin/agent-auth", "serve"]


def test_which_calls_need_the_admin_token():
    assert needs_admin("POST", "/sessions/demo/passkey")
    assert not needs_admin("GET", "/sessions/demo/passkey")
    assert not needs_admin("POST", "/sessions/demo/login")
    assert not needs_admin("POST", "/grants/revoke")  # ending approvals is always safe


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    return TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}")


def test_the_agents_token_does_not_open_an_admin_call(client):
    body = {"url": "https://a.example", "label": "work"}
    refused = client.post("/sessions/demo/passkey", json=body, headers=agent_auth.auth_headers())
    assert refused.status_code == 401 and "administrator" in refused.json()["detail"]
    assert agent_auth.admin_token() != agent_auth.daemon_token()
    # And the admin token is not accepted for ordinary calls either: one token, one job.
    assert client.get("/health", headers=agent_auth.admin_headers()).status_code == 401
    assert client.get("/health", headers=agent_auth.auth_headers()).status_code == 200


def test_doctor_sudo_checks_ignore_a_recently_typed_password(monkeypatch):
    # A cached sudo password from a moment ago must not read as "no password needed".
    import subprocess

    from agent_auth import doctor

    seen = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: seen.append(argv) or subprocess.CompletedProcess(argv, 1))
    doctor._sudo("true")
    assert seen[0][:3] == ["sudo", "-n", "-k"]

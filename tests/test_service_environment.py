"""What the broker's own account trusts about its surroundings (separate-user mode)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent_auth import browsers, separate


def test_root_only_names_the_first_changeable_part(tmp_path):
    program = tmp_path / "app" / "bin" / "browser"
    program.parent.mkdir(parents=True)
    program.write_text("#!/bin/sh\n")
    # Everything under tmp_path belongs to whoever runs the tests, or is world-writable above it.
    assert separate.root_only(program) is not None
    assert separate.root_only(tmp_path / "missing") is not None
    if os.geteuid() == 0 and not (Path("/usr").stat().st_mode & 0o022):
        assert separate.root_only(Path("/usr/bin/env")) is None


def test_same_user_mode_runs_whatever_browser_is_installed():
    assert browsers.unsafe_for_service("chrome") is None  # no separate-user install in tests


def test_the_service_account_refuses_a_browser_others_could_replace(tmp_path, monkeypatch):
    chrome = tmp_path / "Chrome.app" / "chrome"
    chrome.parent.mkdir()
    chrome.write_text("")
    os.chmod(tmp_path, 0o777)
    me = separate._current_user()
    monkeypatch.setattr(separate, "load", lambda: separate.SeparateUser(me, "/opt/agent-auth/bin/agent-auth", 19876))
    monkeypatch.setattr(browsers, "installed_path", lambda channel: chrome)
    assert "does not run it" in browsers.unsafe_for_service("chrome")
    monkeypatch.setattr(separate, "root_only", lambda path: None)
    assert browsers.unsafe_for_service("chrome") is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX accounts")
def test_the_service_account_ignores_HOME_from_its_caller(tmp_path):
    """sudo without -H keeps the caller's HOME; the daemon must not make a new broker in the agent's folder."""
    import json
    import pwd

    if os.geteuid() != 0:
        pytest.skip("the config must be root-owned to be believed")
    config = tmp_path / "etc"
    config.mkdir(mode=0o755)
    os.chmod(tmp_path, 0o755)
    for p in tmp_path.parents:
        if p.stat().st_uid != 0 or p.stat().st_mode & 0o022:
            pytest.skip("temporary folder is under one that others can write")
    me = pwd.getpwuid(os.geteuid())
    (config / "client.json").write_text(json.dumps({"service_user": me.pw_name, "binary": "/x", "port": 19999}))
    os.chmod(config / "client.json", 0o644)
    out = subprocess.run(
        [sys.executable, "-c", "import agent_auth, os; print(agent_auth.HOME); print(os.environ['HOME']); print(agent_auth.PORT)"],
        env={**os.environ, "AGENT_AUTH_SYSTEM_CONFIG": str(config), "HOME": str(tmp_path / "agents-folder"),
             "AGENT_AUTH_HOME": str(tmp_path / "agents-folder" / "x"), "AGENT_AUTH_PORT": "1"},
        capture_output=True, text=True, check=True,
    ).stdout.split()
    assert out == [str(Path(me.pw_dir) / ".agent-auth"), me.pw_dir, "19999"]

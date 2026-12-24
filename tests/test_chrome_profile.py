"""Whether Developer mode is on, read from Chrome's settings files."""

from __future__ import annotations

import json

import httpx
import pytest

from agent_auth import chrome_profile, native_host

ME = native_host.EXTENSION_ID


def profile(folder, name, *, on=None, has=False, secure=False):
    tree = {"extensions": {"ui": {} if on is None else {"developer_mode": on}, "settings": {ME: {"path": "/x"}} if has else {}}}
    d = folder / name
    d.mkdir()
    (d / "Preferences").write_text("{}" if secure else json.dumps(tree))
    if secure:
        (d / "Secure Preferences").write_text(json.dumps(tree))


@pytest.mark.parametrize("secure", [False, True])
def test_the_profile_that_has_the_extension_counts(tmp_path, secure):
    profile(tmp_path, "Default", on=False, secure=secure)
    profile(tmp_path, "Profile 1", on=True, has=True, secure=secure)
    assert chrome_profile.developer_mode(tmp_path, ME) is True


def test_off_unless_it_says_on(tmp_path):
    assert chrome_profile.developer_mode(tmp_path, ME) is None
    profile(tmp_path, "Default", has=True)
    assert chrome_profile.developer_mode(tmp_path, ME) is False
    profile(tmp_path, "Profile 1", on=True, has=True)
    assert chrome_profile.developer_mode(tmp_path, ME) is None  # two that may be the one, and they differ


@pytest.mark.parametrize("platform, args, where", [
    ("darwin", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --flag", "Library/Application Support/Google/Chrome"),
    ("darwin", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/tmp/my agent --x", "/tmp/my agent"),
    ("linux", "/opt/google/chrome/chrome", ".config/google-chrome"),
    ("linux", "/usr/bin/zsh", None),
])
def test_whose_settings(monkeypatch, tmp_path, platform, args, where):
    monkeypatch.setattr(chrome_profile.sys, "platform", platform)
    monkeypatch.setattr(chrome_profile.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(chrome_profile.os, "getppid", lambda: 50)
    monkeypatch.setattr(chrome_profile, "_command", lambda pid: (40, "/bin/sh x") if pid == 50 else (1, args))
    assert chrome_profile.data_dir() == (where and tmp_path / where)


@pytest.mark.parametrize("mode, told", [("on", True), ("off", False), ("", False)])
def test_the_extension_hears_of_new_files_only_with_developer_mode_on(monkeypatch, mode, told):
    monkeypatch.setattr(chrome_profile, "here", lambda i: mode)

    class Http:
        def get(self, path, params, **kw):
            assert params["developer"] == mode
            return httpx.Response(200, json={"status": "ok", "wish": None, "extension": "2"})

    assert ("extension" in native_host.handle({"type": "agent_next"}, Http())) is told

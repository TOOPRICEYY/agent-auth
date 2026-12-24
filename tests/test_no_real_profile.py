"""The daemon must never start a browser on a profile it did not create.

Doing so with automation flags destroyed the profile's cookies (see the
docstring of daemon/browsing.py). These tests pin the absence of that path.
"""

from pathlib import Path

import agent_auth.daemon as daemon


def test_isolated_unless_a_browser_was_attached(monkeypatch):
    assert daemon.browsing.ISOLATED is True  # the test environment sets no AGENT_AUTH_CDP


def test_every_persistent_launch_is_on_a_directory_under_our_home():
    source = "".join(part.read_text() for part in sorted(Path(daemon.__file__).parent.glob("*.py")))
    assert source.count("launch_persistent_context(") == 1
    assert "launch_persistent_context(str(path)" in source
    for caller in ("_launch_isolated(_profile(",):
        assert caller in source
    assert "user_data_dir" not in source and "executable_path" not in source


def test_profiles_live_under_agent_auth_home(tmp_path, monkeypatch):
    monkeypatch.setattr(daemon.browsing, "ensure_home", lambda: tmp_path)
    assert daemon.browsing._profile("demo") == tmp_path / "profiles" / "demo"

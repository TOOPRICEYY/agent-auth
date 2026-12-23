"""Where the agent may send the broker's browser, and what it may do while a login is running.

No browser is launched here: these are the checks that must refuse before one would be.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    monkeypatch.setattr(daemon, "HOME", tmp_path / "home")
    monkeypatch.setattr(daemon, "META_PATH", tmp_path / "home" / "meta.json")
    monkeypatch.setattr(daemon, "_broker_state", None)
    daemon._busy.clear()

    async def no_browser(*a, **k):
        raise AssertionError("a browser was opened for an address that should have been refused")

    monkeypatch.setattr(daemon, "_ctx_for", no_browser)
    return daemon


@pytest.fixture
def client(daemon):
    return TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}", headers=agent_auth.auth_headers())


NOT_WEB = [
    "file:///etc/passwd",
    "file:///home/me/.agent-auth/daemon.token",
    "javascript:document.title='x'",
    "JavaScript:alert(1)",
    "view-source:https://example.com",
    "chrome://settings",
    "data:text/html,<h1>x</h1>",
    "about:blank",
    "ftp://example.com/x",
    "http://example.com/plain",
    "https://",
    " file:///etc/passwd",
    "https://example.com/\njavascript:1",
]


@pytest.mark.parametrize("url", NOT_WEB)
def test_browse_opens_only_web_addresses(client, url):
    assert client.post("/sessions/demo/browse", json={"url": url}).status_code == 400


@pytest.mark.parametrize("url", NOT_WEB[:6])
def test_sign_in_and_login_open_only_web_addresses(client, url):
    assert client.post("/sessions/demo/sign-in", json={"url": url}).status_code == 400
    assert client.post("/sessions/demo/login", json={"url": url}).status_code == 400


def test_a_stored_default_address_is_checked_too(client, daemon):
    """meta.json is a file the agent can write in same-user mode; what it holds is not trusted either."""
    daemon._save_meta({"demo": {"url": "file:///etc/passwd"}})
    assert client.post("/sessions/demo/browse", json={}).status_code == 400


def test_web_addresses_pass(daemon):
    for url in ("https://example.com/a?b=1", "http://localhost:8000/x", "http://127.0.0.1:9/"):
        assert daemon._web_url(url) == url
    with pytest.raises(HTTPException):
        daemon._web_url("http://127.0.0.1.evil.example/")


def test_nothing_else_touches_a_session_during_a_login(client, daemon):
    with daemon._holding("demo", "a sign-in", secret=True):
        assert client.post("/sessions/demo/browse", json={"url": "https://example.com"}).status_code == 409
        assert client.post("/sessions/demo/sign-in", json={"url": "https://example.com"}).status_code == 409
        assert client.post("/sessions/demo/login", json={"url": "https://example.com"}).status_code in (409, 200)
        assert client.post("/sessions/demo/complete").status_code == 409
        assert client.delete("/sessions/demo").status_code == 409
    assert daemon._busy == {}


def test_a_second_login_on_the_same_session_is_refused(daemon):
    with daemon._holding("demo", "a sign-in", secret=True):
        with pytest.raises(HTTPException) as e:
            with daemon._holding("demo", "a sign-in", secret=True):
                pass
        assert e.value.status_code == 409
        with daemon._holding("other", "a sign-in", secret=True):  # each session has a browser of its own
            pass
    assert daemon._busy == {}


def test_attached_to_one_browser_a_login_holds_every_session(daemon, monkeypatch):
    monkeypatch.setattr(daemon, "ISOLATED", False)
    with daemon._holding("demo", "a sign-in", secret=True):
        with pytest.raises(HTTPException):
            daemon._refuse_busy("other")
    with daemon._holding("other", "another page load"):
        with pytest.raises(HTTPException):
            with daemon._holding("demo", "a sign-in", secret=True):
                pass


def test_a_login_wall_is_recognised_by_path_not_by_query(daemon):
    assert daemon._LOGIN_PATH.search("/login")
    assert daemon._LOGIN_PATH.search("/account/sign-in/")
    assert daemon._LOGIN_PATH.search("/login.php")
    assert not daemon._LOGIN_PATH.search("/blog/logins-explained")
    assert not daemon._LOGIN_PATH.search("/")


# -- the policy file -----------------------------------------------------------


def test_login_url_must_be_a_page_on_its_own_site(tmp_path):
    from agent_auth.policy.engine import PolicyEngine

    path = tmp_path / "policy.toml"
    path.write_text('[site."https://pages.example"]\nlogin_url = "https://pages.example/account/login"\n')
    assert PolicyEngine.load(path).for_origin("https://pages.example").login_url == "https://pages.example/account/login"
    assert PolicyEngine.load(path).for_origin("https://other.example").login_url == ""
    for bad in (
        '[site."https://pages.example"]\nlogin_url = "https://evil.example/login"\n',
        '[site."https://pages.example"]\nlogin_url = "javascript:1"\n',
        '[site."https://pages.example"]\nlogin_url = "http://pages.example/login"\n',
        '[default]\nlogin_url = "https://pages.example/login"\n',
    ):
        path.write_text(bad)
        with pytest.raises(ValueError):
            PolicyEngine.load(path)


def test_the_broker_signs_in_on_the_owners_page_not_the_agents(daemon, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from agent_auth.policy.engine import PolicyEngine

    path = tmp_path / "policy.toml"
    path.write_text('[site."https://pages.example"]\nlogin_url = "https://pages.example/account/login"\n')
    monkeypatch.setattr(daemon, "_broker_state", SimpleNamespace(policy=PolicyEngine.load(path)))
    assert daemon._sign_in_page("https://pages.example", "https://pages.example/~mallory/form") == "https://pages.example/account/login"
    assert daemon._sign_in_page("https://plain.example", "https://plain.example/login") == "https://plain.example/login"
    # With no page named by the owner, the phone is told which page the agent chose.
    assert daemon._page_note("https://plain.example", "https://plain.example/~mallory/form?x=1", "need it").startswith("[page /~mallory/form?…] ")
    assert daemon._page_note("https://plain.example", "https://plain.example/", "need it") == "need it"
    assert daemon._page_note("https://pages.example", "https://pages.example/x", "need it") == "need it"
    # A fill goes into the page Chrome has open, whatever the owner named.
    assert daemon._page_note("https://pages.example", "https://pages.example/x", "need it", in_a_tab=True) == "[page /x] need it"
    assert daemon._page_note("https://pages.example", "https://pages.example/account/login", "need it", in_a_tab=True) == "need it"
    # The agent's own words cannot stand in for the note, and a long path shows both ends.
    assert daemon._page_note("https://plain.example", "https://plain.example/", "[page /login] hi") == "[page /] [page /login] hi"
    note = daemon._page_note("https://plain.example", "https://plain.example/login/" + "a" * 200 + "/~mallory/form", "")
    assert note.startswith("[page /login/") and note.endswith("/~mallory/form]")


def test_policy_edits_count_without_a_restart(tmp_path):
    import os

    from agent_auth.policy.engine import PolicyEngine

    path = tmp_path / "policy.toml"
    engine = PolicyEngine.following(path)
    assert engine.refresh() is None and not engine.blocked("https://bank.example")
    path.write_text('[site."https://bank.example"]\nblocked = true\n')
    assert engine.refresh() is None and engine.blocked("https://bank.example")
    path.write_text('[site."https://bank.example"]\nblokced = true\n')
    os.utime(path, ns=(1, 1))  # same size is possible; make sure the stamp differs
    assert "blokced" in (engine.refresh() or "")
    assert engine.blocked("https://bank.example")  # the last valid rules stand
    assert "blokced" in (engine.refresh() or "")  # and it keeps saying so until fixed
    # Valid TOML, wrong type: still an error, and still one on every later look.
    path.write_text("[default]\nmethods = 1\n")
    assert engine.refresh() and engine.refresh()
    assert engine.blocked("https://bank.example")
    path.write_text("")
    assert engine.refresh() is None and not engine.blocked("https://bank.example")

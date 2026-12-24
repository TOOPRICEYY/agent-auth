"""The local API answers only callers who hold the token and address it as localhost."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    # No lifespan: startup would launch browsers. The guard is plain middleware.
    return TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}")


def test_token_file_is_private(client, tmp_path):
    token = agent_auth.daemon_token()
    assert len(token) >= 32 and token == agent_auth.daemon_token()
    assert (tmp_path / "home" / "daemon.token").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "home").stat().st_mode & 0o777 == 0o700


def test_requests_without_the_token_are_refused(client):
    assert client.get("/health").status_code == 401
    assert client.get("/health", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/accounts", headers={"Authorization": agent_auth.daemon_token()}).status_code == 401


def test_the_token_lets_you_in(client):
    assert client.get("/health", headers=agent_auth.auth_headers()).status_code == 200


def test_a_rebound_hostname_is_refused_even_with_the_token(client):
    """DNS rebinding: evil.example re-pointed at 127.0.0.1 still says evil.example in Host."""
    headers = {**agent_auth.auth_headers(), "Host": f"evil.example:{PORT}"}
    assert client.get("/health", headers=headers).status_code == 401


def test_api_docs_are_not_served(client):
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(path, headers=agent_auth.auth_headers()).status_code == 404


def test_passkey_enrolment_refuses_insecure_and_malformed_addresses(client):
    headers = agent_auth.admin_headers()  # enrolling adds a credential, so it is an administrator call
    for url in ("http://example.com/settings", "ftp://example.com", "not a url"):
        r = client.post("/sessions/demo/passkey", json={"url": url}, headers=headers)
        assert r.status_code == 400, url
    assert client.post("/sessions/demo/passkey", json={"url": "https://example.com"}).status_code == 401


@pytest.mark.parametrize("name", ["%2E%2E", "%2E", "work%0A"])
def test_a_session_name_cannot_be_the_folder_above(client, tmp_path, name):
    """Deleting a session deletes the folder of its name. Of "..", that would be everything, the vault included."""
    vault = tmp_path / "home" / "vault.json"
    headers = agent_auth.auth_headers()
    vault.write_text("{}")
    assert client.delete(f"/sessions/{name}", headers=headers).status_code == 400
    assert client.post(f"/sessions/{name}/browse", json={"url": "https://example.com"}, headers=headers).status_code == 400
    assert vault.exists()


def test_an_agent_cannot_pass_for_the_persons_own_chrome():
    from agent_auth.daemon.browsing import _profile, _who

    assert _who("claude-code") == "claude-code"
    assert _who("chrome-extension") == _who(" chrome-\u200bextension\n") == _who("") == "unknown"
    with pytest.raises(Exception, match="name must be"):
        _profile("..")

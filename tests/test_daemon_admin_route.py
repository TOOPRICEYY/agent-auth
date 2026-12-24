"""The daemon's loopback route for admin calls, the block list, and the lockout as the agent sees them."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT
from agent_auth.approvals import signing
from conftest import Phone
from test_admin_mac_ops import MacApp


@pytest.fixture
def rig(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(agent_auth, "HOME", home)
    from agent_auth import daemon, state

    for part in (daemon.core, daemon.browsing, daemon.lifecycle, daemon.logins, daemon.sessions):
        monkeypatch.setattr(part, "HOME", home)
    agent_auth.ensure_home()
    broker = state.load_broker(home)
    monkeypatch.setattr(daemon.core, "_broker_state", broker)
    mac = Phone("dev_mac", "Mac mini")
    broker.devices.add(mac.device_id, mac.name, mac.public_key, mac.enc_public_key, "mac")
    client = TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}")
    return client, broker, MacApp(mac, broker.broker_id)


def post_call(client, signed, host=None):
    headers = {"Content-Type": "application/json", **({"Host": host} if host else {})}
    return client.post("/admin/call", content=signed.model_dump_json(), headers=headers)


def test_admin_calls_need_no_token_but_a_device_signature(rig):
    client, broker, app = rig
    signed = app.call("session.open", {"read_key": signing.public_key_b64u(app.read_key)}, clear=True)
    r = post_call(client, signed)
    assert r.status_code == 200
    answer = app.read(r.json(), signing.public_key_b64u(broker.key))
    assert answer["ok"] and answer["data"]["transport_key"]

    # The same call again is a replay; a stranger's key is not a device.
    assert not app.read(post_call(client, signed).json(), signing.public_key_b64u(broker.key))["ok"]
    stranger = MacApp(Phone("dev_x", "x"), broker.broker_id)
    r = post_call(client, stranger.call("session.open", {"read_key": signing.public_key_b64u(stranger.read_key)}, clear=True))
    assert r.status_code in (200, 400)
    if r.status_code == 200:
        assert not stranger.read(r.json(), signing.public_key_b64u(broker.key))["ok"]


def test_admin_route_keeps_the_host_check(rig):
    client, broker, app = rig
    signed = app.call("session.open", {"read_key": signing.public_key_b64u(app.read_key)}, clear=True)
    assert post_call(client, signed, host=f"evil.example:{PORT}").status_code == 401
    assert client.post("/admin/call", content=b"not json").status_code == 400


def test_blocked_sites_are_refused_before_anything_rings(rig):
    client, broker, app = rig
    from agent_auth.policy.store import PolicyStore

    PolicyStore(agent_auth.HOME / "policy.toml", broker.policy).set_site("https://payroll.example", {"blocked": True})
    headers = agent_auth.auth_headers()
    # Including asking for the person's own Chrome to be filled or signed in.
    for path in ("/sessions/s/login", "/sessions/s/sign-in", "/browser/agent-fill", "/browser/agent-session"):
        r = client.post(path, json={"url": "https://payroll.example/login"}, headers=headers)
        assert r.status_code == 403 and "does not let the agent ask" in r.json()["detail"]
    r = client.post("/sessions/s/browse", json={"url": "https://payroll.example/"}, headers=headers)
    assert r.status_code == 403


def test_lockout_stops_the_whole_agent_api_but_not_the_admin_route(rig):
    client, broker, app = rig
    broker.lockout.set(3600, "dev_mac")
    headers = agent_auth.auth_headers()
    assert client.get("/accounts", headers=headers).status_code == 423
    assert client.post("/sessions/s/browse", json={"url": "https://a.example/"}, headers=headers).status_code == 423
    assert client.get("/health", headers=headers).status_code == 200
    signed = app.call("session.open", {"read_key": signing.public_key_b64u(app.read_key)}, clear=True)
    assert post_call(client, signed).status_code == 200


async def test_the_admin_channel_follows_pairing_without_a_restart(tmp_path, monkeypatch):
    import asyncio

    from agent_auth import daemon, state
    from agent_auth.admin_api import relay_transport

    home = tmp_path / "home"
    monkeypatch.setattr(agent_auth, "HOME", home)
    for part in (daemon.core, daemon.browsing, daemon.lifecycle, daemon.logins, daemon.sessions):
        monkeypatch.setattr(part, "HOME", home)
    agent_auth.ensure_home()
    monkeypatch.setattr(daemon.core, "_broker_state", state.load_broker(home))
    monkeypatch.setattr(daemon.lifecycle, "ADMIN_RELAY_CHECK_S", 0.01)
    serving, stopped = [], []

    async def serve(api, base_url, mailbox_id, token):
        serving.append(mailbox_id)
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            stopped.append(mailbox_id)
            raise

    monkeypatch.setattr(relay_transport, "serve", serve)
    follow = asyncio.create_task(daemon.lifecycle._follow_admin_relay())
    try:
        await asyncio.sleep(0.05)
        assert serving == []  # nothing paired yet
        state.save_relay_config(home, {"base_url": "https://r.example", "mailbox_id": "mb_1", "broker_token": "t"})
        await asyncio.sleep(0.05)
        assert serving == ["mb_1"]  # the phone paired after start is served
        state.save_relay_config(
            home, {"base_url": "https://r.example", "local_url": "http://127.0.0.1:8787", "mailbox_id": "mb_2", "broker_token": "t"}
        )
        await asyncio.sleep(0.05)
        assert serving == ["mb_1", "mb_2"] and stopped == ["mb_1"]  # a new mailbox replaces the old
    finally:
        follow.cancel()
        await asyncio.gather(follow, return_exceptions=True)
        await asyncio.sleep(0.01)  # let the last consumer see its cancellation
    assert stopped == ["mb_1", "mb_2"]


def test_the_control_centre_sees_what_this_process_has_open(rig, monkeypatch):
    """admin_api looks these up by name in the daemon's modules; under a wrong name it would quietly say "nothing"."""
    from types import SimpleNamespace

    from agent_auth import daemon
    from agent_auth.admin_api import mac_ops

    _, broker, _ = rig
    monkeypatch.setitem(daemon.browsing.live, "demo", object())
    monkeypatch.setattr(daemon.browsing, "active_channel", "chromium")
    monkeypatch.setitem(daemon.sessions.handoffs, "demo", SimpleNamespace(done=lambda: False))
    assert mac_ops.requests_pending(broker, {}, None)["handoffs"] == ["demo"]
    seen = mac_ops.status_health(broker, {}, None)["daemon"]
    assert (seen["browser"], seen["open_sessions"]) == ("chromium", 1)

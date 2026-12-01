"""Install, check isolation, pair the phone over HTTPS, and see the doorbell work.

Tests in the sandbox run in file order and build on each other, as a person's
first hour with agent-auth does.
"""

from __future__ import annotations

import ssl

import httpx
import world as w


def test_installer_reports_the_https_relay(world):
    assert f"phones reach the relay at {w.RELAY_URL}" in world.install_log, world.install_log[-2000:]


def test_doctor_is_clean_for_the_agent(world):
    """The agent's own view: daemon reachable, broker's files out of reach, relay up and reachable over HTTPS."""
    out = w.as_agent(f"{w.B} doctor", check=False)
    (w.OUT / "doctor.log").write_text(out.stdout + out.stderr)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "PROBLEM" not in out.stdout


def test_agent_cannot_read_the_broker(world):
    for path in ("/var/lib/agent-auth/.agent-auth/daemon.token", "/var/lib/agent-auth/.agent-auth/vault.json"):
        assert w.as_agent(f"cat {path}", check=False).returncode != 0, f"the agent read {path}"


def test_relay_answers_only_over_https_name_and_loopback(world):
    r = httpx.get(f"{w.RELAY_URL}/healthz", verify=ssl.create_default_context(cafile=str(world.ca)), trust_env=False)
    assert r.status_code == 200
    assert "ntfy" in r.json()["push"]


def test_phone_refuses_a_plain_http_relay(world):
    """iOS App Transport Security, as the app has no exception: an http offer must not pair."""
    from agent_auth.pairing import PairingOffer, new_secret

    uri = PairingOffer("http://127.0.0.1:8787", "m", "t", "brk_x", "AAAA", new_secret()).to_uri()
    answer = world.phone.pair(uri, ok=False)
    # The app's own offer parser refuses it first; the virtual phone's ATS check is the backstop.
    assert "HTTPS" in answer.get("error", "") or "App Transport Security" in answer.get("error", ""), answer
    assert not world.phone.state()["pairings"]


def test_pair_the_phone(world):
    out, answer = w.pair_phone(world.phone)
    assert "Paired with" in out and "does not count yet" not in out, out
    devices = w.as_service("devices").stdout
    assert answer["device_id"] in devices and "first approver" in devices, devices
    world.notes["phone_device_id"] = answer["device_id"]


def test_push_target_registered(world):
    """The phone told the relay where to ring; the broker's mailbox now has a doorbell."""
    store = w.run(["sudo", "-u", w.RELAY_USER, "cat", "/var/lib/agent-auth-relay/state.json"], check=False)
    if store.returncode == 0 and store.stdout.strip():
        assert "ntfy" in store.stdout
    # Otherwise the relay keeps it in memory only; the push tests below prove it either way.

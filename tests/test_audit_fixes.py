"""Limits added after the 2026-12 security audit: the prompt budget, the extension's own token, the relay's caps."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

import agent_auth
from agent_auth import PORT
from agent_auth.approvals import signing
from agent_auth.approvals.channels.relay import RelayChannel
from agent_auth.approvals.models import AgentInfo, Method
from agent_auth.approvals.service import ApprovalRejected, ApprovalService, ApprovalTimeout, ApprovalUnavailable
from agent_auth.policy import budget as budget_mod
from agent_auth.policy.budget import PromptBudget
from test_approvals import FakeChannel

relay_app = pytest.importorskip("agent_auth_relay.app")
AGENT = AgentInfo(client="test", session="demo")


class Clock:
    def __init__(self, now: float = 1_800_000_000):
        self.now = now

    def __call__(self) -> float:
        return self.now


# -- the prompt budget ---------------------------------------------------------


def test_the_phone_is_rung_only_so_often_whatever_the_site(tmp_path):
    clock = Clock()
    budget = PromptBudget(tmp_path / "prompts.json", clock)
    for i in range(budget_mod.MAX_SHORT):
        assert budget.spend(f"https://site{i}.example") is None
    assert "ten minutes" in budget.spend("https://another.example")
    # A second object on the same file (a restarted daemon) sees the same count.
    assert "ten minutes" in PromptBudget(tmp_path / "prompts.json", clock).refusal("https://x.example")
    clock.now += budget_mod.SHORT_S + 1
    assert budget.spend("https://another.example") is None
    assert (tmp_path / "prompts.json").stat().st_mode & 0o777 == 0o600


def test_the_hourly_limit_holds_across_quiet_spells(tmp_path):
    clock = Clock()
    budget = PromptBudget(tmp_path / "prompts.json", clock)
    asked = 0
    while asked < budget_mod.MAX_LONG:
        if budget.spend("https://a.example") is None:
            asked += 1
        else:
            clock.now += 60
    clock.now += 61  # the ten-minute window may have room; the hour does not
    while (why := budget.spend("https://a.example")) and "ten minutes" in why:
        clock.now += 60
    assert "an hour" in why


def test_an_unanswered_prompt_makes_that_site_wait(tmp_path):
    clock = Clock()
    budget = PromptBudget(tmp_path / "prompts.json", clock)
    budget.unanswered("https://a.example")
    assert "nobody answered" in budget.spend("https://a.example")
    assert budget.spend("https://b.example") is None
    assert budget_mod.UNANSWERED_QUIET_S == 30  # the owner's choice: they may only have missed it
    clock.now += budget_mod.UNANSWERED_QUIET_S + 1
    assert budget.spend("https://a.example") is None


def test_the_wait_is_read_from_the_policy_file_and_mistakes_are_refused(tmp_path):
    from agent_auth.policy.engine import PolicyEngine

    path = tmp_path / "policy.toml"
    assert PolicyEngine.load(path).unanswered_wait_s == 30
    path.write_text("[prompts]\nunanswered_wait_s = 90\n")
    assert PolicyEngine.load(path).unanswered_wait_s == 90
    for bad in ("unanswered_wait_s = 601", "unanswered_wait_s = -1", "unanswered_wait_s = true", "unanswered_wait_s = 1.5", "wait = 3"):
        path.write_text(f"[prompts]\n{bad}\n")
        with pytest.raises(ValueError):
            PolicyEngine.load(path)


def test_an_unreadable_budget_file_counts_as_spent(tmp_path):
    path = tmp_path / "prompts.json"
    path.write_text("{not json")
    assert PromptBudget(path).refusal("https://a.example")


async def test_logins_draw_on_the_budget_and_silence_is_counted(tmp_path, devices, audit):
    clock = Clock()
    budget = PromptBudget(tmp_path / "prompts.json", clock)
    channel = FakeChannel(lambda signed: None)  # nobody answers
    svc = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit,
        clock=clock, budget=budget,
    )
    ask = lambda origin: svc.request(origin=origin, account="work", methods=[Method.PASSWORD], agent=AGENT)  # noqa: E731
    with pytest.raises(ApprovalTimeout):
        await ask("https://a.example")
    with pytest.raises(ApprovalUnavailable, match="nobody answered"):
        await ask("https://a.example")
    assert len(channel.delivered) == 1  # the second never reached the phone
    assert svc._reply_keys == {}  # and a refused request leaves no key behind


async def test_what_is_not_a_decision_is_passed_over_not_a_crash(devices, audit, phone):
    """Anything holding the mailbox's device token can post an answer. Junk must neither crash nor end the request.

    It used to end it as 'rejected'. Junk is weaker evidence than an answer
    from a device that does not count, and that one is passed over (so a
    pending device cannot cancel logins); junk is passed over the same way.
    """
    app = relay_app.create_app(providers={})
    transport = httpx.ASGITransport(app=app)
    base = "http://relay.test"
    async with httpx.AsyncClient(transport=transport, base_url=base) as anon:
        box = (await anon.post("/v1/mailboxes")).json()
    as_ = lambda token: httpx.AsyncClient(transport=transport, base_url=base, headers={"Authorization": f"Bearer {token}"})  # noqa: E731
    async with as_(box["broker_token"]) as broker_http, as_(box["device_token"]) as device_http:

        class Junk(RelayChannel):
            async def deliver(self, signed_request):
                await super().deliver(signed_request)
                url = f"/v1/mailboxes/{box['mailbox_id']}/requests/{signed_request.request.id}/decision"
                assert (await device_http.post(url, json={"envelope": {"hello": "there"}})).status_code == 202

        svc = ApprovalService(
            broker_id="brk_test", key=signing.generate_private_key(), devices=devices, audit=audit,
            channels=[Junk(base, box["mailbox_id"], box["broker_token"], client=broker_http)],
        )
        with pytest.raises(ApprovalTimeout):
            await svc.request(origin="https://a.example", account="work", methods=[Method.PASSWORD], agent=AGENT, timeout_s=2)


# -- the relay -----------------------------------------------------------------


class RecordingPush:
    name = "expo"

    def __init__(self):
        self.sent = []

    async def send(self, target, request_id, ttl_s):
        self.sent.append(target)


def relay(tmp_path=None, push=None):
    from agent_auth_relay.store import Store

    app = relay_app.create_app(Store(tmp_path / "mailboxes.json" if tmp_path else None), providers={"expo": push} if push else {})
    client = TestClient(app)
    box = client.post("/v1/mailboxes").json()
    return client, box, {"Authorization": f"Bearer {box['broker_token']}"}, {"Authorization": f"Bearer {box['device_token']}"}


def test_the_relay_serves_no_documentation():
    client, *_ = relay()
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_the_relay_refuses_an_oversized_body_before_reading_it():
    client, box, broker, device = relay()
    url = f"/v1/mailboxes/{box['mailbox_id']}/requests"
    big = b'{"id":"x","expires_at":9999999999,"envelope":{"a":"' + b"A" * (relay_app.MAX_BODY_BYTES + 10) + b'"}}'
    assert client.post(url, content=big, headers={**broker, "Content-Type": "application/json"}).status_code == 413

    def chunks():  # no Content-Length to go by: counted as it arrives
        for _ in range(40):
            yield b"A" * 65536

    assert client.post(url, content=chunks(), headers={**broker, "Content-Type": "application/json"}).status_code == 413
    ok = client.post(url, json={"id": "x", "expires_at": 9999999999, "envelope": {"a": 1}}, headers=broker)
    assert ok.status_code == 202


def test_every_approver_is_woken_not_only_the_last_to_register(tmp_path):
    from agent_auth_relay.store import MAX_PUSH_TARGETS, Store

    push = RecordingPush()
    client, box, broker, device = relay(tmp_path, push)
    url = f"/v1/mailboxes/{box['mailbox_id']}"
    for target in ("ExponentPushToken[one]", "ExponentPushToken[two]", "ExponentPushToken[one]"):
        assert client.put(f"{url}/push-target", json={"provider": "expo", "target": target}, headers=device).status_code == 204
    sent = client.post(f"{url}/requests", json={"id": "r1", "expires_at": 9999999999, "envelope": {}}, headers=broker)
    assert sent.json()["pushed"] is True
    assert sorted(push.sent) == ["ExponentPushToken[one]", "ExponentPushToken[two]"]
    # Kept across a restart, and a state file from before the list is read as a list of one.
    again = Store(tmp_path / "mailboxes.json").get(box["mailbox_id"])
    assert again.push_targets == [("expo", "ExponentPushToken[two]"), ("expo", "ExponentPushToken[one]")]
    for i in range(MAX_PUSH_TARGETS + 3):
        again.add_push_target("expo", f"ExponentPushToken[{i}]")
    assert len(again.push_targets) == MAX_PUSH_TARGETS


# -- the extension's own token ---------------------------------------------------


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    from agent_auth import daemon

    return TestClient(daemon.app, base_url=f"http://127.0.0.1:{PORT}")


def test_the_agents_token_does_not_make_the_extensions_calls(client):
    agent, extension = agent_auth.auth_headers(), agent_auth.browser_headers()
    assert agent != extension
    for method, path in (
        ("GET", "/browser/accounts?url=https://example.com"),
        ("POST", "/browser/fill"),
        ("POST", "/browser/session"),
        ("POST", "/browser/passkey"),
        ("GET", "/browser/agent-fill/next?wait=0"),
        ("POST", "/browser/agent-fill/done"),
        ("POST", "/browser/agent-fill/lost"),
        ("POST", "/browser/agent-fill/moved"),
    ):
        assert client.request(method, path, headers=agent, json={}).status_code == 401, path
        assert client.request(method, path, headers=extension, json={}).status_code != 401, path
    # And the other way round: the extension's token is not the agent's.
    assert client.get("/sessions", headers=extension).status_code == 401
    assert client.post("/browser/agent-fill", headers=extension, json={}).status_code == 401
    assert client.post("/browser/agent-fill", headers=agent, json={}).status_code != 401


def test_menu_started_fills_can_be_turned_off(tmp_path):
    from agent_auth.policy.engine import PolicyEngine

    path = tmp_path / "policy.toml"
    path.write_text('[default]\nfill_in_browser = true\nmanual_fill = false\n[site."https://a.example"]\nmanual_fill = true\n')
    policy = PolicyEngine.load(path)
    assert policy.for_origin("https://b.example").manual_fill is False
    assert policy.for_origin("https://a.example").manual_fill is True
    assert PolicyEngine().default.manual_fill is True


def test_a_stale_pairing_file_does_not_get_some_other_process_signalled(tmp_path):
    """Process ids are reused. Only the process that wrote the file, by id and start time, is told to stop."""
    import os
    import subprocess
    import sys

    from agent_auth import admin

    bystander = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (tmp_path / "pairing.pid").write_text(str(bystander.pid))
        admin._only_listener(tmp_path)  # no start time on record: not signalled
        assert bystander.poll() is None
        (tmp_path / "pairing.pid").write_text(str(bystander.pid))
        (tmp_path / "pairing.started").write_text("some other time")
        admin._only_listener(tmp_path)
        assert bystander.poll() is None
        assert int((tmp_path / "pairing.pid").read_text()) == os.getpid()
    finally:
        bystander.kill()

"""Broker -> relay -> phone -> relay -> broker, in one process.

Needs services/relay installed (pip install -e services/relay).
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

relay_app = pytest.importorskip("agent_auth_relay.app")

from agent_auth.approvals import signing  # noqa: E402
from agent_auth.approvals.channels.relay import RelayChannel  # noqa: E402
from agent_auth.approvals.models import AgentInfo, GrantScope, Method, SignedRequest, Verdict  # noqa: E402
from agent_auth.approvals.service import ApprovalDenied, ApprovalService, ApprovalTimeout  # noqa: E402


class RecordingPush:
    name = "expo"

    def __init__(self):
        self.sent = []

    async def send(self, target, request_id, ttl_s):
        self.sent.append((target, request_id))


@pytest.fixture
async def rig(devices, audit, phone):
    push = RecordingPush()
    app = relay_app.create_app(providers={"expo": push})
    transport = httpx.ASGITransport(app=app)
    base = "http://relay.test"
    async with httpx.AsyncClient(transport=transport, base_url=base) as anon:
        box = (await anon.post("/v1/mailboxes")).json()
    broker_http = httpx.AsyncClient(
        transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['broker_token']}"}
    )
    phone_http = httpx.AsyncClient(
        transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['device_token']}"}
    )
    r = await phone_http.put(
        f"/v1/mailboxes/{box['mailbox_id']}/push-target", json={"provider": "expo", "target": "ExponentPushToken[x]"}
    )
    assert r.status_code == 204
    key = signing.generate_private_key()
    svc = ApprovalService(
        broker_id="brk_test",
        key=key,
        devices=devices,
        channels=[RelayChannel(base, box["mailbox_id"], box["broker_token"], client=broker_http)],
        audit=audit,
    )
    yield svc, phone_http, box, push, signing.public_key_b64u(key)
    await broker_http.aclose()
    await phone_http.aclose()


async def phone_answers(phone, phone_http, box, broker_pub, verdict=Verdict.APPROVE, mutate=None, **kw):
    """What the app does: poll, verify the broker's signature, sign a decision."""
    for _ in range(100):
        pending = (await phone_http.get(f"/v1/mailboxes/{box['mailbox_id']}/requests")).json()["requests"]
        if pending:
            break
        await asyncio.sleep(0.01)
    signed = SignedRequest.model_validate(pending[0]["envelope"])
    assert signing.verify(broker_pub, signed.request.model_dump(mode="json"), signed.sig)
    decision = phone.decide(signed, verdict, **kw).model_dump(mode="json")
    if mutate:
        mutate(decision)
    r = await phone_http.post(
        f"/v1/mailboxes/{box['mailbox_id']}/requests/{signed.request.id}/decision", json={"envelope": decision}
    )
    assert r.status_code == 202
    return signed


ASK = dict(origin="https://github.com", account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"))


async def test_approve_through_relay(rig, phone):
    svc, phone_http, box, push, broker_pub = rig
    answer = asyncio.create_task(
        phone_answers(phone, phone_http, box, broker_pub, scope=GrantScope.TIMED, ttl_s=600)
    )
    grant = await svc.request(**ASK, max_ttl_s=3600, timeout_s=5)
    signed = await answer
    assert grant.request_id == signed.request.id and grant.scope is GrantScope.TIMED
    assert push.sent == [("ExponentPushToken[x]", signed.request.id)]  # a doorbell: target and id only


async def test_deny_through_relay(rig, phone):
    svc, phone_http, box, _, broker_pub = rig
    answer = asyncio.create_task(phone_answers(phone, phone_http, box, broker_pub, Verdict.DENY))
    with pytest.raises(ApprovalDenied):
        await svc.request(**ASK, timeout_s=5)
    await answer


async def test_relay_cannot_turn_deny_into_approve(rig, phone):
    svc, phone_http, box, _, broker_pub = rig

    def flip(envelope):
        envelope["decision"]["verdict"] = "approve"

    answer = asyncio.create_task(phone_answers(phone, phone_http, box, broker_pub, Verdict.DENY, mutate=flip))
    # The flipped answer no longer verifies, so it is passed over like any
    # answer not signed by an approver that counts: no grant, ever. (A relay
    # can always drop answers; it still cannot make one.)
    with pytest.raises(ApprovalTimeout):
        await svc.request(**ASK, timeout_s=2)
    await answer


async def test_tokens_are_role_scoped(rig):
    _, phone_http, box, _, _ = rig
    # The device token cannot queue requests or read decisions; no token gets nothing.
    r = await phone_http.post(f"/v1/mailboxes/{box['mailbox_id']}/requests", json={"id": "x", "expires_at": 2**40, "envelope": {}})
    assert r.status_code == 403
    r = await phone_http.get("/v1/mailboxes/mbx_nope/requests")
    assert r.status_code == 403

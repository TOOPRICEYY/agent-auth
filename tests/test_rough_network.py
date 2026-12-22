"""Approvals and admin calls while the network and the relay misbehave.

Each test is one thing that happens on a real machine: Wi-Fi drops while the
phone is being looked at, the relay is upgraded, an answer is lost on its way.
"""

from __future__ import annotations

import asyncio
import threading
import time

import httpx
import pytest

pytest.importorskip("agent_auth_relay.app")

from agent_auth.approvals import signing  # noqa: E402
from agent_auth.approvals.channels.relay import RelayChannel  # noqa: E402
from agent_auth.approvals.models import AgentInfo, Method, SignedRequest  # noqa: E402
from agent_auth.approvals.service import ApprovalService, ApprovalUnavailable  # noqa: E402
from agent_auth.policy.budget import PromptBudget  # noqa: E402
from roughnet import Link, LiveRelay, free_port

ASK = dict(origin="https://github.com", account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"))


class Rig:
    def __init__(self, tmp_path, devices, audit, providers=None):
        self.relay = LiveRelay(tmp_path / "mailboxes.json", providers)
        self.link = Link(self.relay.port)
        box = httpx.post(self.relay.url + "/v1/mailboxes", trust_env=False).json()
        self.path, self.token = f"/v1/mailboxes/{box['mailbox_id']}", box["broker_token"]
        self.phone = httpx.AsyncClient(
            base_url=self.relay.url, headers={"Authorization": f"Bearer {box['device_token']}"}, trust_env=False
        )
        self.channel = RelayChannel(self.link.url, box["mailbox_id"], box["broker_token"])
        self.budget = PromptBudget(tmp_path / "prompts.json")
        self.svc = ApprovalService(
            broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[self.channel],
            audit=audit, budget=self.budget,
        )

    async def pending(self, timeout=10.0) -> SignedRequest:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                found = (await self.phone.get(self.path + "/requests")).json()["requests"]
            except httpx.HTTPError:
                found = []
            if found:
                return SignedRequest.model_validate(found[0]["envelope"])
            await asyncio.sleep(0.05)
        raise AssertionError("the request never reached the phone")

    async def approve(self, phone, signed) -> int:
        body = {"envelope": phone.decide(signed).model_dump(mode="json")}
        return (await self.phone.post(f"{self.path}/requests/{signed.request.id}/decision", json=body)).status_code

    def close(self):
        self.link.close()
        self.relay.stop()


@pytest.fixture
def rig(tmp_path, devices, audit):
    r = Rig(tmp_path, devices, audit)
    yield r
    r.close()


async def test_the_link_drops_while_the_phone_is_asked(rig, phone):
    asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
    signed = await rig.pending()
    rig.link.cut()
    await asyncio.sleep(0.2)
    assert await rig.approve(phone, signed) == 202
    assert (await asking).request_id == signed.request.id


async def test_an_answer_given_while_the_link_is_down_still_counts(rig, phone):
    asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
    signed = await rig.pending()
    rig.link.cut(stay_down=True)
    assert await rig.approve(phone, signed) == 202
    await asyncio.sleep(1)
    rig.link.restore()
    assert (await asking).request_id == signed.request.id


async def test_the_relay_restarts_while_the_phone_is_asked(rig, phone):
    """It forgets what was in flight. The broker puts the same request back instead of failing the login."""
    asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
    first = await rig.pending()
    await asyncio.to_thread(rig.relay.stop)
    await asyncio.sleep(0.5)
    await asyncio.to_thread(rig.relay.start)
    again = await rig.pending()
    assert again.request.id == first.request.id
    assert await rig.approve(phone, again) == 202
    assert (await asking).request_id == first.request.id


async def test_the_relay_is_down_for_a_moment_when_the_agent_asks(rig, phone):
    rig.link.cut(stay_down=True)
    asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
    await asyncio.sleep(1)
    rig.link.restore()
    signed = await rig.pending()
    await rig.approve(phone, signed)
    assert (await asking).request_id == signed.request.id


async def test_a_relay_that_stays_down_is_said_so_and_costs_no_prompt(rig, monkeypatch):
    from agent_auth.approvals.channels import relay as channel

    monkeypatch.setattr(channel, "DELIVER_FOR_S", 1.0)
    rig.channel._http.base_url = f"http://127.0.0.1:{free_port()}"  # nothing listens, as when the relay is stopped
    with pytest.raises(ApprovalUnavailable, match="relay"):
        await rig.svc.request(**ASK, timeout_s=20)
    assert rig.budget._read()[0] == []  # the phone never rang


async def test_a_prompt_that_may_have_rung_is_counted(rig, monkeypatch):
    """The relay took the request and rang the phone; only its reply was lost."""
    from agent_auth.approvals.channels import relay as channel

    post = rig.channel._http.post

    async def reply_lost(*a, **kw):
        await post(*a, **kw)
        raise httpx.ReadError("connection reset")

    monkeypatch.setattr(channel, "DELIVER_FOR_S", 1.0)
    monkeypatch.setattr(rig.channel._http, "post", reply_lost)
    with pytest.raises(ApprovalUnavailable, match="relay"):
        await rig.svc.request(**ASK, timeout_s=20)
    assert len(rig.budget._read()[0]) == 1


async def test_a_mailbox_the_relay_no_longer_knows_is_said_at_once(rig):
    rig.channel._http.headers["Authorization"] = "Bearer rb_wrong"
    started = time.monotonic()
    with pytest.raises(ApprovalUnavailable, match="pair"):
        await rig.svc.request(**ASK, timeout_s=20)
    assert time.monotonic() - started < 3


async def test_posting_the_same_request_twice_keeps_the_answer(rig, phone):
    """The broker posts again when it did not hear back. An answer already given must survive that."""
    signed = rig.svc.build_request(**ASK)
    await rig.channel.deliver(signed)
    await rig.approve(phone, signed)
    await rig.channel.deliver(signed)
    assert (await rig.channel.wait(signed.request.id, 2)) is not None


async def test_the_same_approval_twice_and_one_after_the_end(rig, phone):
    asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
    signed = await rig.pending()
    codes = await asyncio.gather(rig.approve(phone, signed), rig.approve(phone, signed))
    assert 202 in codes and set(codes) <= {202, 404}
    await asking
    assert await rig.approve(phone, signed) == 404  # too late: the request is gone, and nothing is waiting


class SlowPush:
    name = "expo"

    def __init__(self):
        self.tries = 0

    async def send(self, target, request_id, ttl_s):
        self.tries += 1
        if self.tries == 1:
            raise httpx.ConnectError("no route")
        await asyncio.sleep(8)


async def test_a_slow_push_service_does_not_hold_the_request_and_a_failed_push_is_tried_again(tmp_path, devices, audit, phone):
    push = SlowPush()
    rig = Rig(tmp_path, devices, audit, {"expo": push})
    try:
        r = await rig.phone.put(rig.path + "/push-target", json={"provider": "expo", "target": "x"})
        assert r.status_code == 204
        started = time.monotonic()
        asking = asyncio.create_task(rig.svc.request(**ASK, timeout_s=20))
        signed = await rig.pending()
        assert time.monotonic() - started < 1
        await asyncio.sleep(1.5)
        assert push.tries == 2  # the first one failed
        await rig.approve(phone, signed)
        await asking
        assert time.monotonic() - started < 5  # not the eight seconds the push takes
    finally:
        rig.close()


# -- the admin channel -----------------------------------------------------------


class CountingAPI:
    """An admin API whose one op must never run twice for one call."""

    def __init__(self):
        self.ran = []

    def dispatch(self, envelope, transport):
        self.ran.append(envelope["call"]["id"])
        return {"answer": len(self.ran)}


async def test_an_admin_answer_lost_on_the_way_is_sent_again_not_run_again(rig, monkeypatch):
    from agent_auth.admin_api.relay_transport import serve
    from agent_auth_relay import admin_channel

    monkeypatch.setattr(admin_channel, "REDELIVER_S", 0.5)
    api = CountingAPI()
    real = api.dispatch

    def dispatch(envelope, transport):
        if not api.ran:
            rig.link.cut(stay_down=True)  # the work is done, and the link goes before the answer leaves
            threading.Timer(1.0, rig.link.restore).start()
        return real(envelope, transport)

    api.dispatch = dispatch
    serving = asyncio.create_task(serve(api, rig.link.url, rig.path.rsplit("/", 1)[1], rig.token))
    try:
        cid = "c" * 20
        r = await rig.phone.post(rig.path + "/admin", json={"envelope": {"call": {"id": cid}}})
        assert r.status_code == 202
        r = await rig.phone.get(f"{rig.path}/admin/{cid}/result", params={"wait": 15}, timeout=20)
        assert r.status_code == 200 and r.json()["envelope"] == {"answer": 1}
        assert api.ran == [cid]
        # The phone's own link can lose it too: asking again gives it again.
        r = await rig.phone.get(f"{rig.path}/admin/{cid}/result", params={"wait": 1})
        assert r.status_code == 200 and r.json()["envelope"] == {"answer": 1}
    finally:
        serving.cancel()


async def test_an_admin_call_can_wait_for_its_answer_in_one_round_trip(rig):
    from agent_auth.admin_api.relay_transport import serve

    serving = asyncio.create_task(serve(CountingAPI(), rig.link.url, rig.path.rsplit("/", 1)[1], rig.token))
    try:
        r = await rig.phone.post(rig.path + "/admin", params={"wait": 10}, json={"envelope": {"call": {"id": "e" * 20}}}, timeout=15)
        assert r.status_code == 200 and r.json()["envelope"] == {"answer": 1}
    finally:
        serving.cancel()
    # With nobody answering it falls back to what a relay without this says: queued, ask for the result.
    r = await rig.phone.post(rig.path + "/admin", params={"wait": 1}, json={"envelope": {"call": {"id": "f" * 20}}}, timeout=15)
    assert r.status_code == 202

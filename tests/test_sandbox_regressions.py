"""Bugs the end-to-end sandbox found, each pinned down here in one process.

The sandbox scenarios (sandbox/) take minutes and a container; these take
seconds. Each names the sandbox test that first caught it.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from agent_auth import state
from agent_auth.approvals import signing
from agent_auth.approvals.channels.relay import RelayChannel
from agent_auth.approvals.models import AgentInfo, Method, SignedRequest
from agent_auth.approvals.service import ApprovalService
from conftest import Phone

relay_app = pytest.importorskip("agent_auth_relay.app")
from agent_auth_relay import admin_channel  # noqa: E402

BASE = "http://relay.test"


@pytest.fixture
async def relay(monkeypatch):
    monkeypatch.setattr(admin_channel, "REDELIVER_S", 0.3)
    monkeypatch.setattr(relay_app, "REDELIVER_S", 0.3)
    transport = httpx.ASGITransport(app=relay_app.create_app(providers={}))
    async with httpx.AsyncClient(transport=transport, base_url=BASE) as anon:
        box = (await anon.post("/v1/mailboxes")).json()

    def as_(token):
        return httpx.AsyncClient(transport=transport, base_url=BASE, headers={"Authorization": f"Bearer {token}"})

    brk, dev = as_(box["broker_token"]), as_(box["device_token"])
    yield box, brk, dev
    await brk.aclose()
    await dev.aclose()


# -- sandbox: test_admin_call_right_after_a_broker_restart -----------------------


async def test_admin_call_taken_by_a_gone_broker_is_handed_out_again(relay):
    box, brk, dev = relay
    mb = box["mailbox_id"]
    # The old broker's long poll, still parked when the broker restarted.
    orphan = asyncio.create_task(brk.get(f"/v1/mailboxes/{mb}/admin", params={"wait": 5}))
    await asyncio.sleep(0.05)
    # The new broker's.
    live = asyncio.create_task(brk.get(f"/v1/mailboxes/{mb}/admin", params={"wait": 5}))
    await asyncio.sleep(0.05)
    envelope = {"call": {"id": "c" * 20}}
    assert (await dev.post(f"/v1/mailboxes/{mb}/admin", json={"envelope": envelope})).status_code == 202
    got = await asyncio.gather(orphan, live)
    # Both are answered with the call: one at once, the other when it falls due again.
    assert [r.status_code for r in got] == [200, 200]
    assert all(r.json()["calls"][0]["id"] == "c" * 20 for r in got)
    # Once its result is posted, it is not handed out again.
    r = await brk.post(f"/v1/mailboxes/{mb}/admin/{'c' * 20}/result", json={"envelope": {"r": 1}})
    assert r.status_code == 202
    await asyncio.sleep(0.4)
    assert (await brk.get(f"/v1/mailboxes/{mb}/admin", params={"wait": 1})).status_code == 204
    assert (await dev.get(f"/v1/mailboxes/{mb}/admin/{'c' * 20}/result")).json() == {"envelope": {"r": 1}}


async def test_admin_call_not_handed_out_twice_before_it_falls_due(relay):
    box, brk, dev = relay
    mb = box["mailbox_id"]
    await dev.post(f"/v1/mailboxes/{mb}/admin", json={"envelope": {"call": {"id": "d" * 20}}})
    assert (await brk.get(f"/v1/mailboxes/{mb}/admin")).status_code == 200
    assert (await brk.get(f"/v1/mailboxes/{mb}/admin")).status_code == 204  # just handed out
    await asyncio.sleep(0.35)
    assert (await brk.get(f"/v1/mailboxes/{mb}/admin")).status_code == 200


async def test_pairing_answer_taken_by_a_gone_listener_is_handed_out_again(relay):
    box, brk, dev = relay
    mb = box["mailbox_id"]
    orphan = asyncio.create_task(brk.get(f"/v1/mailboxes/{mb}/pairing", params={"wait": 5}))
    await asyncio.sleep(0.05)
    live = asyncio.create_task(brk.get(f"/v1/mailboxes/{mb}/pairing", params={"wait": 5}))
    await asyncio.sleep(0.05)
    msg = {"device_id": "dev_x", "name": "Mac", "public_key": "k", "enc_public_key": "e", "kind": "mac", "machine_id": "", "proof": "p"}
    assert (await dev.post(f"/v1/mailboxes/{mb}/pairing", json=msg)).status_code == 202
    got = await asyncio.gather(orphan, live)
    assert [r.status_code for r in got] == [200, 200]
    assert got[1].json()["device_id"] == "dev_x"


# -- sandbox: test_phone_can_start_confirming_the_new_mac -------------------------


def test_grant_keys_accepts_a_device_that_is_still_waiting(tmp_path, monkeypatch):
    from test_admin_mac_ops import MacApp, ok, refused

    from agent_auth.admin_api import admin_for, mac_ops

    started = []
    monkeypatch.setattr(mac_ops.subprocess, "Popen", lambda args, **kw: started.append(args))
    broker = state.load_broker(tmp_path)
    phone = Phone("dev_phone", "iPhone")
    broker.devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key, "phone")
    waiting = Phone("dev_newmac", "Mac mini")
    broker.devices.add(waiting.device_id, waiting.name, waiting.public_key, waiting.enc_public_key, "mac")
    assert broker.devices.get(waiting.device_id) is None  # paired, not yet an approver
    api = admin_for(broker)
    app = MacApp(phone, broker.broker_id)
    app.open_session(api)  # learns the transport key

    data = ok(app.write(api, "devices.grant_keys", {"device_id": waiting.device_id}))
    assert data["started"] and started and waiting.device_id in started[0]
    # The one handing over must count; a waiting device cannot be the source.
    assert refused(app.write(api, "devices.grant_keys", {"device_id": phone.device_id, "via": waiting.device_id})) == "not_found"
    broker.devices.remove(waiting.device_id)
    assert refused(app.write(api, "devices.grant_keys", {"device_id": waiting.device_id})) == "not_found"


# -- sandbox: the hand-over and hand-off used the relay's tailnet name -----------------


def test_broker_reaches_its_own_relay_over_loopback(tmp_path, monkeypatch):
    from agent_auth import daemon

    state.save_relay_config(tmp_path, {
        "base_url": "https://relay.tailnet.ts.net", "local_url": "http://127.0.0.1:8787",
        "mailbox_id": "mbx_1", "broker_token": "rb_x", "device_token": "rd_x",
    })
    monkeypatch.setattr(daemon.sessions, "HOME", tmp_path)
    channel = daemon.sessions._relay_channel()
    assert str(channel._http.base_url).rstrip("/") == "http://127.0.0.1:8787"


# -- sandbox: test_the_mac_can_approve_a_login (before the Mac was confirmed) ------


async def test_answer_from_a_device_that_does_not_count_does_not_end_the_login(relay, devices, audit, phone):
    box, brk, dev = relay
    mb = box["mailbox_id"]
    waiting = Phone("dev_pending_mac", "Mac mini")
    devices.add(waiting.device_id, waiting.name, waiting.public_key, waiting.enc_public_key, "mac")
    assert devices.get(waiting.device_id) is None

    key = signing.generate_private_key()
    svc = ApprovalService(
        broker_id="brk_test", key=key, devices=devices, audit=audit,
        channels=[RelayChannel(BASE, mb, box["broker_token"], client=brk)],
    )

    async def apps():
        async def pending():
            for _ in range(200):
                rows = (await dev.get(f"/v1/mailboxes/{mb}/requests")).json()["requests"]
                if rows:
                    return SignedRequest.model_validate(rows[0]["envelope"])
                await asyncio.sleep(0.01)
            raise AssertionError("the request was not shown to the apps")

        signed = await pending()
        url = f"/v1/mailboxes/{mb}/requests/{signed.request.id}/decision"
        # The waiting Mac approves first, then something posts junk.
        assert (await dev.post(url, json={"envelope": waiting.decide(signed).model_dump(mode="json")})).status_code == 202
        assert (await dev.post(url, json={"envelope": {"hello": "there"}})).status_code == 202
        # The request comes back to the apps once the broker has passed over both.
        signed = await pending()
        assert (await dev.post(url, json={"envelope": phone.decide(signed).model_dump(mode="json")})).status_code == 202

    answering = asyncio.create_task(apps())
    grant = await svc.request(
        origin="https://github.com", account="work", methods=[Method.PASSWORD],
        agent=AgentInfo(client="t", session="s"), timeout_s=10,
    )
    await answering
    assert grant.device_id == phone.device_id
    ignored = [json.loads(line) for line in audit._path.read_text().splitlines()]
    assert any(e.get("event") == "approval.ignored" and e.get("device") == waiting.device_id for e in ignored)


async def test_a_yes_from_an_approver_without_the_keys_does_not_end_the_login(relay, devices, audit, phone, tmp_path):
    from agent_auth.vault.base import PasswordLogin, Secret
    from agent_auth.vault.local import LocalVault
    from conftest import add_approver

    origin = "https://github.com"
    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.set_password(origin, "work", PasswordLogin("me", Secret("pw")))
    mac = Phone("dev_new_mac", "Mac mini")  # it counts, but was not given the keys yet
    add_approver(devices, phone, mac, "mac")

    box, brk, dev = relay
    mb = box["mailbox_id"]
    svc = ApprovalService(
        broker_id="brk_test", key=signing.generate_private_key(), devices=devices, audit=audit,
        channels=[RelayChannel(BASE, mb, box["broker_token"], client=brk)],
    )
    asking = asyncio.create_task(svc.request(
        origin=origin, account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"),
        keys=vault.key_requests(origin, "work", [Method.PASSWORD]), timeout_s=10,
    ))
    for who in (mac, phone):
        rows = []
        while not rows:
            await asyncio.sleep(0.01)
            rows = (await dev.get(f"/v1/mailboxes/{mb}/requests")).json()["requests"]
        signed = SignedRequest.model_validate(rows[0]["envelope"])
        url = f"/v1/mailboxes/{mb}/requests/{signed.request.id}/decision"
        assert (await dev.post(url, json={"envelope": who.decide(signed).model_dump(mode="json")})).status_code == 202
    grant = await asking
    assert grant.device_id == phone.device_id and grant.keys
    assert [e["why"] for e in audit.tail(20) if e["event"] == "approval.ignored"] == ["holds no key for this login"]


def test_whose_yes_is_passed_over(devices, phone):
    from types import SimpleNamespace as NS

    from agent_auth.approvals.channels.base import cannot_serve
    from agent_auth.approvals.models import Verdict
    from conftest import add_approver

    add_approver(devices, phone, Phone("dev_b", "B"))

    def said(who, *, verdict=Verdict.APPROVE, otp=None, holders=(), passkey=None):
        request = NS(keys=[NS(item="i", device_id=h) for h in holders], webauthn=passkey and NS(device_id=passkey))
        return cannot_serve(request, NS(device_id=who, verdict=verdict, otp=otp), devices)

    me = phone.device_id
    assert said("dev_b", holders=[me]) and said("dev_b", passkey=me)
    assert said("dev_b", holders=[me], verdict=Verdict.DENY) is None  # a No always counts
    assert said("dev_b", passkey=me, verdict=Verdict.DENY) is None
    assert said("dev_b", holders=[me], otp="123456") is None  # a typed code needs no key
    assert said("dev_b", holders=[me, "dev_b"]) is None and said("dev_b") is None
    assert said("dev_b", holders=["dev_elsewhere"]) is None  # nobody here could do better: refused at once instead

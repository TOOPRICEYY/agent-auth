"""The streamed hand-off: protocol checks, the relay round trip, and a real page."""

from __future__ import annotations

import asyncio
import base64
import time

import httpx
import pytest
from conftest import Phone, chromium_path

from agent_auth import handoff
from agent_auth.approvals import signing
from agent_auth.approvals.models import AgentInfo, Verdict
from agent_auth.handoff import (
    HandoffDecision,
    HandoffDenied,
    HandoffRejected,
    SignedHandoffDecision,
    Stream,
    StreamError,
)

ORIGIN = "https://example.com"
BROKER_KEY = signing.generate_private_key()


def request(**kw):
    return handoff.build_request(
        broker_id="brk_test", key=BROKER_KEY, origin=ORIGIN, session="demo", reason="open the PR",
        agent=AgentInfo(client="t", session="demo"), **kw,
    )


def answer(phone: Phone, signed, verdict=Verdict.APPROVE, *, stream_key=None):
    """What the app does: a one-time key of its own, and a signed decision naming it."""
    mine = signing.generate_private_key()
    decision = HandoffDecision(
        kind="handoff",
        request_id=signed.request.id,
        request_hash=handoff.request_hash(signed.request),
        verdict=verdict,
        device_id=phone.device_id,
        decided_at=int(time.time()),
        stream_key=stream_key if stream_key is not None else (signing.public_key_b64u(mine) if verdict is Verdict.APPROVE else ""),
    )
    return SignedHandoffDecision(decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json"))), mine


def test_only_an_approver_that_counts_can_take_the_page(devices, phone):
    signed, _ = request()
    reply, _ = answer(phone, signed)
    assert handoff.accept(signed, reply, devices).device_id == phone.device_id

    stranger = Phone("dev_stranger")  # not paired with this computer
    with pytest.raises(HandoffRejected, match="unknown device"):
        handoff.accept(signed, answer(stranger, signed)[0], devices)

    forged, _ = answer(phone, signed)
    forged.decision.stream_key = signing.public_key_b64u(signing.generate_private_key())  # relay swaps the key
    with pytest.raises(HandoffRejected, match="signature"):
        handoff.accept(signed, forged, devices)

    with pytest.raises(HandoffRejected, match="different request"):
        handoff.accept(request()[0], reply, devices)
    with pytest.raises(HandoffRejected, match="expired"):
        handoff.accept(signed, reply, devices, now=signed.request.expires_at)
    with pytest.raises(HandoffRejected, match="policy"):
        handoff.accept(signed, reply, devices, may_approve=lambda d, o: False)
    with pytest.raises(HandoffDenied):
        handoff.accept(signed, answer(phone, signed, Verdict.DENY)[0], devices)


def test_both_ends_derive_the_same_keys_and_nobody_else_does(devices, phone):
    signed, broker_private = request()
    reply, phone_private = answer(phone, signed)
    h = handoff.request_hash(signed.request)
    broker_keys = handoff.stream_keys(broker_private, reply.decision.stream_key, h)
    assert broker_keys == handoff.stream_keys(phone_private, signed.request.stream_key, h)
    down, up = Stream.broker(signed.request.id, broker_keys), Stream.device(signed.request.id, broker_keys)

    _, data = down.seal({"t": "frame", "url": ORIGIN})
    assert up.open(data)["url"] == ORIGIN
    with pytest.raises(StreamError):  # the same message again
        up.open(data)
    _, tap = up.seal({"t": "tap", "x": 0.5, "y": 0.5})
    with pytest.raises(StreamError):  # a picture sent down cannot be reflected back as input
        Stream.broker(signed.request.id, broker_keys).open(down.seal({"t": "tap", "x": 0, "y": 0})[1])
    assert down.open(tap)["t"] == "tap"

    # Someone with another key pair (the relay, another phone on the mailbox) gets other keys.
    other = handoff.stream_keys(signing.generate_private_key(), signed.request.stream_key, h)
    with pytest.raises(StreamError):
        Stream.broker(signed.request.id, other).open(up.seal({"t": "text", "s": "x"})[1])
    # And a stream for another request cannot be fed this one's messages.
    with pytest.raises(StreamError):
        Stream.device("hnd_other", broker_keys).open(down.seal({"t": "frame"})[1])


def test_only_known_input_is_acted_on():
    ok = [{"t": "tap", "x": 0, "y": 1}, {"t": "text", "s": "hi"}, {"t": "key", "k": "Enter"}, {"t": "scroll", "dy": -1}, {"t": "back"}, {"t": "done"}]
    assert all(handoff.check_input(m) for m in ok)
    bad = [
        {"t": "tap", "x": 2, "y": 0}, {"t": "key", "k": "Control+L"}, {"t": "text", "s": ""}, {"t": "text", "s": "x" * 1000},
        {"t": "goto", "url": "https://evil.example"}, {"t": "eval", "js": "1"}, {"t": "scroll", "dy": 99}, {},
    ]
    assert not any(handoff.check_input(m) for m in bad)


# -- through the relay ----------------------------------------------------------

relay_app = pytest.importorskip("agent_auth_relay.app")


class FakeScreen:
    def __init__(self):
        self.applied, self.stopped, self._on_frame = [], False, None

    async def start(self, on_frame):
        self._on_frame = on_frame
        on_frame(b"\xff\xd8first", 100, 50)

    async def apply(self, event):
        self.applied.append(event)
        self._on_frame(b"\xff\xd8after-" + event["t"].encode(), 100, 50)

    def url(self):
        return ORIGIN + "/login"

    async def stop(self):
        self.stopped = True


@pytest.fixture
async def relay():
    app = relay_app.create_app(providers={})
    transport = httpx.ASGITransport(app=app)
    base = "http://relay.test"
    async with httpx.AsyncClient(transport=transport, base_url=base) as anon:
        box = (await anon.post("/v1/mailboxes")).json()
    broker = httpx.AsyncClient(transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['broker_token']}"})
    device = httpx.AsyncClient(transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['device_token']}"})
    from agent_auth.approvals.channels.relay import RelayChannel

    yield RelayChannel(base, box["mailbox_id"], box["broker_token"], client=broker), device, box["mailbox_id"]
    await broker.aclose()
    await device.aclose()


async def test_a_hand_off_end_to_end_through_the_relay(relay, devices, phone, audit):
    channel, device_http, mbx = relay
    signed, broker_private = request()
    screen = FakeScreen()
    run = asyncio.create_task(
        handoff.run(signed=signed, stream_private=broker_private, channel=channel, devices=devices, screen=screen, audit=audit)
    )

    # The phone: find the request, approve with a key of its own.
    for _ in range(50):
        pending = (await device_http.get(f"/v1/mailboxes/{mbx}/requests")).json()["requests"]
        if pending:
            break
        await asyncio.sleep(0.02)
    assert pending[0]["envelope"]["request"]["kind"] == "handoff"
    reply, phone_private = answer(phone, signed)
    r = await device_http.post(f"/v1/mailboxes/{mbx}/requests/{signed.request.id}/decision", json={"envelope": reply.model_dump(mode="json")})
    assert r.status_code == 202
    keys = handoff.stream_keys(phone_private, signed.request.stream_key, handoff.request_hash(signed.request))
    me = Stream.device(signed.request.id, keys)

    async def next_frame(after):
        for _ in range(100):
            r = await device_http.get(f"/v1/mailboxes/{mbx}/streams/{signed.request.id}/down", params={"after": after})
            if r.status_code == 200:
                return r.json()
            await asyncio.sleep(0.02)
        raise AssertionError("no frame")

    got = await next_frame(0)
    frame = me.open(got["data"])
    assert frame["url"] == ORIGIN + "/login" and base64.b64decode(frame["jpeg"]).startswith(b"\xff\xd8")
    assert "first" not in got["data"]  # the relay holds ciphertext only

    async def send(event):
        seq, data = me.seal(event)
        r = await device_http.post(f"/v1/mailboxes/{mbx}/streams/{signed.request.id}/up", json={"seq": seq, "data": data})
        assert r.status_code == 202

    await send({"t": "tap", "x": 0.25, "y": 0.5})
    await send({"t": "text", "s": "gabriel"})
    # Injected by someone without the key: ignored, not fatal.
    await device_http.post(f"/v1/mailboxes/{mbx}/streams/{signed.request.id}/up", json={"seq": 99, "data": "AAAA"})
    await send({"t": "goto", "url": "https://evil.example"})
    after = got["seq"]
    for _ in range(100):
        if len(screen.applied) == 2:
            break
        await asyncio.sleep(0.02)
    assert screen.applied == [{"t": "tap", "x": 0.25, "y": 0.5}, {"t": "text", "s": "gabriel"}]
    assert me.open((await next_frame(after))["data"])["t"] == "frame"
    await send({"t": "done"})
    assert await asyncio.wait_for(run, 5) == "done"
    assert screen.stopped
    r = await device_http.get(f"/v1/mailboxes/{mbx}/streams/{signed.request.id}/down")
    assert r.status_code == 404  # closed at the relay too


async def test_a_denied_or_unanswered_hand_off_shows_nothing(relay, devices, phone, audit, monkeypatch):
    channel, device_http, mbx = relay
    signed, broker_private = request()
    screen = FakeScreen()
    run = asyncio.create_task(
        handoff.run(signed=signed, stream_private=broker_private, channel=channel, devices=devices, screen=screen, audit=audit)
    )
    await asyncio.sleep(0.05)
    reply, _ = answer(phone, signed, Verdict.DENY)
    await device_http.post(f"/v1/mailboxes/{mbx}/requests/{signed.request.id}/decision", json={"envelope": reply.model_dump(mode="json")})
    assert await asyncio.wait_for(run, 5) == "denied"
    assert screen._on_frame is None  # never started

    signed, broker_private = request(answer_within_s=1)
    assert await handoff.run(
        signed=signed, stream_private=broker_private, channel=channel, devices=devices, screen=FakeScreen(), audit=audit
    ) == "timeout"


async def test_relay_limits_streams(relay):
    channel, device_http, mbx = relay
    far = int(time.time()) + 60
    await channel.open_stream("s1", far)
    await channel.open_stream("s2", far)
    with pytest.raises(httpx.HTTPStatusError):
        await channel.open_stream("s3", far)
    r = await device_http.put(f"/v1/mailboxes/{mbx}/streams/s4", json={"expires_at": far})
    assert r.status_code == 403  # a phone cannot open one
    r = await device_http.post(f"/v1/mailboxes/{mbx}/streams/s1/down", json={"seq": 1, "data": "x"})
    assert r.status_code == 403  # nor write pictures
    with pytest.raises(httpx.HTTPStatusError):
        await channel.send_down("s1", 1, "x" * (1024 * 1024 + 1))


# -- a real page ----------------------------------------------------------------


@pytest.mark.skipif(chromium_path() is None, reason="no Chromium")
async def test_page_screen_streams_and_types_into_a_real_page():
    from playwright.async_api import async_playwright

    from fakesite import Site

    site = Site()
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
            page = await browser.new_page(viewport={"width": 800, "height": 600})
            await page.goto(site.origin + "/login")
            screen = handoff.PageScreen(page)
            frames = []
            await screen.start(lambda jpeg, w, h: frames.append((jpeg[:2], w, h)))
            for _ in range(50):
                if frames:
                    break
                await asyncio.sleep(0.1)
            assert frames and frames[0][0] == b"\xff\xd8"
            box = await page.locator("input[name=username]").bounding_box()
            await screen.apply({"t": "tap", "x": (box["x"] + 5) / 800, "y": (box["y"] + 5) / 600})
            await screen.apply({"t": "text", "s": "gabriel"})
            assert await page.locator("input[name=username]").input_value() == "gabriel"
            await screen.apply({"t": "key", "k": "Tab"})
            await screen.apply({"t": "text", "s": "pw"})
            assert await page.locator("input[name=password]").input_value() == "pw"
            await screen.stop()
            await browser.close()
    finally:
        site.close()


# -- cross-language: the TypeScript phone answers the Python broker's hand-off ----


def test_phone_vector_hand_off_is_accepted_and_its_input_opens(tmp_path):
    import json
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric import ec

    from agent_auth.approvals.canonical import b64u_decode
    from agent_auth.approvals.devices import DeviceRegistry
    from agent_auth.handoff import SignedHandoffRequest

    vectors = Path(__file__).parent.parent / "protocol" / "testvectors"
    broker = json.loads((vectors / "broker-v1.json").read_text())
    device = json.loads((vectors / "device-v1.json").read_text())
    devices = DeviceRegistry(tmp_path / "devices.json")
    devices.add("dev_test", "Test phone", device["device_public_key"], broker["pairing"]["device"]["enc_public_key"])
    h = broker["handoff"]
    signed = SignedHandoffRequest(request=h["request"], sig=h["sig"])
    reply = SignedHandoffDecision(decision=device["handoff"]["decision"], sig=device["handoff"]["sig"])
    assert handoff.accept(signed, reply, devices, now=h["request"]["created_at"] + 10).device_id == "dev_test"

    # The broker's side of the keys, from its fixed one-time key (bytes 11..42, as in protocol/gen.py).
    broker_private = ec.derive_private_key(int.from_bytes(bytes(range(11, 43)), "big"), ec.SECP256R1())
    keys = handoff.stream_keys(broker_private, reply.decision.stream_key, h["request_hash"])
    assert [k.hex() for k in keys] == [b64u_decode(k).hex() for k in h["keys"]]
    assert Stream.broker(signed.request.id, keys).open(device["handoff"]["up"]) == {"t": "text", "s": "gabriel"}


async def test_a_second_hand_off_cannot_start_while_the_first_is_still_opening_its_page(devices, audit, monkeypatch):
    """Opening the page takes time. The slot must be taken before that wait, not after it."""
    from types import SimpleNamespace

    from agent_auth import daemon
    from agent_auth.policy.engine import PolicyEngine

    page_may_open = asyncio.Event()
    rung = []

    class Page:
        url = "https://example.com/login"

        def on(self, *a):
            pass

        async def goto(self, *a, **kw):
            await page_may_open.wait()

    async def ctx_for(name, *, headless):
        return SimpleNamespace(pages=[Page()])

    async def run(*, signed, **kw):
        rung.append(signed.request.session)
        await asyncio.Event().wait()

    broker = SimpleNamespace(broker_id="brk_test", key=BROKER_KEY, devices=devices, policy=PolicyEngine(), audit=audit)
    monkeypatch.setattr(daemon.sessions, "_relay_channel", lambda: object())
    monkeypatch.setattr(daemon.browsing, "_ctx_for", ctx_for)
    monkeypatch.setattr(daemon.core, "_broker", lambda: broker)
    monkeypatch.setattr(daemon.browsing, "_touch", lambda *a, **kw: None)
    monkeypatch.setattr(handoff, "run", run)
    monkeypatch.setattr(daemon.sessions, "handoffs", {})
    monkeypatch.setattr(daemon.sessions, "_handoff_starting", set())
    monkeypatch.setattr(daemon.sessions, "_handoff_quiet", {})

    first = asyncio.create_task(daemon.sessions._start_handoff("one", daemon.sessions.SignInIn(url="https://example.com/login")))
    await asyncio.sleep(0.01)  # `one` is now waiting for its page
    # Answered at once. Without the reservation this call would go on to open a page of its own.
    second = await asyncio.wait_for(
        daemon.sessions._start_handoff("two", daemon.sessions.SignInIn(url="https://other.example/login")), timeout=2
    )
    assert second["ok"] is False and "already signing in" in second["message"]

    page_may_open.set()
    assert (await first)["ok"] is True
    await asyncio.sleep(0.01)
    assert rung == ["one"] and list(daemon.sessions.handoffs) == ["one"] and not daemon.sessions._handoff_starting
    # Still one at a time once it is live, and the slot frees when the page could not be opened.
    assert (await daemon.sessions._start_handoff("two", daemon.sessions.SignInIn(url="https://other.example/login")))["ok"] is False
    daemon.sessions.handoffs.pop("one").cancel()

    class Broken:
        async def goto(self, *a, **kw):
            raise RuntimeError("net::ERR_NAME_NOT_RESOLVED")

    async def broken_ctx(name, *, headless):
        return SimpleNamespace(pages=[Broken()])

    monkeypatch.setattr(daemon.browsing, "_ctx_for", broken_ctx)
    assert (await daemon.sessions._start_handoff("three", daemon.sessions.SignInIn(url="https://nowhere.example/")))["ok"] is False
    assert not daemon.sessions._handoff_starting


@pytest.mark.parametrize("outcome, wait", [("timeout", 30), ("denied", 600), ("rejected", 600)])
async def test_how_long_a_site_waits_after_a_hand_off(devices, audit, monkeypatch, tmp_path, outcome, wait):
    from types import SimpleNamespace

    from agent_auth import daemon
    from agent_auth.policy.budget import PromptBudget
    from agent_auth.policy.engine import PolicyEngine

    async def run(**kw):
        return outcome

    budget = PromptBudget(tmp_path / "prompts.json")
    broker = SimpleNamespace(
        broker_id="brk_test", key=BROKER_KEY, devices=devices, policy=PolicyEngine(), audit=audit, budget=budget
    )
    monkeypatch.setattr(daemon.core, "_broker", lambda: broker)
    monkeypatch.setattr(handoff, "run", run)
    monkeypatch.setattr(daemon.sessions, "handoffs", {})
    monkeypatch.setattr(daemon.sessions, "_handoff_quiet", {})
    body = daemon.sessions.SignInIn(url="https://example.com/login")
    assert daemon.sessions._run_handoff("one", body, "https://example.com", None, object())["ok"]
    await daemon.sessions.handoffs["one"]
    waits = {**budget._read()[1], **daemon.sessions._handoff_quiet}
    assert waits["https://example.com"] - time.time() == pytest.approx(wait, abs=2)

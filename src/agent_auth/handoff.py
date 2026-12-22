"""Signing in by hand through the approver app, when no window can be shown.

In separate-user mode the broker's browser belongs to another account and is
outside your desktop session, so a window it opened would never reach your
screen. Instead the browser runs without a window, and the approver app shows
it: the broker streams pictures of the page to the phone, and the phone sends
back taps and typing.

What has to hold, and how:

* Only the approver you approve on can see or drive the page. The broker and
  the phone each make a one-time key pair for this hand-off; the request and
  the decision carry the public halves and are signed, by the broker and by a
  paired approver respectively. Both ends derive the stream keys from the two
  one-time keys (ECDH, then HKDF salted with the request's hash), so the relay
  in the middle carries only ciphertext and cannot read the page, read what
  you type, or inject input. Neither can another phone sharing the mailbox.
* What you see is the page as it is. Every picture carries the address the
  browser is at, and the app shows its origin above the picture.
* An agent on the computer does not see the page either. The browser is the
  service account's, and `browse` refuses a session while a hand-off is live.
* Nothing replays. Each direction has its own key and a counter in the nonce;
  a message whose counter is not higher than the last one is dropped.

Wire format of one stream message (both directions):

    data = b64u( counter(8, big-endian) || AES-256-GCM(key, nonce, json, aad) )
    nonce = 0x00000000 || counter(8)
    aad   = canonical {"purpose": "agent-auth/handoff-stream/v1", "request_id": ..., "dir": "down"|"up"}

Down (broker to phone): {"t": "frame", "url", "w", "h", "jpeg": b64}.
Up (phone to broker): {"t": "tap", "x", "y"} with x and y from 0 to 1 of the
picture, {"t": "text", "s"}, {"t": "key", "k"} for the keys in KEYS,
{"t": "scroll", "dy"} in picture heights, {"t": "back"}, {"t": "done"}.
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
from typing import Literal, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field

from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.models import PROTOCOL_VERSION, AgentInfo, Verdict
from agent_auth.policy.budget import ANSWER_WITHIN_S

SESSION_MAX_S = 600  # to finish signing in once approved
KEYS = ("Enter", "Backspace", "Tab", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight")
MAX_TEXT = 512
_CURVE = ec.SECP256R1()


class HandoffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["handoff"]
    id: str
    broker_id: str
    created_at: int
    expires_at: int
    origin: str = Field(description="Where the page starts. The app shows where it is now on every picture.")
    session: str
    reason: str
    agent: AgentInfo
    stream_key: str = Field(description="The broker's one-time public key for this hand-off.")


class SignedHandoffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: HandoffRequest
    sig: str


class HandoffDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["handoff"]
    request_id: str
    request_hash: str
    verdict: Verdict
    device_id: str
    decided_at: int
    stream_key: str = Field(default="", description="The approver's one-time public key. Empty on a deny.")


class SignedHandoffDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: HandoffDecision
    sig: str


class HandoffRejected(Exception):
    pass


class HandoffDenied(Exception):
    pass


def request_hash(request: HandoffRequest) -> str:
    return sha256_b64u(canonical_bytes(request.model_dump(mode="json")))


def build_request(
    *,
    broker_id: str,
    key: ec.EllipticCurvePrivateKey,
    origin: str,
    session: str,
    reason: str,
    agent: AgentInfo,
    now: int | None = None,
    answer_within_s: int = ANSWER_WITHIN_S,
    stream_private: ec.EllipticCurvePrivateKey | None = None,
) -> tuple[SignedHandoffRequest, ec.EllipticCurvePrivateKey]:
    """A signed request, and the one-time private key that goes with it."""
    now = int(time.time()) if now is None else now
    stream_private = stream_private or ec.generate_private_key(_CURVE)
    request = HandoffRequest(
        kind="handoff",
        id="hnd_" + secrets.token_urlsafe(12),
        broker_id=broker_id,
        created_at=now,
        expires_at=now + answer_within_s,
        origin=origin,
        session=session,
        reason=reason[:500],
        agent=agent,
        stream_key=signing.public_key_b64u(stream_private),
    )
    return SignedHandoffRequest(request=request, sig=signing.sign(key, request.model_dump(mode="json"))), stream_private


def accept(
    signed_request: SignedHandoffRequest,
    signed_decision: SignedHandoffDecision,
    devices: DeviceRegistry,
    may_approve=lambda device, origin: True,
    now: int | None = None,
) -> Device:
    """Check an answer. Returns the approver; raises HandoffRejected or HandoffDenied."""
    now = int(time.time()) if now is None else now
    request, decision = signed_request.request, signed_decision.decision
    device = devices.get(decision.device_id)
    if device is None:
        raise HandoffRejected("answer from a device that is not an approver")
    if not signing.verify(device.public_key, decision.model_dump(mode="json"), signed_decision.sig):
        raise HandoffRejected("bad signature")
    if not may_approve(device, request.origin):
        raise HandoffRejected("policy does not accept this approver for this site")
    if decision.request_id != request.id or decision.request_hash != request_hash(request):
        raise HandoffRejected("answer is for a different request")
    if now >= request.expires_at:
        raise HandoffRejected("answer arrived after the request expired")
    if decision.verdict is Verdict.DENY:
        raise HandoffDenied("the user declined to sign in from the approver app")
    if not decision.stream_key:
        raise HandoffRejected("approval carries no stream key")
    return device


def _aad(request_id: str, direction: str) -> bytes:
    return canonical_bytes({"purpose": "agent-auth/handoff-stream/v1", "request_id": request_id, "dir": direction})


def stream_keys(my_private: ec.EllipticCurvePrivateKey, their_public: str, req_hash: str) -> tuple[bytes, bytes]:
    """(down, up): broker-to-phone and phone-to-broker keys. Both ends get the same pair."""
    try:
        theirs = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, b64u_decode(their_public))
    except ValueError as e:
        raise HandoffRejected("stream key is not a P-256 point") from e
    shared = my_private.exchange(ec.ECDH(), theirs)
    okm = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=b64u_decode(req_hash), info=b"agent-auth/handoff/v1"
    ).derive(shared)
    return okm[:32], okm[32:]


class StreamError(Exception):
    """A message that did not decrypt, or came out of order. Dropped."""


class Stream:
    """One end of an encrypted hand-off stream."""

    def __init__(self, request_id: str, send_key: bytes, recv_key: bytes, *, send_dir: str):
        recv_dir = "up" if send_dir == "down" else "down"
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._send_aad, self._recv_aad = _aad(request_id, send_dir), _aad(request_id, recv_dir)
        self._sent, self._seen = 0, 0

    @classmethod
    def broker(cls, request_id: str, keys: tuple[bytes, bytes]) -> Stream:
        return cls(request_id, keys[0], keys[1], send_dir="down")

    @classmethod
    def device(cls, request_id: str, keys: tuple[bytes, bytes]) -> Stream:
        return cls(request_id, keys[1], keys[0], send_dir="up")

    def seal(self, message: dict) -> tuple[int, str]:
        self._sent += 1
        counter = self._sent.to_bytes(8, "big")
        body = self._send.encrypt(b"\0\0\0\0" + counter, json.dumps(message, separators=(",", ":")).encode(), self._send_aad)
        return self._sent, b64u_encode(counter + body)

    def open(self, data: str) -> dict:
        try:
            raw = b64u_decode(data)
            counter = int.from_bytes(raw[:8], "big")
            if counter <= self._seen:
                raise StreamError("replayed or out of order")
            plain = self._recv.decrypt(b"\0\0\0\0" + raw[:8], raw[8:], self._recv_aad)
        except (ValueError, InvalidTag) as e:
            raise StreamError("did not decrypt") from e
        self._seen = counter
        message = json.loads(plain)
        if not isinstance(message, dict):
            raise StreamError("not an object")
        return message


def check_input(message: dict) -> dict | None:
    """The input event if it is one the broker will act on, else None."""
    t = message.get("t")
    num = (int, float)
    if t == "tap" and isinstance(message.get("x"), num) and isinstance(message.get("y"), num):
        if 0 <= message["x"] <= 1 and 0 <= message["y"] <= 1:
            return {"t": "tap", "x": float(message["x"]), "y": float(message["y"])}
    elif t == "text" and isinstance(message.get("s"), str) and 0 < len(message["s"]) <= MAX_TEXT:
        return {"t": "text", "s": message["s"]}
    elif t == "key" and message.get("k") in KEYS:
        return {"t": "key", "k": message["k"]}
    elif t == "scroll" and isinstance(message.get("dy"), num) and -5 <= message["dy"] <= 5:
        return {"t": "scroll", "dy": float(message["dy"])}
    elif t in ("back", "done"):
        return {"t": t}
    return None


# -- running one hand-off ----------------------------------------------------


class Screen(Protocol):
    """The page being handed over. PageScreen is the real one; tests use a fake."""

    async def start(self, on_frame) -> None:
        """Begin calling on_frame(jpeg_bytes, width, height) as the page changes."""
        ...

    async def apply(self, event: dict) -> None: ...

    def url(self) -> str: ...

    async def stop(self) -> None: ...


async def run(
    *,
    signed: SignedHandoffRequest,
    stream_private: ec.EllipticCurvePrivateKey,
    channel,
    devices: DeviceRegistry,
    screen: Screen,
    may_approve=lambda device, origin: True,
    audit=None,
    session_s: int = SESSION_MAX_S,
) -> str:
    """Ask, then stream until the approver says done or time runs out.

    Returns "done", "timeout", "denied" or "rejected". Never raises for
    anything the approver or the relay does.
    """
    request = signed.request
    log = audit.append if audit is not None else (lambda *a, **k: None)
    await channel.deliver(signed)
    from agent_auth.approvals.channels.base import MalformedAnswer

    try:
        answer = await channel.wait(request.id, request.expires_at - request.created_at, SignedHandoffDecision)
    except MalformedAnswer as e:
        log("handoff.rejected", request_id=request.id, origin=request.origin, why=str(e))
        return "rejected"
    finally:
        await channel.cancel(request.id)
    if answer is None:
        log("handoff.timeout", request_id=request.id, origin=request.origin)
        return "timeout"
    try:
        device = accept(signed, answer, devices, may_approve)
    except HandoffDenied:
        log("handoff.denied", request_id=request.id, origin=request.origin)
        return "denied"
    except HandoffRejected as e:
        log("handoff.rejected", request_id=request.id, origin=request.origin, reason=str(e))
        return "rejected"
    stream = Stream.broker(request.id, stream_keys(stream_private, answer.decision.stream_key, request_hash(request)))
    log("handoff.started", request_id=request.id, origin=request.origin, device=device.device_id)

    deadline = time.monotonic() + session_s
    await channel.open_stream(request.id, int(time.time()) + session_s)
    latest: asyncio.Queue = asyncio.Queue(maxsize=1)

    def on_frame(jpeg: bytes, width: int, height: int) -> None:
        frame = {"t": "frame", "url": screen.url(), "w": width, "h": height, "jpeg": base64.b64encode(jpeg).decode()}
        if latest.full():  # keep only the newest
            latest.get_nowait()
        latest.put_nowait(frame)

    async def send_frames() -> None:
        while True:
            frame = await latest.get()
            seq, data = stream.seal(frame)
            try:
                await channel.send_down(request.id, seq, data)
            except Exception:
                pass  # the next frame will try again; the deadline ends it

    outcome = "timeout"
    sender = asyncio.create_task(send_frames())
    try:
        await screen.start(on_frame)
        while time.monotonic() < deadline and outcome != "done":
            try:
                batch = await asyncio.wait_for(channel.receive_up(request.id), timeout=max(1, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                break
            if batch is None:
                break
            for data in batch:
                try:
                    event = check_input(stream.open(data))
                except StreamError:
                    continue  # not from the approver; drop
                if event is None:
                    continue
                if event["t"] == "done":
                    outcome = "done"
                    break
                await screen.apply(event)
    finally:
        sender.cancel()
        await screen.stop()
        await channel.close_stream(request.id)
    log("handoff.ended", request_id=request.id, origin=request.origin, outcome=outcome)
    return outcome


class PageScreen:
    """A Playwright page, shown through the DevTools screencast and driven by its input API."""

    def __init__(self, page):
        self._page = page
        self._cdp = None

    def url(self) -> str:
        return self._page.url

    async def start(self, on_frame) -> None:
        self._cdp = await self._page.context.new_cdp_session(self._page)

        async def frame(params) -> None:
            meta = params.get("metadata", {})
            try:
                await self._cdp.send("Page.screencastFrameAck", {"sessionId": params["sessionId"]})
            except Exception:
                return
            on_frame(base64.b64decode(params["data"]), int(meta.get("deviceWidth", 0)), int(meta.get("deviceHeight", 0)))

        self._cdp.on("Page.screencastFrame", lambda params: asyncio.ensure_future(frame(params)))
        await self._cdp.send(
            "Page.startScreencast", {"format": "jpeg", "quality": 60, "maxWidth": 1280, "maxHeight": 1280, "everyNthFrame": 1}
        )

    def _viewport(self) -> tuple[int, int]:
        size = self._page.viewport_size or {"width": 1280, "height": 860}
        return size["width"], size["height"]

    async def apply(self, event: dict) -> None:
        width, height = self._viewport()
        t = event["t"]
        if t == "tap":
            await self._page.mouse.click(event["x"] * width, event["y"] * height)
        elif t == "text":
            await self._page.keyboard.insert_text(event["s"])
        elif t == "key":
            await self._page.keyboard.press(event["k"])
        elif t == "scroll":
            await self._page.mouse.wheel(0, event["dy"] * height)
        elif t == "back":
            await self._page.go_back()

    async def stop(self) -> None:
        if self._cdp is not None:
            try:
                await self._cdp.send("Page.stopScreencast")
                await self._cdp.detach()
            except Exception:
                pass
            self._cdp = None

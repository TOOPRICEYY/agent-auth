from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import (
    Decision,
    GrantScope,
    ReleasedKey,
    SealedText,
    SignedDecision,
    SignedRequest,
    Verdict,
)
from agent_auth.audit.log import AuditLog


class Phone:
    """Stands in for the mobile app: holds a device key and signs decisions."""

    def __init__(self, device_id: str = "dev_test", name: str = "Test phone"):
        self.device_id = device_id
        self.name = name
        self.key = signing.generate_private_key()
        self.public_key = signing.public_key_b64u(self.key)
        self.enc_key = signing.generate_private_key()
        self.enc_public_key = signing.public_key_b64u(self.enc_key)

    def release(self, request) -> list[ReleasedKey]:
        """Open each vault key sealed to this phone and re-seal it to the request's reply key.

        The context is rebuilt from the origin and account in the request,
        exactly as the app does from what it shows on screen.
        """
        out = []
        for k in request.keys:
            if k.device_id != self.device_id:
                continue
            key = sealed.open_box(
                self.enc_key,
                sealed.SealedBox(epk=k.epk, ct=k.ct),
                sealed.vault_key_info(request.origin, request.account, k.item),
            )
            box = sealed.seal(request.reply_key, key, sealed.reply_key_info(request.id, k.item))
            out.append(ReleasedKey(item=k.item, epk=box.epk, ct=box.ct))
        return out

    def decide(
        self,
        signed_request: SignedRequest,
        verdict: Verdict = Verdict.APPROVE,
        *,
        scope: GrantScope = GrantScope.ONCE,
        ttl_s: int = 0,
        otp: str | None = None,
        decided_at: int | None = None,
    ) -> SignedDecision:
        request = signed_request.request
        approve = verdict is Verdict.APPROVE
        sealed_otp = None
        if approve and otp:
            box = sealed.seal(request.reply_key, otp.encode(), sealed.otp_info(request.id))
            sealed_otp = SealedText(epk=box.epk, ct=box.ct)
        decision = Decision(
            request_id=request.id,
            request_hash=sha256_b64u(canonical_bytes(request.model_dump(mode="json"))),
            verdict=verdict,
            scope=scope,
            ttl_s=ttl_s,
            device_id=self.device_id,
            decided_at=decided_at if decided_at is not None else int(time.time()),
            keys=self.release(request) if approve else [],
            otp=sealed_otp,
        )
        return SignedDecision(decision=decision, sig=signing.sign(self.key, decision.model_dump(mode="json")))


def phone_decide_fill(
    phone: Phone, signed_request, pin: bytes, verdict: Verdict = Verdict.APPROVE, *, otp: str | None = None,
    pinned_key: str | None = None, decided_at: int | None = None, never: bool = False, old_app: bool = False,
):
    """What the app does for a browser fill: re-seal the item keys to the Chrome it pinned, and MAC the answer.

    `pinned_key` is the extension key the phone scanned; it defaults to the one
    in the request, i.e. a phone that has pinned exactly the browser asking.
    """
    import hashlib
    import hmac

    from agent_auth.approvals import fill
    from agent_auth.approvals.models import FillDecision, SignedFillDecision

    request = signed_request.request
    target = pinned_key or request.browser.enc_public_key
    keys, sealed_otp = [], None
    if verdict is Verdict.APPROVE:
        for k in request.keys:
            if k.device_id != phone.device_id:
                continue
            key = sealed.open_box(
                phone.enc_key, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.vault_key_info(request.origin, request.account, k.item)
            )
            box = sealed.seal(target, key, sealed.fill_key_info(request.id, k.item))
            keys.append(ReleasedKey(item=k.item, epk=box.epk, ct=box.ct))
        if otp:
            box = sealed.seal(target, otp.encode(), sealed.fill_otp_info(request.id))
            sealed_otp = SealedText(epk=box.epk, ct=box.ct)
    decision = FillDecision(
        kind="browser_fill",
        request_id=request.id,
        request_hash=sha256_b64u(canonical_bytes(request.model_dump(mode="json"))),
        verdict=verdict,
        device_id=phone.device_id,
        decided_at=decided_at if decided_at is not None else int(time.time()),
        keys=keys,
        otp=sealed_otp,
        # Sent only for a request the agent started, as the app does. `old_app`
        # is an app from before the agent could ask: it sends neither.
        **({"asked_by": "agent", "never_for_agent": never} if request.asked_by == "agent" and not old_app else {}),
    )
    from agent_auth.approvals.canonical import b64u_encode

    decision.browser_mac = b64u_encode(hmac.new(pin, fill.mac_input(decision), hashlib.sha256).digest())
    return SignedFillDecision(decision=decision, sig=signing.sign(phone.key, fill.wire(decision)))


@pytest.fixture
def phone() -> Phone:
    return Phone()


@pytest.fixture
def devices(tmp_path: Path, phone: Phone) -> DeviceRegistry:
    registry = DeviceRegistry(tmp_path / "devices.json")
    registry.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    return registry


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl")


def chromium_path() -> str | None:
    """A Chromium to run browser tests against, or None to skip them.

    Order: AGENT_AUTH_TEST_CHROMIUM, then the one `playwright install chromium`
    put in place, then a system-provided build.
    """
    candidates = [os.environ.get("AGENT_AUTH_TEST_CHROMIUM")]
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            candidates.append(pw.chromium.executable_path)
    except Exception:
        pass
    candidates.append("/opt/pw-browsers/chromium")
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def phone_decide_session(phone: Phone, pending_request, pin: bytes, verdict: Verdict = Verdict.APPROVE, *, never: bool = False):
    """What the app does for a session hand-over: release the item keys to the broker's reply key, and MAC the answer for Chrome."""
    import hashlib
    import hmac

    from agent_auth.approvals import handover
    from agent_auth.approvals.models import SessionDecision, SignedSessionDecision

    request = pending_request.request
    keys = []
    if verdict is Verdict.APPROVE:
        for k in request.keys:
            if k.device_id != phone.device_id:
                continue
            key = sealed.open_box(
                phone.enc_key, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.vault_key_info(request.origin, request.account, k.item)
            )
            box = sealed.seal(request.reply_key, key, sealed.reply_key_info(request.id, k.item))
            keys.append(ReleasedKey(item=k.item, epk=box.epk, ct=box.ct))
    decision = SessionDecision(
        kind="browser_session",
        request_id=request.id,
        request_hash=sha256_b64u(canonical_bytes(request.model_dump(mode="json"))),
        verdict=verdict,
        device_id=phone.device_id,
        decided_at=int(time.time()),
        keys=keys,
        never_for_agent=never and verdict is Verdict.DENY,
    )
    from agent_auth.approvals.canonical import b64u_encode

    decision.browser_mac = b64u_encode(hmac.new(pin, handover.mac_input(decision), hashlib.sha256).digest())
    return SignedSessionDecision(decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json")))


def playwright_browsers_for(tmp: Path) -> dict[str, str]:
    """Environment for a process that launches Playwright's own Chromium (the daemon does).

    Where Playwright's expected build is missing but another build is
    installed beside it (a pinned Playwright newer than the preinstalled
    browsers), point a scratch browsers folder at the installed one under
    the names Playwright looks for. Anywhere else, nothing changes.
    """
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            expected = Path(pw.chromium.executable_path)
    except Exception:
        return {}
    if expected.exists():
        return {}
    root, wanted = expected.parents[2], expected.parents[1].name  # <browsers>/chromium-NNNN/chrome-xxx/chrome
    rev = wanted.split("-", 1)[1]
    shim = tmp / "pw-browsers"
    shim.mkdir(exist_ok=True)
    for kind in ("chromium", "chromium_headless_shell"):
        have = sorted(d for d in root.glob(f"{kind}-*") if d.is_dir())
        if have and not (shim / f"{kind}-{rev}").exists():
            (shim / f"{kind}-{rev}").symlink_to(have[-1], target_is_directory=True)
    return {"PLAYWRIGHT_BROWSERS_PATH": str(shim)}

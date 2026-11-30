from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import Decision, GrantScope, SignedDecision, SignedRequest, Verdict
from agent_auth.audit.log import AuditLog


class Phone:
    """Stands in for the mobile app: holds a device key and signs decisions."""

    def __init__(self, device_id: str = "dev_test", name: str = "Test phone"):
        self.device_id = device_id
        self.name = name
        self.key = signing.generate_private_key()
        self.public_key = signing.public_key_b64u(self.key)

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
        decision = Decision(
            request_id=request.id,
            request_hash=sha256_b64u(canonical_bytes(request.model_dump(mode="json"))),
            verdict=verdict,
            scope=scope,
            ttl_s=ttl_s,
            device_id=self.device_id,
            decided_at=decided_at if decided_at is not None else int(time.time()),
            otp=otp,
        )
        return SignedDecision(decision=decision, sig=signing.sign(self.key, decision.model_dump(mode="json")))


@pytest.fixture
def phone() -> Phone:
    return Phone()


@pytest.fixture
def devices(tmp_path: Path, phone: Phone) -> DeviceRegistry:
    registry = DeviceRegistry(tmp_path / "devices.json")
    registry.add(phone.device_id, phone.name, phone.public_key)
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

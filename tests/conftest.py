from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import time
from pathlib import Path

from ports import free_port

# Before agent_auth is imported, which reads this once: a test that names no folder of its own must not write into the
# ~/.agent-auth of whoever runs the tests, nor talk to the broker that runs there. Each process of a parallel run has its own.
os.environ["AGENT_AUTH_HOME"] = tempfile.mkdtemp(prefix="agent-auth-tests-")
os.environ["AGENT_AUTH_PORT"] = str(free_port())
os.environ["AGENT_AUTH_SYSTEM_CONFIG"] = os.environ["AGENT_AUTH_HOME"] + "/no-system-config"
atexit.register(shutil.rmtree, os.environ["AGENT_AUTH_HOME"], ignore_errors=True)

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import DeviceRegistry, endorsement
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
from quick import No
from shards import pytest_addoption, pytest_configure  # noqa: F401  (--shard and --seen)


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
    link: str | None = None, unlinkable: bool = False, text_instead: bool = False,
    pick: str | None = None, answers: dict[str, str] | None = None,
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
                phone.enc_key, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.vault_key_info(request.login_origin or request.origin, request.account, k.item)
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
        **({"login_origin": request.login_origin} if request.login_origin and not (old_app or unlinkable) else {}),
        **({"sends_to": request.sends_to} if request.sends_to and not (old_app or unlinkable) else {}),
        **({"link": link or ("all" if "password" in request.methods else "code")} if request.link == "ask" and not (old_app or unlinkable) else {}),
        **({"screen": 2} if (request.ask or request.fields) and not old_app else {}),
    )
    seal_text = lambda text: (lambda b: SealedText(epk=b.epk, ct=b.ct))(sealed.seal(target, text.encode(), sealed.fill_otp_info(request.id)))  # noqa: E731
    if answers is not None:
        decision = FillDecision(**fill.wire(decision) | {"answers": [{"id": i, "box": seal_text(text).model_dump()} for i, text in answers.items()]})
    if pick is not None:
        decision = FillDecision(**{k: v for k, v in fill.wire(decision).items() if k not in ("login_origin", "link", "never_for_agent")}
                                | {"verdict": Verdict.DENY, "keys": [], "otp": None, "instead": "pick", "picked": pick})
    if text_instead:  # signed like any deny, with nothing about addresses
        assert request.can_text
        decision = FillDecision(**{k: v for k, v in fill.wire(decision).items() if k not in ("login_origin", "link", "never_for_agent")}
                                | {"verdict": Verdict.DENY, "keys": [], "instead": "text"})
        return SignedFillDecision(decision=decision, sig=signing.sign(phone.key, fill.wire(decision)))
    from agent_auth.approvals.canonical import b64u_encode

    if not request.own_browser:  # that key was never scanned, so there is nothing to prove to it
        decision.browser_mac = b64u_encode(hmac.new(pin, fill.mac_input(decision), hashlib.sha256).digest())
    return SignedFillDecision(decision=decision, sig=signing.sign(phone.key, fill.wire(decision)))
def add_approver(registry: DeviceRegistry, by: Phone, new: Phone, kind: str = "phone", machine_id: str = ""):
    """Pair `new` and have `by` sign for it, as the scan on the old phone does."""
    device = registry.add(new.device_id, new.name, new.public_key, new.enc_public_key, kind, machine_id)
    if not device.root:
        at = int(time.time())
        device = registry.endorse(
            new.device_id, by.device_id, at, signing.sign(by.key, endorsement(device, by.device_id, at))
        )
    return device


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
    # <browsers>/chromium-NNNN/chrome-xxx/chrome, and several folders deeper inside the .app on a Mac
    build = next((d for d in expected.parents if d.name.startswith(("chromium-", "chromium_headless_shell-"))), None)
    if build is None:
        return {}
    root, rev = build.parent, build.name.rsplit("-", 1)[1]
    shim = tmp / "pw-browsers"
    shim.mkdir(exist_ok=True)
    for kind in ("chromium", "chromium_headless_shell"):
        have = sorted(d for d in root.glob(f"{kind}-*") if d.is_dir())
        if have and not (shim / f"{kind}-{rev}").exists():
            (shim / f"{kind}-{rev}").symlink_to(have[-1], target_is_directory=True)
    return {"PLAYWRIGHT_BROWSERS_PATH": str(shim)}
@pytest.fixture(autouse=True)
def _the_last_no_is_over():
    No.wait_out()


@pytest.fixture(autouse=True)
def _no_installed_separate_user_mode(tmp_path, monkeypatch):
    """Tests must not pick up a real /etc/agent-auth on the machine running them."""
    from agent_auth import separate

    monkeypatch.setattr(separate, "CONFIG_DIR", tmp_path / "no-system-config")
    monkeypatch.setenv("AGENT_AUTH_SYSTEM_CONFIG", str(tmp_path / "no-system-config"))  # and in programs a test starts


class EnclavePhone(Phone):
    """A phone in enclave mode: keeps passkey private keys itself and signs on request.

    Mirrors the checks in apps/mobile/src/passkeys/ceremony.ts: the
    clientDataJSON must name the origin on screen, the rp_id must belong to
    it, and the authenticator data (which names the site) is built here, not
    taken from the broker.
    """

    def __init__(self, device_id: str = "dev_test", name: str = "Test phone"):
        super().__init__(device_id, name)
        self.passkeys: dict[str, tuple[str, ec.EllipticCurvePrivateKey]] = {}  # credential id -> (rp_id, key)
        self.refusals: list[str] = []

    def perform(self, request):
        import hashlib
        import json as _json
        import secrets as _secrets

        from agent_auth import webauthn as wa
        from agent_auth.approvals.models import WebAuthnResult
        from agent_auth.auth.passkey import rp_id_matches

        ceremony = request.webauthn
        client_data = _json.loads(wa.unb64u(ceremony.client_data_json))
        expected = "webauthn." + ceremony.op.value
        if (
            ceremony.device_id != self.device_id
            or client_data.get("type") != expected
            or client_data.get("origin") != request.origin
            or client_data.get("crossOrigin") is True
            or not rp_id_matches(ceremony.rp_id, request.origin)
        ):
            self.refusals.append("ceremony does not match the request on screen")
            return None
        if ceremony.op.value == "create":
            key = ec.generate_private_key(ec.SECP256R1())
            credential_id = _secrets.token_bytes(32)
            point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            self.passkeys[wa.b64u(credential_id)] = (ceremony.rp_id, key)
            data = wa.auth_data(ceremony.rp_id, wa.UP | wa.UV | wa.AT, 0, wa.attested_credential(credential_id, point))
            return WebAuthnResult(
                credential_id=wa.b64u(credential_id), authenticator_data=wa.b64u(data), public_key=wa.b64u(point)
            )
        held = [c for c in ceremony.credential_ids if c in self.passkeys and self.passkeys[c][0] == ceremony.rp_id]
        if not held:
            self.refusals.append("no such passkey here")
            return None
        _, key = self.passkeys[held[0]]
        data = wa.auth_data(ceremony.rp_id, wa.UP | wa.UV, 0)
        message = data + hashlib.sha256(wa.unb64u(ceremony.client_data_json)).digest()
        signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
        return WebAuthnResult(credential_id=held[0], authenticator_data=wa.b64u(data), signature=wa.b64u(signature))

    def decide(self, signed_request, verdict=Verdict.APPROVE, **kwargs):
        signed = super().decide(signed_request, verdict, **kwargs)
        request = signed_request.request
        if verdict is not Verdict.APPROVE or request.webauthn is None:
            return signed
        result = self.perform(request)
        if result is None:
            return super().decide(signed_request, Verdict.DENY, **kwargs)
        decision = signed.decision.model_copy(update={"webauthn": result})
        return SignedDecision(decision=decision, sig=signing.sign(self.key, decision.model_dump(mode="json")))


def both_roles():
    """Auth for a test client that plays the agent and the Chrome extension in turn.

    The daemon gives the extension's calls a token of their own
    (agent_auth.browser_token); each request gets the one its path takes.
    """
    import httpx

    import agent_auth
    from agent_auth.hardening import needs_browser

    class BothRoles(httpx.Auth):
        def auth_flow(self, request):
            headers = agent_auth.browser_headers() if needs_browser(request.url.path) else agent_auth.auth_headers()
            request.headers["Authorization"] = headers["Authorization"]
            yield request

    return BothRoles()

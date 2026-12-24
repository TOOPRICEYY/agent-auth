"""Waking the phone up.

A push is a doorbell, not a letter: it says "there is something for you" and
nothing about what. The phone then fetches the signed request from the relay.
That keeps site names and account labels away from Apple, Google and Expo, and
it means a forged push achieves nothing, since there would be no request behind it.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Protocol

import httpx

log = logging.getLogger("agent_auth_relay")

TITLE = "Approval needed"
BODY = "An agent is asking to sign in. Open to review."


class PushProvider(Protocol):
    name: str

    async def send(self, target: str, request_id: str, ttl_s: int) -> None: ...


def check_target(provider: PushProvider, target: str) -> str | None:
    """Why `target` cannot be used with `provider`, or None. Providers without a rule accept anything."""
    check = getattr(provider, "check", None)
    return check(target) if check else None


class ExpoPush:
    """Expo's push service, which fronts APNs (iOS) and FCM (Android).

    Chosen for the scaffold because one HTTPS call covers both platforms and
    there are no Apple/Google server credentials to manage here. To drop the
    dependency later, implement this Protocol against APNs and FCM directly.
    """

    name = "expo"
    url = "https://exp.host/--/api/v2/push/send"

    async def send(self, target: str, request_id: str, ttl_s: int) -> None:
        async with httpx.AsyncClient(timeout=10.0) as http:
            r = await http.post(
                self.url,
                json={
                    "to": target,
                    "title": TITLE,
                    "body": BODY,
                    "data": {"request_id": request_id},
                    "categoryId": "approval",
                    "priority": "high",
                    "ttl": ttl_s,
                    "sound": "default",
                },
            )
            r.raise_for_status()


class NtfyPush:
    """ntfy: self-hostable, no Apple/Google account, works over a tailnet."""

    name = "ntfy"

    def __init__(self, server: str | None = None):
        self.server = (server or os.environ.get("NTFY_URL", "https://ntfy.sh")).rstrip("/")

    async def send(self, target: str, request_id: str, ttl_s: int) -> None:
        async with httpx.AsyncClient(timeout=10.0) as http:
            r = await http.post(
                f"{self.server}/{target}",
                content=BODY,
                headers={"Title": TITLE, "Priority": "high", "Click": f"agentauth://approval/{request_id}"},
            )
            r.raise_for_status()


class ApnsKey:
    """The token-signing key Apple issues (an AuthKey_<KEY ID>.p8), and the JWT made from it.

    One key, made once in the Apple Developer account, signs for every device;
    no certificate to renew. Apple wants the token reused for between 20 and
    60 minutes, so it is remade every 50.
    """

    REFRESH_S = 50 * 60

    def __init__(self, pem: bytes, key_id: str, team_id: str, clock=time.time):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("an APNs key is a P-256 key in a .p8 file from the Apple Developer account")
        if not re.fullmatch(r"[A-Z0-9]{10}", key_id) or not re.fullmatch(r"[A-Z0-9]{10}", team_id):
            raise ValueError("an APNs key id and team id are ten letters and digits each")
        self._key, self.key_id, self.team_id, self._clock = key, key_id, team_id, clock
        self._token: tuple[float, str] | None = None

    @classmethod
    def from_env(cls) -> ApnsKey:
        path = os.environ.get("APNS_KEY_FILE")
        if not path:
            raise ValueError("APNS_KEY_FILE is not set")
        # The key id is in the name Apple gives the file, AuthKey_<KEY ID>.p8, so it need not be typed twice.
        named = re.fullmatch(r"AuthKey_([A-Z0-9]{10})\.p8", Path(path).name)
        key_id = os.environ.get("APNS_KEY_ID") or (named.group(1) if named else "")
        return cls(Path(path).read_bytes(), key_id, os.environ.get("APNS_TEAM_ID", ""))

    def token(self) -> str:
        now = self._clock()
        if self._token and now - self._token[0] < self.REFRESH_S:
            return self._token[1]
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        def b64u(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        head = b64u(json.dumps({"alg": "ES256", "kid": self.key_id}, separators=(",", ":")).encode())
        claims = b64u(json.dumps({"iss": self.team_id, "iat": int(now)}, separators=(",", ":")).encode())
        r, s = decode_dss_signature(self._key.sign(f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256())))
        token = f"{head}.{claims}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
        self._token = (now, token)
        return token

    def forget(self) -> None:
        self._token = None


_DEVICE_TOKEN = re.compile(r"[0-9a-f]{64,200}")


class ApnsPush:
    """Apple's push service, spoken to directly: no Expo account, no third party between.

    Two of these run side by side, one per Apple environment. A development
    build of the app gets tokens that only the sandbox accepts, a TestFlight
    or App Store build tokens that only production accepts; the app says which
    it has when it registers ("apns" or "apns-sandbox").
    """

    def __init__(self, key: ApnsKey, topic: str, *, sandbox: bool = False, client: httpx.AsyncClient | None = None):
        self.name = "apns-sandbox" if sandbox else "apns"
        self.host = "https://api.sandbox.push.apple.com" if sandbox else "https://api.push.apple.com"
        self._key, self.topic, self._client = key, topic, client

    def check(self, target: str) -> str | None:
        return None if _DEVICE_TOKEN.fullmatch(target) else "an APNs device token is lowercase hex"

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            # HTTP/2 is the only protocol APNs speaks. One connection, kept open, as Apple asks.
            # The library's own default is five seconds. A sign-in rings again for its next step within a minute or so.
            self._client = httpx.AsyncClient(http2=True, timeout=10.0, limits=httpx.Limits(keepalive_expiry=60.0))
        return self._client

    async def send(self, target: str, request_id: str, ttl_s: int) -> None:
        if self.check(target):
            raise ValueError("not an APNs device token")
        payload = {
            "aps": {"alert": {"title": TITLE, "body": BODY}, "sound": "default", "category": "approval"},
            "request_id": request_id,
        }
        for attempt in (1, 2):
            r = await self._http().post(
                f"{self.host}/3/device/{target}",
                json=payload,
                headers={
                    "authorization": f"bearer {self._key.token()}",
                    "apns-topic": self.topic,
                    "apns-push-type": "alert",
                    "apns-priority": "10",
                    "apns-expiration": str(int(time.time()) + ttl_s),
                },
            )
            if r.status_code == 403 and attempt == 1 and "ExpiredProviderToken" in r.text:
                self._key.forget()
                continue
            if r.status_code != 200:
                # Apple's reason (BadDeviceToken, TopicDisallowed, ...) names no secret and says what to fix.
                try:
                    reason = r.json().get("reason", "")
                except ValueError:
                    reason = ""
                raise RuntimeError(f"APNs refused the push: {r.status_code} {reason}".strip())
            return


class NoPush:
    name = "none"

    async def send(self, target: str, request_id: str, ttl_s: int) -> None:
        return None


def from_env(failed: set[str] | None = None) -> dict[str, PushProvider]:
    """RELAY_PUSH: one of expo, apns, ntfy or none, or several separated by commas (apns,expo).

    The names of those that could not be switched on are added to `failed`.
    """
    failed = set() if failed is None else failed
    providers: dict[str, PushProvider] = {"none": NoPush()}
    for chosen in {p.strip() for p in os.environ.get("RELAY_PUSH", "expo").split(",")}:
        if chosen == "expo":
            providers["expo"] = ExpoPush()
        elif chosen == "ntfy":
            providers["ntfy"] = NtfyPush()
        elif chosen == "apns":
            try:
                key = ApnsKey.from_env()
            except (OSError, ValueError) as e:
                # Logged, not fatal: a relay that will not start rings no phone at all.
                log.error("APNs push is off: %s. Set APNS_KEY_FILE, APNS_TEAM_ID and APNS_TOPIC.", e)
                failed.add("apns")
                continue
            topic = os.environ.get("APNS_TOPIC", "")
            if not topic:
                log.error("APNs push is off: APNS_TOPIC (the app's bundle id) is not set.")
                failed.add("apns")
                continue
            providers["apns"] = ApnsPush(key, topic)
            providers["apns-sandbox"] = ApnsPush(key, topic, sandbox=True)
        elif chosen and chosen != "none":
            log.error("RELAY_PUSH: unknown provider %r", chosen)
            failed.add(chosen[:32])
    return providers

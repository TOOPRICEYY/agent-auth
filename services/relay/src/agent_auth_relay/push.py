"""Waking the phone up.

A push is a doorbell, not a letter: it says "there is something for you" and
nothing about what. The phone then fetches the signed request from the relay.
That keeps site names and account labels away from Apple, Google and Expo, and
it means a forged push achieves nothing, since there would be no request behind it.
"""

from __future__ import annotations

import os
from typing import Protocol

import httpx

TITLE = "Approval needed"
BODY = "An agent is asking to sign in. Open to review."


class PushProvider(Protocol):
    name: str

    async def send(self, target: str, request_id: str, ttl_s: int) -> None: ...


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


class NoPush:
    name = "none"

    async def send(self, target: str, request_id: str, ttl_s: int) -> None:
        return None


def from_env() -> dict[str, PushProvider]:
    providers: dict[str, PushProvider] = {"none": NoPush()}
    chosen = os.environ.get("RELAY_PUSH", "expo")
    if chosen == "expo":
        providers["expo"] = ExpoPush()
    elif chosen == "ntfy":
        providers["ntfy"] = NtfyPush()
    return providers

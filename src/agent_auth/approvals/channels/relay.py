"""Phone app channel, by way of the relay service (services/relay).

The relay is a mailbox plus a push trigger. It is on the public side of the
network so the phone can be reached, which is exactly why nothing here trusts
it: it could drop or delay messages, but it cannot forge an approval because it
does not hold a paired device key.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import BaseModel

from agent_auth.approvals.channels.base import MalformedAnswer
from agent_auth.approvals.models import SignedDecision, SignedRequest


log = logging.getLogger("agent_auth.relay")


class RelayChannel:
    name = "relay"
    signed = True
    skips_answers = True  # see base.wait_counted

    def __init__(self, base_url: str, mailbox_id: str, broker_token: str, *, client: httpx.AsyncClient | None = None):
        self._mailbox = mailbox_id
        self._http = client or httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {broker_token}"},
            timeout=40.0,
            # No proxy from the environment: requests, sealed keys and the
            # relay token go to the relay named in relay.json and nowhere else.
            trust_env=False,
        )

    async def deliver(self, signed_request: SignedRequest) -> None:
        r = await self._http.post(
            f"/v1/mailboxes/{self._mailbox}/requests",
            json={
                "id": signed_request.request.id,
                "expires_at": signed_request.request.expires_at,
                "envelope": signed_request.model_dump(mode="json"),
            },
        )
        r.raise_for_status()

    async def wait(
        self,
        request_id: str,
        timeout_s: float,
        model: type[BaseModel] = SignedDecision,
        admit: Callable[[Any], bool] | None = None,
    ):
        """The first answer, or with `admit` the first one it accepts; None on timeout.

        The relay keeps every answer posted for a request, numbered. Asking for
        those `after` n tells it the first n were passed over, and it shows the
        request to the approver apps again.
        """
        # The relay holds the connection for up to `wait` seconds (long poll).
        deadline = time.monotonic() + timeout_s
        after = 0
        while (remaining := deadline - time.monotonic()) > 0:
            hold = min(25.0, remaining)
            params = {"wait": max(1, int(hold))}
            if admit is not None:
                params["after"] = after
            r = await self._http.get(f"/v1/mailboxes/{self._mailbox}/requests/{request_id}/decision", params=params)
            if r.status_code == 200:
                body = r.json()
                # A relay from before numbered answers sends no index, and
                # cannot skip one: take what it gives, as before.
                index = body.get("index") if isinstance(body, dict) else None
                skippable = admit is not None and isinstance(index, int) and index >= after
                try:
                    answer = model.model_validate(body["envelope"])
                except (ValueError, KeyError, TypeError) as e:
                    if skippable:
                        log.warning("passed over an answer that is not a decision")
                        after = index + 1
                        continue
                    # Anything holding the mailbox's device token can post
                    # here. What is not a decision is a refusal with a reason,
                    # not a crash in whoever was waiting.
                    raise MalformedAnswer("what came back from the relay is not a decision") from e
                if not skippable or admit(answer):
                    return answer
                after = index + 1
                continue
            if r.status_code != 204:
                r.raise_for_status()
        return None

    async def cancel(self, request_id: str) -> None:
        await self._http.delete(f"/v1/mailboxes/{self._mailbox}/requests/{request_id}")

    # -- hand-off streams (agent_auth/handoff.py) ------------------------------
    # The relay stores these as opaque strings; they are encrypted end to end.

    async def open_stream(self, stream_id: str, expires_at: int) -> None:
        r = await self._http.put(f"/v1/mailboxes/{self._mailbox}/streams/{stream_id}", json={"expires_at": expires_at})
        r.raise_for_status()

    async def close_stream(self, stream_id: str) -> None:
        await self._http.delete(f"/v1/mailboxes/{self._mailbox}/streams/{stream_id}")

    async def send_down(self, stream_id: str, seq: int, data: str) -> None:
        r = await self._http.post(
            f"/v1/mailboxes/{self._mailbox}/streams/{stream_id}/down", json={"seq": seq, "data": data}
        )
        r.raise_for_status()

    async def receive_up(self, stream_id: str, wait_s: int = 25) -> list[str] | None:
        """Input messages in order, or None once the stream is gone."""
        r = await self._http.get(f"/v1/mailboxes/{self._mailbox}/streams/{stream_id}/up", params={"wait": wait_s})
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return [m["data"] for m in sorted(r.json()["messages"], key=lambda m: m["seq"])]

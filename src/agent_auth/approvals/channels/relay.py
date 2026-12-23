"""Phone app channel, by way of the relay service (services/relay).

The relay is a mailbox plus a push trigger. It is on the public side of the
network so the phone can be reached, which is exactly why nothing here trusts
it: it could drop or delay messages, but it cannot forge an approval because it
does not hold a paired device key.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from agent_auth.approvals.channels.base import ChannelUnavailable, MalformedAnswer
from agent_auth.approvals.models import SignedDecision, SignedRequest
from agent_auth.files import write_private


log = logging.getLogger("agent_auth.relay")

# How long a request keeps trying to reach the relay before the agent is told
# it cannot. Long enough for a relay restart or a network change.
DELIVER_FOR_S = 15.0
# One long poll. Shorter than the relay allows: a connection that has died
# without a word is only noticed when the poll is overdue.
HOLD_S = 15.0
RETRY_FIRST_S, RETRY_MAX_S = 0.2, 2.0
UNREACHABLE = "the relay that reaches the user's phone is not answering. Tell the user; `agent-auth relay status` says more"
UNKNOWN_MAILBOX = "the relay does not accept this computer any more. Tell the user to pair their phone again (`agent-auth pair`)"


def _refused(r: httpx.Response) -> None:
    """Raise if the relay answered with a refusal, in words fit for the agent."""
    if r.status_code < 400:
        return
    if r.status_code in (401, 403):
        raise ChannelUnavailable(UNKNOWN_MAILBOX)
    if r.status_code == 429:
        raise ChannelUnavailable("too many requests are already waiting for the user's phone. Try again when they are answered")
    raise ChannelUnavailable(f"the relay would not take the request ({r.status_code})")


class RelayChannel:
    name = "relay"
    signed = True
    skips_answers = True  # see base.wait_counted

    def __init__(self, base_url: str, mailbox_id: str, broker_token: str, *, client: httpx.AsyncClient | None = None, kept: Path | None = None):
        self._mailbox = mailbox_id
        self._http = client or httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {broker_token}"},
            timeout=httpx.Timeout(20.0, connect=5.0),
            # No proxy from the environment: requests, sealed keys and the
            # relay token go to the relay named in relay.json and nowhere else.
            trust_env=False,
        )
        # What was delivered and is still being waited for, to put back if the relay forgets it.
        self._posted: dict[str, dict] = {}
        # Their ids, in a file: what a daemon that was killed left on the phone, the next one takes down.
        self._kept = kept

    async def deliver(self, signed_request: SignedRequest) -> None:
        """Put the request in the mailbox, riding out a short outage. Raises ChannelUnavailable.

        Safe to repeat: the relay keeps one request per id, with any answer it already has.
        """
        body = {
            "id": signed_request.request.id,
            "expires_at": signed_request.request.expires_at,
            "envelope": signed_request.model_dump(mode="json"),
        }
        self._keep(body["id"], body["expires_at"])  # first: a stop right after it was sent must not lose it
        deadline = time.monotonic() + DELIVER_FOR_S
        pause = RETRY_FIRST_S
        may_have_rung = False
        try:
            while (sent := await self._post(body)) is not True:
                may_have_rung = may_have_rung or sent is None
                if time.monotonic() + pause >= deadline:
                    raise ChannelUnavailable(UNREACHABLE)
                await asyncio.sleep(pause)
                pause = min(pause * 2, RETRY_MAX_S)
        except ChannelUnavailable as e:
            e.may_have_rung = may_have_rung  # by an earlier try, whatever the last one said
            raise
        self._posted[body["id"]] = body

    def _on_file(self) -> dict[str, float]:
        try:
            found = json.loads(self._kept.read_text()) if self._kept else {}
            return {str(i): float(t) for i, t in found.items() if float(t) > time.time()}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}

    def _keep(self, request_id: str, expires_at: float | None) -> None:
        """Note a request as being on the phone, or with None as no longer there."""
        if self._kept is None:
            return
        now = self._on_file()
        if expires_at is None:
            now.pop(request_id, None)
        else:
            now[request_id] = expires_at
        try:
            write_private(self._kept, json.dumps(now))
        except OSError as e:  # a full disk must not stop a sign-in
            log.warning("could not note a request: %s", e)

    async def cancel_kept(self) -> None:
        for request_id in self._on_file():
            if request_id not in self._posted:
                await self.cancel(request_id)

    async def _post(self, body: dict) -> bool | None:
        """One try. True if the relay has it; raises if the relay said no.

        Otherwise it is worth another: False if it never got there, None if it may have.
        """
        try:
            r = await self._http.post(f"/v1/mailboxes/{self._mailbox}/requests", json=body)
        except httpx.TransportError as e:
            log.warning("relay: %s while sending a request", type(e).__name__)
            return False if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)) else None
        if r.status_code >= 500:  # an HTTPS front whose relay is down, or was lost before it answered
            return None
        _refused(r)
        return True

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
        # A lost connection loses nothing: the relay keeps every answer until
        # the request is cancelled, so the next poll picks it up.
        deadline = time.monotonic() + timeout_s
        after = 0
        pause = RETRY_FIRST_S
        reached = True
        while (remaining := deadline - time.monotonic()) > 0:
            hold = max(1, int(min(HOLD_S, remaining)))
            params = {"wait": hold}
            if admit is not None:
                params["after"] = after
            try:
                r = await self._http.get(
                    f"/v1/mailboxes/{self._mailbox}/requests/{request_id}/decision",
                    params=params,
                    timeout=httpx.Timeout(hold + 5.0, connect=5.0),
                )
                reached = r.status_code < 500
            except httpx.TransportError as e:
                log.warning("relay: %s while waiting for an answer", type(e).__name__)
                reached = False
            if reached and r.status_code == 404 and request_id in self._posted:
                # The relay restarted: requests live in its memory only. Put
                # this one back; it is the same signed request, so an approval
                # of it counts as before.
                log.warning("relay: it lost a waiting request; sending it again")
                after = 0
                try:
                    reached = await self._post(self._posted[request_id]) is True
                except ChannelUnavailable:
                    if self._posted[request_id]["expires_at"] <= time.time():
                        return None  # it ran out meanwhile, which is a timeout and not a fault
                    raise
                if reached:
                    # Paced, so a relay that keeps losing it is not hammered.
                    await asyncio.sleep(min(pause, max(0.0, deadline - time.monotonic())))
                    continue
            if not reached:
                await asyncio.sleep(min(pause, max(0.0, deadline - time.monotonic())))
                pause = min(pause * 2, RETRY_MAX_S)
                continue
            pause = RETRY_FIRST_S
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
                _refused(r)
        if not reached:
            # Someone may have answered; the answer could not be fetched.
            raise ChannelUnavailable(UNREACHABLE)
        return None

    async def cancel(self, request_id: str) -> None:
        """Take the request down. Best effort: it expires by itself, and a login must not wait on this."""
        self._posted.pop(request_id, None)
        try:
            await self._http.delete(f"/v1/mailboxes/{self._mailbox}/requests/{request_id}", timeout=3.0)
            self._keep(request_id, None)
        except httpx.TransportError as e:
            log.warning("relay: %s while taking a request down", type(e).__name__)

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
        """Input messages in order, or None once the stream is gone. A dropped connection is an empty batch: ask again."""
        try:
            r = await self._http.get(
                f"/v1/mailboxes/{self._mailbox}/streams/{stream_id}/up", params={"wait": wait_s}, timeout=wait_s + 5.0
            )
        except httpx.TransportError as e:
            log.warning("relay: %s during a hand-off", type(e).__name__)
            await asyncio.sleep(0.5)
            return []
        if r.status_code >= 500:
            await asyncio.sleep(0.5)
            return []
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return [m["data"] for m in sorted(r.json()["messages"], key=lambda m: m["seq"])]

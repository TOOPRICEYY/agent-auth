"""Asking the approvers one question and checking the answer: the part every kind of request shares.

Four things are put to an approver: a sign-in in agent-auth's own browser
(service.py), a fill in the person's Chrome (fill.py), a session handed to it
(handover.py) and a page to finish by hand (../handoff.py); a fifth, key
transfer (transfer.py), goes to one phone. The last two send and wait in a way
of their own, and share the check of the answer. They differ in what is asked and in
what an approval releases. They must not differ in who may answer, so that is
decided here and nowhere else:

  * `check_answer` is the test an answer has to pass before anybody looks at
    what it says. A new kind of request calls it first in its own `accept`.
  * `open_keys` opens what an approval released to the request's one-time key.
  * `Desk` asks: it takes a prompt from the budget, sends the request over
    every channel, waits for the first answer that counts, and cleans up.
    A subclass says what makes an answer to its own request acceptable.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from functools import partial
from typing import Any, TypeVar

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.channels.base import ApprovalChannel, ChannelUnavailable, MalformedAnswer, cannot_serve, to_the_end, wait_counted
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.audit.log import AuditLog
from agent_auth.policy.budget import ANSWER_WITHIN_S, PromptBudget, spend_from

T = TypeVar("T")


async def _take_down(channels: list[ApprovalChannel], request_id: str) -> None:
    await asyncio.gather(*(c.cancel(request_id) for c in channels), return_exceptions=True)


def signed_body(decision: Any) -> dict:
    """The part of an answer that its signature covers. A fill's differs: fill.wire."""
    return decision.model_dump(mode="json")


def request_hash(request: Any) -> str:
    """What an answer names its request by, so that approving one cannot be passed off as approving another."""
    return sha256_b64u(canonical_bytes(request.model_dump(mode="json")))


def check_answer(
    request: Any,
    answer: Any,
    devices: DeviceRegistry,
    *,
    now: int,
    rejected: type[Exception],
    may_approve: Callable[[Device, str], bool] | None = None,
    body: Callable[[Any], dict] = signed_body,
) -> Device:
    """Is this answer from an approver that counts, for exactly this request, in time? Raises `rejected` if not.

    Says nothing about the verdict: a Deny has to pass this too, since an
    approver that may not say yes to a site should not be able to lock it out
    either. `may_approve` is the policy for the request's site; None only for a
    request that is about no site.
    """
    decision = answer.decision
    device = devices.get(decision.device_id)
    if device is None:
        raise rejected("answer from an unknown device")
    if not signing.verify(device.public_key, body(decision), answer.sig):
        raise rejected("bad signature")
    if may_approve is not None and not may_approve(device, request.origin):
        raise rejected("policy does not accept this approver for this site")
    if decision.request_id != request.id:
        raise rejected("answer is for a different request")
    if decision.request_hash != request_hash(request):
        raise rejected("answer does not match the request contents")
    if now >= request.expires_at:
        raise rejected("answer arrived after the request expired")
    return device


def open_keys(reply_private: ec.EllipticCurvePrivateKey, request: Any, decision: Any, rejected: type[Exception]) -> dict[str, bytes]:
    """The vault keys an approval released, by item. Only items the request asked for; the caller checks that none is missing."""
    needed = {k.item for k in request.keys}
    try:
        return {
            k.item: sealed.open_box(reply_private, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.reply_key_info(request.id, k.item))
            for k in decision.keys
            if k.item in needed
        }
    except sealed.OpenError as e:
        raise rejected("approval arrived but its sealed contents did not open") from e


class Desk:
    """Puts requests of one kind to the approvers. Subclassed by ApprovalService, BrowserFills and Handovers."""

    log: str  # what its audit events start with
    answer_model: type | None = None  # what a channel should parse an answer as; None: its own default
    unavailable: type[Exception]
    rejected: type[Exception]
    body = staticmethod(signed_body)

    def __init__(
        self,
        *,
        broker_id: str,
        key: ec.EllipticCurvePrivateKey,
        devices: DeviceRegistry,
        channels: list[ApprovalChannel] | Callable[[], list[ApprovalChannel]],
        audit: AuditLog,
        may_approve: Callable[[Device, str], bool] | None = None,
        clock: Callable[[], float] = time.time,
        locked: Callable[[], bool] | None = None,
        budget: PromptBudget | None = None,
        answer_within_s: Callable[[], int] = lambda: ANSWER_WITHIN_S,
    ):
        self.broker_id = broker_id
        self._key = key
        self._devices = devices
        # A list, or something to call for the current list: the daemon uses the
        # latter so that pairing takes effect without restarting it.
        self._channel_source = channels if callable(channels) else (lambda: channels)
        self._audit = audit
        # Policy: which approvers a site accepts (PolicyEngine.may_approve).
        self._may_approve = may_approve or (lambda device, origin: True)
        self._clock = clock
        # Lockout (agent_auth.policy.lockout): while it returns True, nothing is asked and nothing released.
        self._locked = locked or (lambda: False)
        # How often the phone may be rung at all (agent_auth.policy.budget). None: no limit beyond the desk's own.
        self._budget = budget
        self._answer_within_s = answer_within_s  # how long a request waits for its answer; asked at each request
        self._used: set[str] = set()  # request ids that already produced a decision
        self._cooldown: dict[tuple[str, str], int] = {}  # by origin and account: until when, after a Deny

    @property
    def _channels(self) -> list[ApprovalChannel]:
        return self._channel_source()

    def _cooling(self, origin: str, account: str) -> int:
        """Seconds until this account may be asked about again, after a Deny."""
        return max(0, self._cooldown.get((origin, account), 0) - int(self._clock()))

    def _spend(self, origin: str, also_from: PromptBudget | None) -> list[PromptBudget]:
        """Take a prompt from the shared budget and from the asker's own, if it has one. The budgets, for `_ask` to give back to."""
        budgets = [b for b in (also_from, self._budget) if b is not None]
        if why := spend_from(budgets, origin):
            self._audit.append(f"{self.log}.over_budget", origin=origin)
            raise self.unavailable(f"{why}. Do not retry; tell the user.")
        return budgets

    def _counts(self, request: Any, answer: Any) -> bool:
        """Signed by an approver that counts, and of use? An answer from anything else is passed over, not obeyed."""
        decision = answer.decision
        device = self._devices.get(decision.device_id)
        if device is None:
            why = "not an approver"
        elif not signing.verify(device.public_key, self.body(decision), answer.sig):
            why = "bad signature"
        else:
            why = cannot_serve(request, decision, self._devices)
        if why is not None:
            self._audit.append(f"{self.log}.ignored", request_id=decision.request_id, device=decision.device_id, why=why)
        return why is None

    def _nobody_answered(self) -> Exception:
        return self.unavailable("nobody answered on the phone in time")

    # What a subclass keeps about the requests it has out, for `_ask` to tell it.

    def _out(self, request: Any) -> None:
        """The request is about to be sent."""

    def _listening(self, request: Any, waits: list[asyncio.Task]) -> None:
        """It was sent, and `waits` listen for its answer."""

    def _over(self, request: Any) -> None:
        """It has ended, however it did. Runs before the channels are told, which can take a moment."""

    def _taken_back(self, request: Any) -> Exception | None:
        """What to raise if the request was taken off the phone, by cancelling its waits, while it was out."""
        return None

    async def _ask(
        self, signed: Any, channels: list[ApprovalChannel], budgets: list[PromptBudget], timeout_s: float, read: Callable[[Any], T]
    ) -> T:
        """Send a request, wait for the first answer that counts, and return what `read` makes of it.

        `read` verifies the answer (check_answer first) and raises for
        anything but an approval. Whatever happens, the request is taken off
        every channel at the end.
        """
        request = signed.request
        self._out(request)
        try:
            try:
                await asyncio.gather(*(c.deliver(signed) for c in channels))
            except ChannelUnavailable as e:
                if not e.may_have_rung:
                    for budget in budgets:
                        budget.refund()  # nothing rang
                raise
            waits = [
                asyncio.create_task(wait_counted(c, request.id, timeout_s, model=self.answer_model, admit=partial(self._counts, request)))
                for c in channels
            ]
            self._listening(request, waits)
            try:
                for finished in asyncio.as_completed(waits):
                    answer = None
                    try:
                        answer = await finished
                    except asyncio.CancelledError:
                        if self._taken_back(request) is None or asyncio.current_task().cancelling():
                            raise  # whoever asked has gone
                    if (instead := self._taken_back(request)) is not None:
                        self._audit.append(f"{self.log}.switched", request_id=request.id, origin=request.origin, account=request.account)
                        raise instead
                    if answer is not None:
                        return read(answer)
            finally:
                for task in waits:
                    task.cancel()
            self._audit.append(f"{self.log}.timeout", request_id=request.id)
            if self._budget is not None:
                self._budget.unanswered(request.origin)
            raise self._nobody_answered()
        except ChannelUnavailable as e:
            self._audit.append(f"{self.log}.unavailable", request_id=request.id, why=str(e))
            raise self.unavailable(str(e)) from e
        except MalformedAnswer as e:
            self._audit.append(f"{self.log}.rejected", request_id=request.id, why=str(e))
            raise self.rejected(str(e)) from e
        except self.rejected as e:
            self._audit.append(f"{self.log}.rejected", request_id=request.id, why=str(e))
            raise
        finally:
            self._over(request)
            await to_the_end(_take_down(channels, request.id))

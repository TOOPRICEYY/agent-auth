from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from typing import Any, Protocol

from agent_auth.approvals.models import SignedDecision, SignedRequest, Verdict


class MalformedAnswer(Exception):
    """What a channel brought back is not a decision at all. Callers report it as a rejected answer."""


class ChannelUnavailable(Exception):
    """The channel could not carry the request. The message is safe to show to the agent.

    `may_have_rung`: it may have arrived all the same, with only the reply
    lost. Then the phone may have rung, and the prompt has to be counted.
    """

    def __init__(self, message: str, *, may_have_rung: bool = False):
        super().__init__(message)
        self.may_have_rung = may_have_rung


_to_the_end: set[asyncio.Task] = set()  # the loop itself holds a task only weakly


async def to_the_end(work: Coroutine) -> None:
    """Await `work`, which goes on to its end even if whoever awaits it is cancelled.

    For taking a request off the phone. That runs because its caller was
    cancelled, and a second cancel can follow at once: Chrome closing is first
    a page that is gone, then a connection that is.
    """
    task = asyncio.create_task(work)
    _to_the_end.add(task)
    task.add_done_callback(_to_the_end.discard)
    await asyncio.shield(task)


class ApprovalChannel(Protocol):
    """Carries a signed request to the human and a signed decision back.

    A channel is transport only. It is never trusted: whatever it returns is
    verified by ApprovalService against the paired device keys. A channel that
    cannot return a device-signed decision (a plain ntfy button, a desktop
    dialog) must say so with `signed = False`, and policy decides whether that
    weaker evidence is acceptable for the site in question.
    """

    name: str
    signed: bool

    async def deliver(self, signed_request: SignedRequest) -> None: ...

    async def wait(self, request_id: str, timeout_s: float) -> SignedDecision | None:
        """Return a decision, or None on timeout."""
        ...

    async def cancel(self, request_id: str) -> None: ...


def cannot_serve(request: Any, decision: Any, devices: Any) -> str | None:
    """Why a yes from this approver is no use for the request while another one's would be, or None.

    Every approver is shown every request, also one whose keys it was never
    given. Its yes releases nothing, and taking it as the answer would end the
    request under the approver that can. Where no other approver could do
    better it is not passed over: then the refusal says at once what is wrong.
    A Deny always counts.
    """
    if decision.verdict is not Verdict.APPROVE:
        return None
    me = decision.device_id
    if (asked := getattr(request, "webauthn", None)) is not None:
        return "does not hold this passkey" if asked.device_id != me and devices.get(asked.device_id) is not None else None
    if getattr(decision, "otp", None) is not None:
        return None  # a code typed by the person needs no key
    holders = {k.device_id for k in request.keys}
    if me not in holders and any(devices.get(h) is not None for h in holders):
        return "holds no key for this login"
    return None


async def wait_counted(channel, request_id: str, timeout_s: float, *, model=None, admit: Callable[[Any], bool]):
    """A channel's wait, passing over answers from devices that do not count.

    Anyone holding the mailbox's device token can post an answer: a paired
    device nobody has confirmed yet, or one since removed. Such an answer must
    not end the request, or any of them could cancel every login. `admit` says
    whether an answer was signed by an approver that counts; a channel that can
    hold several answers for one request (`skips_answers`) keeps waiting past
    the others. Any other channel returns the first, as before, for the caller
    to refuse.
    """
    kw = {} if model is None else {"model": model}
    if getattr(channel, "skips_answers", False):
        kw["admit"] = admit
    return await channel.wait(request_id, timeout_s, **kw)

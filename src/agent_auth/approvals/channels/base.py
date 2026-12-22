from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from agent_auth.approvals.models import SignedDecision, SignedRequest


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

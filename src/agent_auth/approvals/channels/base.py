from __future__ import annotations

from typing import Protocol

from agent_auth.approvals.models import SignedDecision, SignedRequest


class MalformedAnswer(Exception):
    """What a channel brought back is not a decision at all. Callers report it as a rejected answer."""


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

"""ntfy channel: a push with Approve / Deny buttons and no app of our own.

STUB. Useful before the mobile app exists and as a fallback, in the style of
achton/ntfy-approve and cvillarr23/bao-broker. The catch is that an ntfy action
button is an HTTP call anyone who can reach the topic can make, so the decision
is not device-signed (`signed = False`). Policy should only accept this channel
for low-value sites, and only when the ntfy server is private (tailnet).

To implement:
  * deliver(): POST to {server}/{topic} with `Actions:` headers whose URLs point
    at a response topic and carry a single-use nonce per button.
  * wait(): subscribe to the response topic (SSE or `?poll=1&since=`) and match
    the nonce. Wrap the answer in an unsigned decision the service can tell
    apart from a device-signed one.
"""

from __future__ import annotations

from agent_auth.approvals.models import SignedDecision, SignedRequest


class NtfyChannel:
    name = "ntfy"
    signed = False

    def __init__(self, server: str, topic: str, response_topic: str, token: str | None = None):
        self.server = server.rstrip("/")
        self.topic = topic
        self.response_topic = response_topic
        self.token = token

    async def deliver(self, signed_request: SignedRequest) -> None:
        raise NotImplementedError("ntfy channel is not implemented yet")

    async def wait(self, request_id: str, timeout_s: float) -> SignedDecision | None:
        raise NotImplementedError("ntfy channel is not implemented yet")

    async def cancel(self, request_id: str) -> None:
        return None

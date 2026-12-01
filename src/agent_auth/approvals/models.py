"""Wire models for the approval protocol (version 1).

Two signed objects exist:

* ApprovalRequest: created and signed by the broker. It says exactly what the
  human is being asked to allow.
* Decision: created and signed by a paired phone. It names the request by hash,
  so an approval cannot be replayed against a different request.

JSON Schemas for both are in protocol/schemas/. Keep the three in step.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

PROTOCOL_VERSION = 1


class Method(str, Enum):
    """What the broker wants to do on the human's behalf."""

    PASSWORD = "password"
    TOTP = "totp"
    OTP = "otp"  # one-time code delivered by SMS or email, relayed by the phone
    PASSKEY = "passkey"
    PUSH_2FA = "push_2fa"  # the site's own push prompt (Duo, Google prompt, ...)
    HUMAN = "human"  # CAPTCHA or anything we cannot do unattended
    SESSION = "session"  # reuse an already signed-in browser profile


class GrantScope(str, Enum):
    ONCE = "once"
    TIMED = "timed"


class AgentInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client: str = Field(description="MCP client name, e.g. 'claude-code'. A label, not an identity.")
    session: str = Field(description="agent-auth session name the request belongs to.")


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    id: str
    broker_id: str
    created_at: int = Field(description="Unix seconds.")
    expires_at: int = Field(description="Unix seconds. Decisions after this are rejected.")
    origin: str = Field(description="Scheme + host + port the secret would be used on.")
    account: str = Field(description="Human label of the account, never the secret.")
    methods: list[Method] = Field(description="Every method this approval would cover.")
    agent: AgentInfo
    reason: str = Field(default="", description="Free text from the agent. Untrusted; shown as such.")
    max_ttl_s: int = Field(default=0, description="Longest timed grant the policy allows. 0 means once only.")
    wants_otp: bool = Field(default=False, description="True if the phone should relay a one-time code.")


class SignedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: ApprovalRequest
    sig: str = Field(description="base64url ECDSA P-256/SHA-256 signature (raw r||s) by the broker key.")


class Verdict(str, Enum):
    APPROVE = "approve"
    DENY = "deny"


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    request_id: str
    request_hash: str = Field(description="base64url SHA-256 of the canonical ApprovalRequest.")
    verdict: Verdict
    scope: GrantScope = GrantScope.ONCE
    ttl_s: int = Field(default=0, description="Only meaningful when scope is 'timed'.")
    device_id: str
    decided_at: int
    # TODO(e2e): carried in clear until envelope encryption lands. See
    # docs/ARCHITECTURE.md, "What the relay can see".
    otp: str | None = None


class SignedDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Decision
    sig: str = Field(description="base64url ECDSA P-256/SHA-256 signature (raw r||s) by the device key.")


class Grant(BaseModel):
    """What an approval turns into inside the broker. Never leaves the machine."""

    request_id: str
    origin: str
    account: str
    methods: list[Method]
    scope: GrantScope
    expires_at: int
    device_id: str
    otp: str | None = None

    def covers(self, origin: str, account: str, method: Method, now: int) -> bool:
        return (
            now < self.expires_at
            and self.origin == origin
            and self.account == account
            and method in self.methods
        )

"""Wire models for the admin API (version 1). See protocol/ADMIN.md.

An approver app (phone or Mac) asks its broker to show or change something:
"list my devices", "turn off agent fill for this site", "lock everything for
8 hours". Each ask is a SignedAdminCall; each answer a SignedAdminResult.

Both apps use the same envelope over any transport (the relay mailbox, or the
daemon's loopback socket for the Mac). Nothing here carries a secret back out:
results hold labels and metadata only.

Domain separation: `kind` is a required literal and every model forbids extra
fields, so an admin call never parses as a SignedDecision (which has no `kind`
and no `op`) and a decision never parses as an admin call, although the same
device key signs both.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agent_auth.approvals.models import SealedText

ADMIN_VERSION = 1


class AdminCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = ADMIN_VERSION
    kind: Literal["admin_call"] = "admin_call"
    id: str = Field(min_length=16, max_length=64, description="Random. Also the replay nonce: the broker accepts each id once.")
    broker_id: str
    device_id: str
    session: str | None = Field(
        default=None,
        description="Read session id. When set, `sig` is by that session's read key and only read ops are allowed.",
    )
    issued_at: int = Field(description="Unix seconds.")
    expires_at: int = Field(description="Unix seconds. At most 300 s after issued_at.")
    reply_key: str = Field(description="P-256 public key the result is sealed to. Fresh per call, or the session's read key.")
    payload: SealedText | None = Field(
        default=None,
        description="{op, args} as canonical JSON, sealed to the broker's transport key (sealed.admin_call_info).",
    )
    op: str | None = Field(default=None, description="Op in the clear. Allowed only for session.open, which bootstraps the transport key.")
    args: dict | None = Field(default=None, description="Args in the clear, with `op`.")


class SignedAdminCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    call: AdminCall
    sig: str = Field(description="ECDSA P-256/SHA-256 (raw r||s, base64url) over canonical(call), absent fields omitted.")


class AdminResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = ADMIN_VERSION
    kind: Literal["admin_result"] = "admin_result"
    call_id: str
    broker_id: str
    issued_at: int
    box: SealedText = Field(description="{ok, data | error} as canonical JSON, sealed to call.reply_key (sealed.admin_result_info).")


class SignedAdminResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    result: AdminResult
    sig: str = Field(description="Broker signature over canonical(result).")


def signable(model: BaseModel) -> dict:
    """The object that is signed: JSON mode, absent (None) fields left out."""
    return model.model_dump(mode="json", exclude_none=True)

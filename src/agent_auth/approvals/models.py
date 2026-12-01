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

from pydantic import BaseModel, ConfigDict, Field, model_serializer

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


class WrappedKey(BaseModel):
    """A vault item's key, sealed to one phone (see agent_auth/sealed.py)."""

    model_config = ConfigDict(extra="forbid")
    item: str
    device_id: str
    epk: str
    ct: str


class ReleasedKey(BaseModel):
    """The same key on its way back, re-sealed by the phone to the request's reply key."""

    model_config = ConfigDict(extra="forbid")
    item: str
    epk: str
    ct: str


class SealedText(BaseModel):
    model_config = ConfigDict(extra="forbid")
    epk: str
    ct: str


class AgentInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client: str = Field(description="MCP client name, e.g. 'claude-code'. A label, not an identity.")
    session: str = Field(description="agent-auth session name the request belongs to.")


class WebAuthnOp(str, Enum):
    CREATE = "create"  # make a new passkey on the approver
    GET = "get"  # sign in with one it already holds


class WebAuthnRequest(BaseModel):
    """A passkey ceremony for an approver to perform itself (enclave mode).

    The approver holds the private key, so it must be told exactly what to
    sign. It does not take the broker's word for any of it: it checks that
    `client_data_json` names the origin shown on its screen and that `rp_id`
    belongs to that origin, and it builds the authenticator data (which names
    the site the signature is for) itself.
    """

    model_config = ConfigDict(extra="forbid")
    op: WebAuthnOp
    device_id: str = Field(description="The approver that holds (get) or will create (create) the key.")
    rp_id: str = Field(description="The site's relying-party id: the origin's host or a parent domain of it.")
    client_data_json: str = Field(description="base64url of the exact clientDataJSON bytes the page will receive.")
    credential_ids: list[str] = Field(
        default_factory=list, description="get: which of that approver's keys may answer (base64url)."
    )
    user_name: str = Field(default="", description="create: the account name the site gave, for the approver's list.")


class WebAuthnResult(BaseModel):
    """What the approver produced. The broker checks it before the page sees it."""

    model_config = ConfigDict(extra="forbid")
    credential_id: str = Field(description="base64url")
    authenticator_data: str = Field(description="base64url, built by the approver.")
    signature: str = Field(default="", description="get: base64url DER ECDSA over authData || SHA-256(clientDataJSON).")
    public_key: str = Field(default="", description="create: the new key, uncompressed P-256 point, base64url.")


def _omit_absent_webauthn(data: dict) -> dict:
    # Absent, not null, when unused: older approver apps sign and hash the
    # messages without this field, and those bytes must not change.
    if data.get("webauthn") is None:
        data.pop("webauthn", None)
    return data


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
    reply_key: str = Field(
        default="",
        description="One-time P-256 public key made for this request. Released keys and the OTP are sealed to it.",
    )
    keys: list[WrappedKey] = Field(
        default_factory=list, description="Vault keys this login needs, each sealed to a paired phone."
    )
    webauthn: WebAuthnRequest | None = Field(
        default=None, description="Enclave mode only: a passkey ceremony the approver performs. Absent otherwise."
    )

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        return _omit_absent_webauthn(handler(self))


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
    keys: list[ReleasedKey] = Field(default_factory=list, description="Vault keys, re-sealed to request.reply_key.")
    otp: SealedText | None = Field(default=None, description="One-time code, sealed to request.reply_key.")
    webauthn: WebAuthnResult | None = Field(
        default=None, description="Enclave mode only: the approver's answer to request.webauthn. Absent otherwise."
    )

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        return _omit_absent_webauthn(handler(self))


class SignedDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Decision
    sig: str = Field(description="base64url ECDSA P-256/SHA-256 signature (raw r||s) by the device key.")


# -- key transfer: giving a second phone the vault keys ---------------------------
#
# A separate pair of messages rather than a new Method on ApprovalRequest,
# because the two must never be confused: approving a login releases a few keys
# to the broker for a moment; approving a transfer hands every key to another
# device for good. `kind` is required and signed, and the login messages forbid
# unknown fields, so neither can be parsed as the other.

TRANSFER_TTL_S = 300


class NewDevice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: str
    name: str
    enc_public_key: str


class TransferItem(BaseModel):
    """One vault key as the existing phone holds it, with the labels needed to open it."""

    model_config = ConfigDict(extra="forbid")
    item: str
    origin: str
    account: str
    epk: str
    ct: str


class TransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["key_transfer"]
    id: str
    broker_id: str
    created_at: int
    expires_at: int
    device_id: str = Field(description="The phone being asked: one that already holds the keys.")
    new_device: NewDevice = Field(description="Who the broker says should receive them. The phone checks this itself.")
    items: list[TransferItem]


class SignedTransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: TransferRequest
    sig: str


class TransferDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["key_transfer"]
    request_id: str
    request_hash: str
    verdict: Verdict
    device_id: str
    decided_at: int
    keys: list[ReleasedKey] = Field(default_factory=list, description="Item keys re-sealed to the new device.")


class Endorsement(BaseModel):
    """An approver's statement that another device is yours and may approve too.

    Every field about the new device is what the signer's camera read from
    that device's own screen, never what the computer said about it.
    """

    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["approver_endorsement"]
    device_id: str
    name: str
    public_key: str
    enc_public_key: str
    device_kind: str
    machine_id: str
    endorser_id: str
    endorsed_at: int


class SignedEndorsement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endorsement: Endorsement
    sig: str


class SignedTransferDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: TransferDecision
    sig: str
    # Sent with an approval. Without it the new device holds keys but does
    # not count as an approver (see approvals/devices.py).
    endorsement: SignedEndorsement | None = None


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
    # Item keys the phone released for this grant. Memory only, gone when the
    # grant is: this is the whole of what an approval hands to the computer.
    keys: dict[str, bytes] = Field(default_factory=dict, repr=False)
    # Enclave mode: the signature or new key the approver made for this one
    # ceremony. Useless for any other challenge, so not a secret.
    webauthn: WebAuthnResult | None = None

    def covers(self, origin: str, account: str, method: Method, now: int) -> bool:
        return (
            now < self.expires_at
            and self.origin == origin
            and self.account == account
            and method in self.methods
        )

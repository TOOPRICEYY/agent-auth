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

from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator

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


class SealedCode(BaseModel):
    """An authenticator seed only this phone can open. It answers with the current code, in `otp`, and never with the key.

    An app from before this existed ignores it and shows its field for typing a code.
    """

    model_config = ConfigDict(extra="forbid")
    item: str
    device_id: str
    epk: str = Field(description="With ct: the seed's key, sealed to the phone under sealed.code_key_info.")
    ct: str
    data: str = Field(description="base64url nonce || ciphertext of the seed, as the vault stores it.")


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


def _omit_absent(data: dict) -> dict:
    # Absent, not null, when unused: older approver apps sign and hash the
    # messages without these fields, and those bytes must not change.
    for name in ("webauthn", "codes"):
        if data.get(name) is None:
            data.pop(name, None)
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
    codes: list[SealedCode] | None = Field(
        default=None, description="With wants_otp: seeds the phone can compute the code from itself. Absent when there are none."
    )

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        return _omit_absent(handler(self))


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
        return _omit_absent(handler(self))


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
    # Absent for every other item, so that those requests keep their bytes.
    code: bool | None = Field(default=None, description="true: a seed that stays on phones; sealed under sealed.code_key_info.")

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        return {k: v for k, v in handler(self).items() if v is not None}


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


# -- browser fill: a secret for the person's own Chrome, not for the agent --------
#
# The companion extension asks for one login to be filled into the page the
# person is looking at. The phone re-seals the item keys to the extension's own
# key, which it learnt by scanning a code on the extension's options page, so
# the computer carries only boxes it cannot open. A separate `kind` again: an
# approval to fill Chrome must never be readable as an approval for the agent.



class FillBrowser(BaseModel):
    """The extension that asked, as it described itself to the broker."""

    model_config = ConfigDict(extra="forbid")
    enc_public_key: str = Field(description="The extension's P-256 key. The phone seals only to a key it has pinned.")
    nonce: str = Field(description="base64url, 16 random bytes from the extension. Ties the answer to its question.")
    code: str = Field(description="Four digits the extension shows. The phone shows them too, to be compared.")


class TextOffer(BaseModel):
    """What the page shows where it can text a code. The site's own words, unverified."""

    model_config = ConfigDict(extra="forbid")
    button: str = Field(max_length=80, description="The button that has the text sent.")
    says: str = Field(default="", max_length=500, description="What stands beside it: the masked number, what pressing it agrees to.")


class AskChoice(BaseModel):
    """One way the page offers to go on: a button, a round button, an entry of a list."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=16)
    label: str = Field(min_length=1, max_length=120)
    says: str = Field(default="", max_length=1000, description="What stands with it: a masked number, a price, a condition.")


class AskInput(BaseModel):
    """One box to be filled in."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=16)
    label: str = Field(max_length=120)
    keyboard: Literal["number", "text"] = "text"
    secret: bool = Field(default=False, description="true: not shown while it is typed.")
    max_length: int = Field(default=64, ge=1, le=64)


class PageAsk(BaseModel):
    """What the page asks for at this step of a sign-in, in its own words, unverified.

    With inputs, an approval carries `answers`. With choices, a deny with
    `instead: pick` and `picked` has one of them pressed. With neither, the
    page waits for something done elsewhere, and an approval says go on.
    """

    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=24, description="ways, code, question, wait. More may come: show what is there.")
    says: str = Field(default="", max_length=3000)
    choices: list[AskChoice] = Field(default_factory=list, max_length=8)
    inputs: list[AskInput] = Field(default_factory=list, max_length=8)
    show: str = Field(default="", max_length=20, description="A number to match in the site's own app.")
    cut: bool = Field(default=False, description="true: the page says more than fits here.")

    @model_validator(mode="after")
    def _ids_differ(self):
        for entries in (self.choices, self.inputs):
            if len({e.id for e in entries}) != len(entries):
                raise ValueError("two entries share an id")
        return self


class ChosenPart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    what: Literal["username", "password", "code", "button"]
    label: str = Field(max_length=120, description="What the page calls it, read by agent-auth and not by the agent.")


class ChosenFields(BaseModel):
    """The agent, not agent-auth, said which boxes on the page to use."""

    model_config = ConfigDict(extra="forbid")
    by: Literal["agent"] = "agent"
    differs: bool = Field(default=False, description="true: agent-auth would have picked others.")
    parts: list[ChosenPart] = Field(max_length=8)


class FillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["browser_fill"]
    id: str
    broker_id: str
    created_at: int
    expires_at: int
    origin: str = Field(description="The tab's origin, read by the extension from Chrome, not from the page.")
    account: str
    methods: list[Method] = Field(description="password, totp or otp; nothing else is filled.")
    browser: FillBrowser
    wants_otp: bool = False
    keys: list[WrappedKey] = Field(default_factory=list)
    asked_by: Literal["person", "agent"] = Field(
        default="person",
        description="person: someone clicked in the extension. agent: the agent asked, and nobody at the browser did.",
    )
    reason: str = Field(default="", max_length=200, description="The agent's own words. Unverified.")
    tab_title: str = Field(default="", max_length=120, description="The tab's title as Chrome reports it. Set by the page.")
    # The rest are absent from the message when unused, so that the bytes of every other request stay as
    # they always were.
    login_origin: str | None = Field(
        default=None, description="Where the login is stored, when that is not `origin`. The vault keys are bound to it."
    )
    link: Literal["ask", "code", "all"] | None = Field(
        default=None,
        description="With login_origin. ask: the two addresses are not linked for this yet, and approving links them. "
        "code, all: they are, for codes only or for the password too.",
    )
    code_origins: list[str] | None = Field(
        default=None, description="Linked addresses where the authenticator code of this approval may be filled as well."
    )
    follows: bool | None = Field(default=None, description="true: the next step of a sign-in whose password was just approved.")
    codes: list[SealedCode] | None = Field(
        default=None, description="With wants_otp: seeds the phone can compute the code from itself. Bound to the login's address."
    )
    can_text: bool | None = Field(
        default=None, description="true: the phone may answer `instead: text`, to have the site text a code to its owner first."
    )
    text_offer: TextOffer | None = Field(
        default=None,
        description="With can_text: the site is one press away from texting a code. No code is asked for yet; "
        "`instead: text` has the button pressed.",
    )
    texted: bool | None = Field(default=None, description="true: the site has just been told to text the code this asks for.")

    again: bool | None = Field(
        default=None, description="true: the page still asks after it was given a code. That one was mistyped or too old, or it wants a second one."
    )
    ask: PageAsk | None = Field(default=None, description="What the page asks for at this step. An approval must carry `screen: 2`.")
    fields: ChosenFields | None = Field(default=None, description="An approval must carry `screen: 2`.")
    sends_to: str | None = Field(
        default=None,
        description="The page's form sends the login or code to this other origin, read from the form by the extension. An approval must echo it.",
    )
    own_browser: Literal[True] | None = Field(
        default=None,
        description="The page is in agent-auth's own browser on the computer, not in the owner's Chrome. `browser.enc_public_key` is then a key the "
        "computer made for this request alone, so there is no pin to match it against and no MAC to make. Only with an `ask`, never with keys, "
        "a password or an authenticator's code: nothing that is stored may be sealed to it. An approval must carry `screen: 2`.",
    )

    @model_validator(mode="after")
    def _own_browser_gets_nothing_stored(self):
        if self.own_browser and (self.ask is None or self.keys or self.methods != [Method.OTP]):
            raise ValueError("a request for agent-auth's own browser asks for what the page wants, and for nothing stored")
        return self

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        return {k: v for k, v in handler(self).items() if v is not None or k not in _FILL_OPTIONAL}


_FILL_OPTIONAL = frozenset({"login_origin", "link", "code_origins", "follows", "can_text", "text_offer", "texted", "again", "codes", "ask", "fields", "own_browser", "sends_to"})


class SignedFillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: FillRequest
    sig: str


class Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=16)
    box: SealedText = Field(description="What was typed, sealed to browser.enc_public_key as `otp` is.")


class FillDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["browser_fill"]
    request_id: str
    request_hash: str
    verdict: Verdict
    device_id: str
    decided_at: int
    keys: list[ReleasedKey] = Field(default_factory=list, description="Item keys, sealed to browser.enc_public_key.")
    otp: SealedText | None = None
    browser_mac: str = Field(
        default="",
        description="HMAC-SHA256 under the secret the phone scanned from the extension. Proves to the extension "
        "that its own phone wrote these keys, since anyone can seal to a public key.",
    )
    # The next two are sent only in answer to a request the agent started, so a
    # phone app from before they existed still signs exactly what it always
    # did. Use fill.wire() for the bytes a phone signed, never model_dump().
    asked_by: Literal["person", "agent"] = Field(
        default="person",
        description="Echo of request.asked_by: the phone's signed word that its screen said who asked. "
        "An approval of an agent's request without it is refused, which is what stops an app too old "
        "to show the difference from approving one as if the person had asked.",
    )
    never_for_agent: bool = Field(
        default=False,
        description="With a deny: stop the agent asking for fills on this site at all, until the owner allows it again.",
    )
    # Sent only in answer to a request that has a login_origin.
    login_origin: str | None = Field(
        default=None,
        description="Echo of request.login_origin: the phone's signed word that its screen showed both addresses. "
        "An approval without it is refused.",
    )
    sends_to: str | None = Field(
        default=None,
        description="Echo of request.sends_to: the phone's signed word that its screen named that address. An approval without it is refused.",
    )
    link: Literal["code", "all"] | None = Field(
        default=None, description="With an approval of link = ask: what the owner linked the two addresses for."
    )
    # Sent only in answer to a request with can_text, with the verdict deny: nothing is released, and whoever does
    # not know the field takes it for a plain no.
    instead: Literal["text", "pick"] | None = Field(
        default=None, description="With a deny. text: have the site text a code instead; the phone is then asked for that one. "
        "pick: press `picked`, one of the choices in request.ask."
    )
    picked: str | None = Field(default=None, max_length=16)
    answers: list[Answer] | None = Field(default=None, max_length=8, description="With an approval: one for each of request.ask.inputs.")
    screen: Literal[2] | None = Field(default=None, description="The phone's signed word that its screen showed `ask` and `fields`.")


class SignedFillDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: FillDecision
    sig: str


# -- session hand-over: sign the person's own Chrome in without the password going there --
#
# For a machine nobody sits at, where an agent drives the person's Chrome. The
# broker signs in inside its own browser, as for any login, and then gives the
# resulting session (that site's cookies, nothing else) to the companion
# extension, which puts it into Chrome. The password, the authenticator seed
# and the passkey never enter the browser the agent can read.
#
# One approval does both halves, so it is a third `kind`: the phone releases
# the item keys to the broker (sealed to reply_key, as for a login) and vouches
# for the extension (it approves only a browser key it has pinned, and MACs the
# answer for it, as for a fill).



class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["browser_session"]
    id: str
    broker_id: str
    created_at: int
    expires_at: int
    origin: str = Field(description="The site to sign Chrome in to: the tab's origin, as Chrome reports it.")
    account: str
    methods: list[Method] = Field(description="What the broker will use in its own browser: password, totp, passkey.")
    browser: FillBrowser = Field(description="The extension that will receive the session.")
    reply_key: str = Field(description="One-time P-256 key. Released item keys are sealed to it, for the broker.")
    sender_key: str = Field(
        description="One-time P-256 key the broker seals the session from. It is under the phone's MAC by way of "
        "request_hash, so the extension can tell the session came from the request the phone approved."
    )
    keys: list[WrappedKey] = Field(default_factory=list)
    asked_by: Literal["person", "agent"] = "agent"
    asked_on: Literal["", "page"] = Field(
        default="",
        description="\"page\": a button on agent-auth's own page in that Chrome was pressed, by an agent or by a person there. "
        "asked_by stays \"agent\", the more careful of the two, which is also all an app from before this shows.",
    )
    reason: str = Field(default="", max_length=200, description="The agent's own words. Unverified.")
    tab_title: str = Field(default="", max_length=120, description="The tab's title as Chrome reports it. Set by the page.")


class SignedSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: SessionRequest
    sig: str


class SessionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = PROTOCOL_VERSION
    kind: Literal["browser_session"]
    request_id: str
    request_hash: str
    verdict: Verdict
    device_id: str
    decided_at: int
    keys: list[ReleasedKey] = Field(default_factory=list, description="Item keys, sealed to request.reply_key.")
    browser_mac: str = Field(default="", description="As in FillDecision: the phone's word to the extension it pinned.")
    never_for_agent: bool = Field(default=False, description="With a deny: the agent may not ask on this site again.")


class SignedSessionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: SessionDecision
    sig: str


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

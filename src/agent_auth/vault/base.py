from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from agent_auth.approvals.models import Method, SealedCode, WrappedKey


class Secret:
    """A string that will not print itself.

    Secrets reach the model through logs, tracebacks and `repr()` in error
    messages far more often than through deliberate leaks. Wrapping them means
    the only way to get the value out is to call `.reveal()`, which is easy to
    grep for and review.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class Account:
    """A login the vault knows about. Safe to show to the human and the agent."""

    origin: str  # exact origin the secret may be typed into, e.g. https://github.com
    label: str  # e.g. "work" or "gabriel@example.com"
    has_password: bool = False
    has_totp: bool = False
    passkey_rp_ids: tuple[str, ...] = ()
    has_phone_code: bool = False  # an authenticator seed only a phone can open: it answers with a code, never the seed

    @property
    def has_code(self) -> bool:
        """An authenticator code can be had for this login, whoever computes it."""
        return self.has_totp or self.has_phone_code


@dataclass(frozen=True)
class PasswordLogin:
    username: str
    password: Secret


@dataclass(frozen=True)
class TotpSeed:
    secret: Secret  # base32
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"


@dataclass(frozen=True)
class PasskeyCredential:
    """A software passkey: the private key of a WebAuthn discoverable credential."""

    credential_id: str  # base64
    rp_id: str
    user_handle: str  # base64
    private_key_pkcs8: Secret  # base64 PKCS#8, P-256
    sign_count: int = 0
    user_name: str = ""
    extra: dict = field(default_factory=dict)


@dataclass(frozen=True)
class EnclavePasskey:
    """A passkey whose private key lives in one approver's Secure Enclave (enclave mode).

    Nothing here is secret: the broker keeps only what it needs to ask that
    approver for a signature and to check the answer. Using it always needs
    that approver, online, and a biometric there.
    """

    credential_id: str  # base64url
    rp_id: str
    user_handle: str  # base64url, the site's id for the account
    holder: str  # device_id of the approver holding the key
    public_key: str  # uncompressed P-256 point, base64url
    user_name: str = ""


@dataclass
class Unlocked:
    """The secrets one approval made readable. Lives in memory, for one login or one grant."""

    password: PasswordLogin | None = None
    totp: TotpSeed | None = None
    passkeys: list[PasskeyCredential] = field(default_factory=list)


class VaultLocked(Exception):
    """A key the vault needs was not supplied."""


class Vault(Protocol):
    """Storage backend.

    The shape of this interface is the security design. There is no method that
    returns a secret from the vault alone: `unlock` needs keys, and the only way
    to get keys is `key_requests` -> phone -> approval. A backend that can read
    its own secrets (the in-memory test vault) simply asks for no keys.
    """

    def accounts(self, origin: str | None = None) -> list[Account]: ...

    def phone_codes(self, origin: str, label: str) -> list[SealedCode]:
        """Seeds only a phone can open, for a request that asks it for a code."""
        ...

    def key_requests(self, origin: str, label: str, methods: list[Method]) -> list[WrappedKey]:
        """The sealed keys a phone must open before these methods can be used."""
        ...

    def unlock(self, origin: str, label: str, methods: list[Method], keys: dict[str, bytes]) -> Unlocked:
        """Decrypt what `methods` need, using keys the phone released (item id -> key)."""
        ...

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None: ...

    def save_enclave_passkey(self, origin: str, label: str, passkey: EnclavePasskey) -> None: ...

    def enclave_passkeys(self, origin: str, label: str) -> list[EnclavePasskey]:
        """Passkeys for this account held on approvers. Public data, readable without approval."""
        ...

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None: ...

"""In-memory vault for tests and local experiments. Nothing is persisted or encrypted."""

from __future__ import annotations

from dataclasses import replace

from agent_auth.approvals.models import Method, SealedCode, WrappedKey
from agent_auth.vault.base import Account, EnclavePasskey, PasskeyCredential, PasswordLogin, TotpSeed, Unlocked


class MemoryVault:
    def __init__(self) -> None:
        self._passwords: dict[tuple[str, str], PasswordLogin] = {}
        self._totp: dict[tuple[str, str], TotpSeed] = {}
        self._passkeys: dict[tuple[str, str], list[PasskeyCredential]] = {}
        self._enclave: dict[tuple[str, str], list[EnclavePasskey]] = {}

    def set_password(self, origin: str, label: str, login: PasswordLogin) -> None:
        self._passwords[(origin, label)] = login

    def set_totp(self, origin: str, label: str, seed: TotpSeed) -> None:
        self._totp[(origin, label)] = seed

    def accounts(self, origin: str | None = None) -> list[Account]:
        keys = set(self._passwords) | set(self._totp) | set(self._passkeys) | set(self._enclave)
        out = []
        for o, label in sorted(keys):
            if origin is not None and o != origin:
                continue
            out.append(
                Account(
                    origin=o,
                    label=label,
                    has_password=(o, label) in self._passwords,
                    has_totp=(o, label) in self._totp,
                    passkey_rp_ids=tuple(
                        sorted(
                            {c.rp_id for c in self._passkeys.get((o, label), [])}
                            | {p.rp_id for p in self._enclave.get((o, label), [])}
                        )
                    ),
                )
            )
        return out

    def phone_codes(self, origin: str, label: str) -> list[SealedCode]:
        return []

    def key_requests(self, origin: str, label: str, methods: list[Method]) -> list[WrappedKey]:
        return []

    def unlock(self, origin: str, label: str, methods: list[Method], keys: dict[str, bytes]) -> Unlocked:
        return Unlocked(
            password=self._passwords.get((origin, label)) if Method.PASSWORD in methods else None,
            totp=self._totp.get((origin, label)) if Method.TOTP in methods else None,
            passkeys=list(self._passkeys.get((origin, label), [])) if Method.PASSKEY in methods else [],
        )

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None:
        self._passkeys.setdefault((origin, label), []).append(credential)

    def save_enclave_passkey(self, origin: str, label: str, passkey: EnclavePasskey) -> None:
        self._enclave.setdefault((origin, label), []).append(passkey)

    def enclave_passkeys(self, origin: str, label: str) -> list[EnclavePasskey]:
        return list(self._enclave.get((origin, label), []))

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None:
        for creds in self._passkeys.values():
            for i, c in enumerate(creds):
                if c.credential_id == credential_id:
                    creds[i] = replace(c, sign_count=sign_count)

    def sign_count(self, credential_id: str) -> int:
        return next(c.sign_count for creds in self._passkeys.values() for c in creds if c.credential_id == credential_id)

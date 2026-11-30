"""In-memory vault for tests and local experiments. Nothing is persisted."""

from __future__ import annotations

from dataclasses import replace

from agent_auth.vault.base import Account, PasskeyCredential, PasswordLogin, TotpSeed


class MemoryVault:
    def __init__(self) -> None:
        self._passwords: dict[tuple[str, str], PasswordLogin] = {}
        self._totp: dict[tuple[str, str], TotpSeed] = {}
        self._passkeys: dict[tuple[str, str], list[PasskeyCredential]] = {}

    def set_password(self, origin: str, label: str, login: PasswordLogin) -> None:
        self._passwords[(origin, label)] = login

    def set_totp(self, origin: str, label: str, seed: TotpSeed) -> None:
        self._totp[(origin, label)] = seed

    def accounts(self, origin: str | None = None) -> list[Account]:
        keys = set(self._passwords) | set(self._totp) | set(self._passkeys)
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
                    passkey_rp_ids=tuple(sorted({c.rp_id for c in self._passkeys.get((o, label), [])})),
                )
            )
        return out

    def password(self, origin: str, label: str) -> PasswordLogin | None:
        return self._passwords.get((origin, label))

    def totp(self, origin: str, label: str) -> TotpSeed | None:
        return self._totp.get((origin, label))

    def passkeys(self, rp_id: str, label: str) -> list[PasskeyCredential]:
        return [c for (_, lbl), creds in self._passkeys.items() if lbl == label for c in creds if c.rp_id == rp_id]

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None:
        self._passkeys.setdefault((origin, label), []).append(credential)

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None:
        for creds in self._passkeys.values():
            for i, c in enumerate(creds):
                if c.credential_id == credential_id:
                    creds[i] = replace(c, sign_count=sign_count)

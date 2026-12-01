"""Vaultwarden / Bitwarden backend.

STUB. The idea, from justin06lee/ghostly: the agent gets its own vault account
on a self-hosted Vaultwarden, and the human shares individual logins with it
the way they would with a colleague. Sharing and un-sharing then happens in a
UI the human already uses, on every device, and the server keeps its own log.

To implement: shell out to the `bw` CLI (`bw get item`, `bw get totp`) with a
session key held only by the daemon, or speak the Bitwarden API directly.
Passkeys stored in Bitwarden are not exportable through `bw`, so this backend
would cover passwords and TOTP only.
"""

from __future__ import annotations

from agent_auth.vault.base import Account, PasskeyCredential, PasswordLogin, TotpSeed

_TODO = "bitwarden vault backend is not implemented yet"


class BitwardenVault:
    def __init__(self, server_url: str):
        self.server_url = server_url

    def accounts(self, origin: str | None = None) -> list[Account]:
        raise NotImplementedError(_TODO)

    def password(self, origin: str, label: str) -> PasswordLogin | None:
        raise NotImplementedError(_TODO)

    def totp(self, origin: str, label: str) -> TotpSeed | None:
        raise NotImplementedError(_TODO)

    def passkeys(self, rp_id: str, label: str) -> list[PasskeyCredential]:
        return []

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None:
        raise NotImplementedError(_TODO)

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None:
        raise NotImplementedError(_TODO)

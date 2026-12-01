"""Encrypted vault on this machine.

STUB. Intended design, following hallpass-browser:
  * One file, ~/.agent-auth/vault.bin, AES-256-GCM with a random nonce per write.
  * The data key is sealed by the OS keystore (Keychain / DPAPI / libsecret via
    the `keyring` package), so a copy of the file alone is useless.
  * `agent-auth vault add` reads secrets from a TTY prompt in the human's own
    terminal. There is deliberately no MCP tool that writes or reads a secret.

Known limit, stated up front: a process running as the same OS user can ask the
keystore for the key too. Encryption at rest stops file theft and transcript
leaks; it does not stop a shell-capable agent. For that, run the daemon as a
separate OS user (see docs/ARCHITECTURE.md, "Isolation levels").
"""

from __future__ import annotations

from pathlib import Path

from agent_auth.vault.base import Account, PasskeyCredential, PasswordLogin, TotpSeed

_TODO = "local vault is not implemented yet; use MemoryVault in tests"


class LocalVault:
    def __init__(self, path: Path):
        self.path = path

    def accounts(self, origin: str | None = None) -> list[Account]:
        return []  # an empty vault is a valid vault; lets the daemon start

    def password(self, origin: str, label: str) -> PasswordLogin | None:
        raise NotImplementedError(_TODO)

    def totp(self, origin: str, label: str) -> TotpSeed | None:
        raise NotImplementedError(_TODO)

    def passkeys(self, rp_id: str, label: str) -> list[PasskeyCredential]:
        raise NotImplementedError(_TODO)

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None:
        raise NotImplementedError(_TODO)

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None:
        raise NotImplementedError(_TODO)

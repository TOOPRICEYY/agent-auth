"""Paired phones. A device is just a name and a public key the broker trusts."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path


KINDS = ("phone", "mac")


@dataclass(frozen=True)
class Device:
    device_id: str
    name: str
    public_key: str  # signing key: base64url uncompressed P-256 point
    paired_at: int
    # Separate key for sealed boxes. Signing and decryption never share a key:
    # a flaw or misuse in one job must not expose the other.
    enc_public_key: str = ""
    # What sort of approver this is. Policy can require a phone for a site.
    kind: str = "phone"  # "phone" | "mac"
    # Set by desktop approvers: agent_auth.machine.machine_id() of the computer
    # they run on. Empty for phones.
    machine_id: str = ""


class DeviceRegistry:
    def __init__(self, path: Path):
        self._path = path

    def _load(self) -> dict[str, Device]:
        if not self._path.exists():
            return {}
        return {row["device_id"]: Device(**row) for row in json.loads(self._path.read_text())}

    def _save(self, devices: dict[str, Device]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps([asdict(d) for d in devices.values()], indent=2))
        self._path.chmod(0o600)

    def list(self) -> list[Device]:
        return list(self._load().values())

    def get(self, device_id: str) -> Device | None:
        return self._load().get(device_id)

    def add(
        self,
        device_id: str,
        name: str,
        public_key: str,
        enc_public_key: str = "",
        kind: str = "phone",
        machine_id: str = "",
    ) -> Device:
        if kind not in KINDS:
            raise ValueError(f"unknown device kind {kind!r}")
        devices = self._load()
        device = Device(device_id, name, public_key, int(time.time()), enc_public_key, kind, machine_id)
        devices[device_id] = device
        self._save(devices)
        return device

    def rename(self, device_id: str, name: str) -> Device | None:
        from dataclasses import replace

        devices = self._load()
        if device_id not in devices:
            return None
        devices[device_id] = replace(devices[device_id], name=name)
        self._save(devices)
        return devices[device_id]

    def remove(self, device_id: str) -> bool:
        devices = self._load()
        if devices.pop(device_id, None) is None:
            return False
        self._save(devices)
        return True

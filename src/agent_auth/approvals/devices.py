"""Paired phones. A device is just a name and a public key the broker trusts."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Device:
    device_id: str
    name: str
    public_key: str  # signing key: base64url uncompressed P-256 point
    paired_at: int
    # Separate key for sealed boxes. Signing and decryption never share a key:
    # a flaw or misuse in one job must not expose the other.
    enc_public_key: str = ""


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

    def add(self, device_id: str, name: str, public_key: str, enc_public_key: str = "") -> Device:
        devices = self._load()
        device = Device(device_id, name, public_key, int(time.time()), enc_public_key)
        devices[device_id] = device
        self._save(devices)
        return device

    def remove(self, device_id: str) -> bool:
        devices = self._load()
        if devices.pop(device_id, None) is None:
            return False
        self._save(devices)
        return True

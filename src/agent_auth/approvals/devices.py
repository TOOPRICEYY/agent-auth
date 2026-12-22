"""Paired approvers, and which of them count.

Pairing alone does not make an approver. A device counts only if it is the
first one paired with this computer (the root), or if a device that already
counts has signed for it: its owner scanned the new device's code and
confirmed with a fingerprint. Each record carries that signature, and it is
checked every time the list is read.

Why. The list decides who vault keys are sealed to and whose approvals are
accepted. If being in the file were enough, anything able to write the file
could add a key of its own and from then on receive every newly stored secret.
With signatures, writing the file is not enough: a new entry needs a signature
only an existing approver's hardware-held key can make.

What this does not do, stated plainly. The root is marked by a flag in the
same file, and the code that checks all this is code. Something that can
rewrite both the file and the program (an agent with a shell as the same user)
can still defeat it: by replacing the root, which orphans every real approver
and so is noticed at the next login, or by patching the check. Keeping such an
agent out of the file altogether is what separate-user mode is for
(docs/SEPARATE_USER.md). The two are layers; neither replaces the other.
"""

from __future__ import annotations

import functools
import json
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from agent_auth.approvals import signing
from agent_auth.files import locked

KINDS = ("phone", "mac")
ENDORSEMENT_KIND = "approver_endorsement"
_MAX_CHAIN = 16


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
    # The first approver paired with this computer. Exactly one record has it.
    root: bool = False
    # Who signed for this device, when, and the signature (see endorsement()).
    endorser_id: str = ""
    endorsed_at: int = 0
    endorsement_sig: str = ""
    # A removed device approves nothing and is sealed nothing. Its record is
    # kept because devices it signed for still trace their standing through it.
    removed: bool = False
    # A name set later from an approver app. Not part of the endorsement, so
    # renaming never undoes the signature that makes this device count.
    nickname: str = ""
    # When it was removed. A removed device's signature keeps vouching for the
    # devices it signed for before then, and for none after.
    removed_at: int = 0

    @property
    def label(self) -> str:
        return self.nickname or self.name


def endorsement(device: Device, endorser_id: str, endorsed_at: int) -> dict:
    """The object an existing approver signs to make `device` count.

    It names every field that matters about the new device, so the signature
    cannot be moved to a record with a different key, kind or machine.
    """
    return {
        "v": 1,
        "kind": ENDORSEMENT_KIND,
        "device_id": device.device_id,
        "name": device.name,
        "public_key": device.public_key,
        "enc_public_key": device.enc_public_key,
        "device_kind": device.kind,
        "machine_id": device.machine_id,
        "endorser_id": endorser_id,
        "endorsed_at": endorsed_at,
    }


class RegistryCorrupt(Exception):
    """The file names more than one root. Nothing in it can be trusted."""


def _changes(method):
    """One change at a time, across threads and processes.

    Each reads the whole file, changes a record and writes it back. The CLI
    and the daemon both do; a rename from the phone landing during a pairing
    would otherwise write the list back without the new device.
    """

    @functools.wraps(method)
    def held(self, *args, **kwargs):
        with locked(self._path):
            return method(self, *args, **kwargs)

    return held


class DeviceRegistry:
    def __init__(self, path: Path):
        self._path = path

    # -- file ---------------------------------------------------------------

    def _load(self) -> dict[str, Device]:
        if not self._path.exists():
            return {}
        rows = json.loads(self._path.read_text())
        devices = {row["device_id"]: Device(**row) for row in rows}
        if devices and not any("root" in row for row in rows):
            # A file from before approvers were signed (no record has the
            # field at all): the first one paired becomes the root, the rest
            # wait to be signed for by it. A newer file with no root flag is
            # not promoted again: that would let whoever cleared the flag
            # choose who becomes the root.
            first = min(devices.values(), key=lambda d: (d.paired_at, d.device_id))
            devices[first.device_id] = replace(first, root=True)
            self._save(devices)
        return devices

    def _save(self, devices: dict[str, Device]) -> None:
        from agent_auth.files import write_private

        write_private(self._path, json.dumps([asdict(d) for d in devices.values()], indent=2).encode())

    # -- who counts ---------------------------------------------------------

    @staticmethod
    def _stands(device: Device, devices: dict[str, Device], depth: int = 0) -> bool:
        """Does this record trace back to the root through valid signatures?"""
        if device.root:
            return True
        if depth >= _MAX_CHAIN or not device.endorsement_sig:
            return False
        endorser = devices.get(device.endorser_id)
        if endorser is None or endorser.device_id == device.device_id:
            return False
        signed = endorsement(device, device.endorser_id, device.endorsed_at)
        if not signing.verify(endorser.public_key, signed, device.endorsement_sig):
            return False
        if endorser.removed and endorser.removed_at and device.endorsed_at > endorser.removed_at:
            # Signed for after the signer was removed: a removed (lost, stolen)
            # device does not get to add approvers. The date is the signer's
            # own word, so this stops the honest mistake and the lazy attack,
            # not a holder of that key who also rewrites this file; nothing
            # kept in the file can stop that one (see the module note).
            return False
        return DeviceRegistry._stands(endorser, devices, depth + 1)

    def _trusted(self) -> dict[str, Device]:
        devices = self._load()
        if sum(1 for d in devices.values() if d.root) > 1:
            # Fail closed and loudly. Picking one would let whoever added the
            # extra flag choose which approvers survive.
            raise RegistryCorrupt(
                f"{self._path} marks more than one device as the first approver. It has been altered. "
                "Nothing will be approved or sealed until you remove the entry you do not recognise."
            )
        return {i: d for i, d in devices.items() if not d.removed and self._stands(d, devices)}

    def list(self) -> list[Device]:
        """Approvers that count. Everything that seals or accepts uses this."""
        return list(self._trusted().values())

    def get(self, device_id: str) -> Device | None:
        return self._trusted().get(device_id)

    def owner_id(self) -> str:
        """The one approver that may widen what the broker allows (admin_api: owner-only ops).

        The first approver paired. If that one has been removed, the standing
        approver paired longest ago takes its place, so the role is never
        left with nobody.
        """
        trusted = self._trusted()
        for d in trusted.values():
            if d.root:
                return d.device_id
        if not trusted:
            return ""
        return min(trusted.values(), key=lambda d: (d.paired_at, d.device_id)).device_id

    def known(self, device_id: str) -> Device | None:
        """Any record with this id, counted or not. For display and for the device being signed for."""
        return self._load().get(device_id)

    def pending(self) -> list[Device]:
        """Paired, but nobody has signed for them yet."""
        trusted = self._trusted()
        return [d for i, d in self._load().items() if i not in trusted and not d.removed]

    # -- changes --------------------------------------------------------------

    @_changes
    def add(
        self,
        device_id: str,
        name: str,
        public_key: str,
        enc_public_key: str = "",
        kind: str = "phone",
        machine_id: str = "",
    ) -> Device:
        """Record a device that completed pairing.

        It becomes the root only if no approver currently counts (first ever
        pairing, or every earlier one was removed). Otherwise it waits.
        """
        if kind not in KINDS:
            raise ValueError(f"unknown device kind {kind!r}")
        devices = self._load()
        existing = devices.get(device_id)
        if existing is not None and not existing.removed:
            same = (existing.public_key, existing.enc_public_key, existing.kind, existing.machine_id) == (
                public_key, enc_public_key, kind, machine_id
            )
            if same:
                # The same device pairing again (the app reuses its id and
                # keys): it keeps its record, and with it its standing.
                return existing
            raise ValueError(
                f"{device_id} is already paired with different keys. Remove it first with "
                f"`agent-auth devices --remove {device_id}`, then pair again."
            )
        first = not self._trusted()
        if first:
            devices = {}  # old removed records have nothing left to vouch for
        device = Device(device_id, name, public_key, int(time.time()), enc_public_key, kind, machine_id, root=first)
        devices[device_id] = device
        self._save(devices)
        return device

    @_changes
    def endorse(self, device_id: str, endorser_id: str, endorsed_at: int, sig: str) -> Device:
        """Attach an existing approver's signature to a waiting device."""
        devices = self._load()
        device, trusted = devices.get(device_id), self._trusted()
        if device is None or device.removed:
            raise ValueError("no such device")
        endorser = trusted.get(endorser_id)
        if endorser is None:
            raise ValueError("the signer is not an approver that counts")
        if not signing.verify(endorser.public_key, endorsement(device, endorser_id, endorsed_at), sig):
            raise ValueError("the signature does not cover this device as recorded")
        device = replace(device, endorser_id=endorser_id, endorsed_at=endorsed_at, endorsement_sig=sig)
        devices[device_id] = device
        self._save(devices)
        return device

    @_changes
    def rename(self, device_id: str, name: str) -> Device | None:
        """Set the display name. The paired `name` stays as signed for."""
        devices = self._load()
        if device_id not in devices or devices[device_id].removed:
            return None
        devices[device_id] = replace(devices[device_id], nickname=name)
        self._save(devices)
        return devices[device_id]

    @_changes
    def remove(self, device_id: str) -> bool:
        devices = self._load()
        device = devices.get(device_id)
        if device is None or device.removed:
            return False
        # Kept as a tombstone if anything, removed or not, names it as signer:
        # a removed device's record still carries the signature its own
        # descendants trace through.
        if device.root or any(d.endorser_id == device_id for d in devices.values()):
            # Others still trace through it, for what it signed before now.
            devices[device_id] = replace(device, removed=True, removed_at=int(time.time()))
        else:
            del devices[device_id]
        self._save(devices)
        return True

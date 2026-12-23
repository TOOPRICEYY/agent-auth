"""Key transfer: letting a second phone unlock a vault the first one already can.

The goal is usually described as "move the private key to the new device". We
do not, because a private key that can be moved is a private key that can be
copied: it would have to be exportable, which rules out ever keeping it in a
phone's secure hardware. What the new phone needs is not the old phone's key
but the vault's item keys, sealed to its *own* key. So:

    broker  -> old phone : every item key, sealed to the old phone (as stored),
                           plus "re-seal these for device X with key K"
    old phone            : you scan a code on the new phone's screen. That is
                           the only place the new phone's key is trusted from.
                           If it is not the K the broker named, stop.
    old phone -> broker  : each item key, opened and re-sealed to K
    broker               : stores the new boxes next to the old ones

The scan is the heart of it. A compromised computer is exactly the party that
would like to slip its own key in as "the new phone" and receive the whole
vault. It cannot, because the old phone seals only to the key its camera read
from the new phone, and no message from the computer can change what is on
that screen. The broker never sees an item key at any point; it carries boxes
it cannot open in both directions.

The same scan is what makes the new device an approver at all. Alongside the
re-sealed keys the old phone signs an endorsement of the device it scanned
(approvals/devices.py). The broker keeps that signature and counts the new
device only while it verifies, so adding a line to devices.json by hand adds
nothing.
"""

from __future__ import annotations

import secrets
import time

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.models import (
    TRANSFER_TTL_S,
    NewDevice,
    SignedTransferDecision,
    SignedTransferRequest,
    TransferItem,
    TransferRequest,
    Verdict,
)

PHONE_CODE = "phone_totp"  # vault/local.py
MAX_ITEMS = 1000  # per request; keeps the envelope within the relay's limit


class TransferRejected(Exception):
    pass


class TransferDenied(Exception):
    pass


def build_request(
    *,
    broker_id: str,
    key: ec.EllipticCurvePrivateKey,
    holder: Device,
    new: Device,
    items: list[tuple[str, dict]],
    now: int | None = None,
) -> SignedTransferRequest:
    """`items` are (id, stored item) pairs from LocalVault.missing_for."""
    now = int(time.time()) if now is None else now
    request = TransferRequest(
        kind="key_transfer",
        id=secrets.token_urlsafe(16),
        broker_id=broker_id,
        created_at=now,
        expires_at=now + TRANSFER_TTL_S,
        device_id=holder.device_id,
        new_device=NewDevice(device_id=new.device_id, name=new.name, enc_public_key=new.enc_public_key),
        items=[
            TransferItem(
                item=item_id, origin=item["origin"], account=item["label"], **item["keys"][holder.device_id],
                code=True if item["kind"] == PHONE_CODE else None,
            )
            for item_id, item in items
        ],
    )
    return SignedTransferRequest(request=request, sig=signing.sign(key, request.model_dump(mode="json")))


def accept(
    signed_request: SignedTransferRequest,
    signed_decision: SignedTransferDecision,
    devices: DeviceRegistry,
    now: int | None = None,
) -> dict[str, dict]:
    """Verify the old phone's answer. Returns {item id: sealed box for the new device}.

    The broker cannot check the boxes themselves, since it cannot open them. A
    box that is wrong simply fails to open on the new phone later, which costs
    a login attempt and leaks nothing.
    """
    now = int(time.time()) if now is None else now
    request, decision = signed_request.request, signed_decision.decision
    device = devices.get(decision.device_id)
    if device is None or device.device_id != request.device_id:
        raise TransferRejected("answer is not from the phone that was asked")
    if not signing.verify(device.public_key, decision.model_dump(mode="json"), signed_decision.sig):
        raise TransferRejected("bad signature")
    if decision.request_id != request.id:
        raise TransferRejected("answer is for a different request")
    if decision.request_hash != sha256_b64u(canonical_bytes(request.model_dump(mode="json"))):
        raise TransferRejected("answer does not match the request contents")
    if now >= request.expires_at:
        raise TransferRejected("answer arrived after the request expired")
    if decision.verdict is Verdict.DENY:
        raise TransferDenied("the transfer was denied on the phone")
    asked = {i.item for i in request.items}
    return {k.item: {"epk": k.epk, "ct": k.ct} for k in decision.keys if k.item in asked}


def endorse(
    signed_request: SignedTransferRequest,
    signed_decision: SignedTransferDecision,
    devices: DeviceRegistry,
) -> Device | None:
    """Record the old phone's signature for the new device. Call after accept().

    Returns the device as it now counts, or None if the answer carried no
    endorsement (an older app). Raises TransferRejected if it carried one that
    does not hold.
    """
    signed = signed_decision.endorsement
    if signed is None:
        return None
    request, e = signed_request.request, signed.endorsement
    if e.endorser_id != signed_decision.decision.device_id or e.device_id != request.new_device.device_id:
        raise TransferRejected("the endorsement is for a different device than the one asked about")
    try:
        # Checks the signature against the device as recorded at pairing: if
        # the phone scanned something else, this is where it shows.
        return devices.endorse(e.device_id, e.endorser_id, e.endorsed_at, signed.sig)
    except ValueError as err:
        raise TransferRejected(
            f"{err}. What the phone scanned differs from what was paired with this computer; "
            "remove the device and pair it again."
        ) from None

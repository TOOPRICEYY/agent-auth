"""Pairing a phone with this broker.

What pairing has to achieve: afterwards the broker holds the phone's public key
and is sure it is the right phone's. The channel between them (the relay) is
untrusted, so the key cannot simply be sent across it; the relay could swap in
its own.

The fix is a second channel the relay cannot touch: the screen. The broker
shows a QR code containing a random pairing secret. The phone scans it with its
camera, then sends its public key through the relay together with an HMAC of
that key under the pairing secret. Only something that saw the screen can
produce the HMAC, so the broker knows the key it received belongs to the device
that scanned the code.

The offer also tells the phone where the relay is, which mailbox to use and the
broker's public key, so the phone can verify requests from then on.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes

SCHEME = "agentauth"
# Version 2: the pairing proof also covers the approver's kind and machine id.
# A version 1 phone would compute a different proof, so it is refused up front
# with "update" instead of failing later with a bad proof.
OFFER_VERSION = 2
PAIRING_TTL_S = 300


@dataclass(frozen=True)
class PairingOffer:
    relay: str
    mailbox: str
    device_token: str
    broker_id: str
    broker_pub: str
    secret: str  # base64url, 32 random bytes; shown on screen only
    # Which computer the broker runs on, so a desktop approver can tell when it
    # is being asked to approve for its own machine.
    broker_machine: str = ""

    def to_uri(self) -> str:
        body = {
            "v": OFFER_VERSION,
            "relay": self.relay,
            "mailbox": self.mailbox,
            "device_token": self.device_token,
            "broker_id": self.broker_id,
            "broker_pub": self.broker_pub,
            "secret": self.secret,
            "broker_machine": self.broker_machine,
        }
        return f"{SCHEME}://pair#{b64u_encode(json.dumps(body, separators=(',', ':')).encode())}"

    @classmethod
    def from_uri(cls, uri: str) -> "PairingOffer":
        prefix = f"{SCHEME}://pair#"
        if not uri.startswith(prefix):
            raise ValueError("not an agent-auth pairing link")
        body = json.loads(b64u_decode(uri[len(prefix) :]))
        if body.get("v") != OFFER_VERSION:
            raise ValueError("unsupported pairing version")
        fields = {k: body[k] for k in ("relay", "mailbox", "device_token", "broker_id", "broker_pub", "secret")}
        return cls(**fields, broker_machine=body.get("broker_machine", ""))


def new_secret() -> str:
    return b64u_encode(secrets.token_bytes(32))


def proof(
    secret: str,
    *,
    device_id: str,
    name: str,
    public_key: str,
    enc_public_key: str,
    kind: str = "phone",
    machine_id: str = "",
) -> str:
    """What the approver computes. Mirrored in apps/mobile/src/pairing/offer.ts.

    Everything the broker will record about the device is covered: both public
    keys, so neither can be swapped in transit, and its kind and machine, so
    the relay cannot turn a Mac into a "phone" to slip past a phone-only rule.
    """
    message = canonical_bytes(
        {
            "device_id": device_id,
            "name": name,
            "public_key": public_key,
            "enc_public_key": enc_public_key,
            "kind": kind,
            "machine_id": machine_id,
        }
    )
    return b64u_encode(hmac.new(b64u_decode(secret), message, hashlib.sha256).digest())


def verify_proof(
    secret: str,
    *,
    device_id: str,
    name: str,
    public_key: str,
    enc_public_key: str,
    given: str,
    kind: str = "phone",
    machine_id: str = "",
) -> bool:
    expected = proof(
        secret,
        device_id=device_id,
        name=name,
        public_key=public_key,
        enc_public_key=enc_public_key,
        kind=kind,
        machine_id=machine_id,
    )
    return hmac.compare_digest(expected, given)

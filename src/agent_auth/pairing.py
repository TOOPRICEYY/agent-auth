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
PAIRING_TTL_S = 300


@dataclass(frozen=True)
class PairingOffer:
    relay: str
    mailbox: str
    device_token: str
    broker_id: str
    broker_pub: str
    secret: str  # base64url, 32 random bytes; shown on screen only

    def to_uri(self) -> str:
        body = {
            "v": 1,
            "relay": self.relay,
            "mailbox": self.mailbox,
            "device_token": self.device_token,
            "broker_id": self.broker_id,
            "broker_pub": self.broker_pub,
            "secret": self.secret,
        }
        return f"{SCHEME}://pair#{b64u_encode(json.dumps(body, separators=(',', ':')).encode())}"

    @classmethod
    def from_uri(cls, uri: str) -> "PairingOffer":
        prefix = f"{SCHEME}://pair#"
        if not uri.startswith(prefix):
            raise ValueError("not an agent-auth pairing link")
        body = json.loads(b64u_decode(uri[len(prefix) :]))
        if body.get("v") != 1:
            raise ValueError("unsupported pairing version")
        return cls(**{k: body[k] for k in ("relay", "mailbox", "device_token", "broker_id", "broker_pub", "secret")})


def new_secret() -> str:
    return b64u_encode(secrets.token_bytes(32))


def proof(secret: str, *, device_id: str, name: str, public_key: str, enc_public_key: str) -> str:
    """What the phone computes. Mirrored in apps/mobile/src/pairing/offer.ts.

    Both of the phone's public keys are covered, so neither can be swapped in transit.
    """
    message = canonical_bytes(
        {"device_id": device_id, "name": name, "public_key": public_key, "enc_public_key": enc_public_key}
    )
    return b64u_encode(hmac.new(b64u_decode(secret), message, hashlib.sha256).digest())


def verify_proof(
    secret: str, *, device_id: str, name: str, public_key: str, enc_public_key: str, given: str
) -> bool:
    expected = proof(
        secret, device_id=device_id, name=name, public_key=public_key, enc_public_key=enc_public_key
    )
    return hmac.compare_digest(expected, given)

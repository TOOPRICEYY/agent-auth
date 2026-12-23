"""Sealed boxes: encrypt to a P-256 public key so only its holder can read it.

This is the piece that turns phone approval from a rule the broker follows into
something the broker cannot skip. Every vault secret is encrypted under its own
random key, and that key is stored only inside a sealed box addressed to the
phone. The computer never holds anything that can open the vault. To use a
secret, the broker sends the box to the phone with the approval request; on
Approve, the phone opens it and re-seals the key to a one-time public key the
broker made for that request.

Construction (ECIES, the same shape as HPKE's base mode, written out so the
TypeScript twin in apps/mobile/src/crypto/sealed.ts can match it byte for byte):

    ephemeral key pair (esk, epk)
    shared = ECDH(esk, recipient_pub)                  32-byte x coordinate
    key    = HKDF-SHA256(ikm=shared, salt=epk || recipient_pub, info=info, 32)
    ct     = nonce(12) || AES-256-GCM(key, nonce, plaintext, aad=info)

`info` is a context string both sides compute independently. It does two jobs:
it separates uses (a vault key box cannot be replayed as a reply box), and it
binds a box to what it is for. The phone derives `info` for a vault key from
the origin and account *it is showing the user*. If a compromised broker shows
"github.com" while attaching the key for the bank, the phone derives the wrong
key and the box does not open.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict

from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes

_CURVE = ec.SECP256R1()


class SealedBox(BaseModel):
    model_config = ConfigDict(extra="forbid")
    epk: str  # base64url uncompressed P-256 point
    ct: str  # base64url nonce || ciphertext || tag


class OpenError(Exception):
    """The box did not open: wrong key, wrong context, or tampered."""


def _point(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _derive(shared: bytes, epk: bytes, recipient: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + recipient, info=info).derive(shared)


def public_key(key: ec.EllipticCurvePrivateKey) -> str:
    """As it goes into a request, for others to seal to."""
    return b64u_encode(_point(key.public_key()))


def seal(recipient_pub: str, plaintext: bytes, info: bytes) -> SealedBox:
    return _seal(recipient_pub, plaintext, info, ec.generate_private_key(_CURVE), os.urandom(12))


def _seal(
    recipient_pub: str, plaintext: bytes, info: bytes, esk: ec.EllipticCurvePrivateKey, nonce: bytes
) -> SealedBox:
    """Seal with a chosen ephemeral key and nonce. Only test vectors call this directly."""
    try:
        recipient = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, b64u_decode(recipient_pub))
    except ValueError as e:
        raise OpenError("recipient key is not a P-256 point") from e
    epk = _point(esk.public_key())
    key = _derive(esk.exchange(ec.ECDH(), recipient), epk, _point(recipient), info)
    return SealedBox(epk=b64u_encode(epk), ct=b64u_encode(nonce + AESGCM(key).encrypt(nonce, plaintext, info)))


def open_box(recipient_key: ec.EllipticCurvePrivateKey, box: SealedBox, info: bytes) -> bytes:
    try:
        epk_bytes = b64u_decode(box.epk)
        epk = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, epk_bytes)
        raw = b64u_decode(box.ct)
        key = _derive(recipient_key.exchange(ec.ECDH(), epk), epk_bytes, _point(recipient_key.public_key()), info)
        return AESGCM(key).decrypt(raw[:12], raw[12:], info)
    except (InvalidTag, ValueError) as e:
        raise OpenError("sealed box did not open") from e


# -- contexts. Each is canonical JSON so both languages build identical bytes. --


def vault_key_info(origin: str, account: str, item: str) -> bytes:
    """Context for a vault item's key, sealed to a phone."""
    return canonical_bytes({"purpose": "agent-auth/vault-key/v1", "origin": origin, "account": account, "item": item})


def code_key_info(origin: str, account: str, item: str) -> bytes:
    """Context for the key of an authenticator seed that stays on the phone.

    Its own purpose, so that no request can pass such a key off as an ordinary
    one: the phone opens a login's keys under `vault_key_info` and sends them
    back, and under that context this box does not open.
    """
    return canonical_bytes({"purpose": "agent-auth/phone-code-key/v1", "origin": origin, "account": account, "item": item})


def reply_key_info(request_id: str, item: str) -> bytes:
    """Context for that key coming back, sealed to the broker's one-time key."""
    return canonical_bytes({"purpose": "agent-auth/reply-key/v1", "request_id": request_id, "item": item})


def otp_info(request_id: str) -> bytes:
    return canonical_bytes({"purpose": "agent-auth/otp/v1", "request_id": request_id})


def item_info(origin: str, account: str, item: str) -> bytes:
    """AAD for the item ciphertext itself, so items cannot be swapped between accounts."""
    return canonical_bytes({"purpose": "agent-auth/vault-item/v1", "origin": origin, "account": account, "item": item})


def fill_key_info(request_id: str, item: str) -> bytes:
    """Context for an item key the phone seals to the Chrome extension."""
    return canonical_bytes({"purpose": "agent-auth/fill-key/v1", "request_id": request_id, "item": item})


def fill_otp_info(request_id: str) -> bytes:
    return canonical_bytes({"purpose": "agent-auth/fill-otp/v1", "request_id": request_id})


def session_info(request_id: str, origin: str) -> bytes:
    """Context for a signed-in session on its way from the broker to the Chrome extension."""
    return canonical_bytes({"purpose": "agent-auth/session/v1", "request_id": request_id, "origin": origin})


def seal_from(sender: ec.EllipticCurvePrivateKey, recipient_pub: str, plaintext: bytes, info: bytes) -> SealedBox:
    """Seal with a sender key the recipient already knows of, instead of a throwaway one.

    An ordinary box says nothing about who made it: anyone can seal to a
    public key. Here the recipient was told the sender's public key through a
    channel it trusts, and accepts only a box whose `epk` is that key. Only
    the holder of the matching private key could have made one that opens.
    The sender key must be used for one box and then discarded.
    """
    return _seal(recipient_pub, plaintext, info, sender, os.urandom(12))
def admin_call_info(call_id: str) -> bytes:
    """Context for an admin call's {op, args}, sealed to the broker's transport key."""
    return canonical_bytes({"purpose": "agent-auth/admin-call/v1", "call_id": call_id})


def admin_result_info(call_id: str) -> bytes:
    """Context for an admin result, sealed to the call's reply key."""
    return canonical_bytes({"purpose": "agent-auth/admin-result/v1", "call_id": call_id})


def admin_secret_info(call_id: str, field: str) -> bytes:
    """Context for a secret an admin call carries in (vault.put, vault.import), sealed to the transport key."""
    return canonical_bytes({"purpose": "agent-auth/admin-secret/v1", "call_id": call_id, "field": field})

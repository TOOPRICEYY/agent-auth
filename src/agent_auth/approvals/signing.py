"""ECDSA P-256 signing and verification for approval messages.

Why P-256 and not Ed25519: the phone's key should live in hardware (Secure
Enclave on iOS, StrongBox/TEE on Android) and be gated by biometrics. Both only
offer P-256 for that. It is also the curve WebAuthn's ES256 uses, so the passkey
module needs it anyway.

Signatures are raw r||s (64 bytes, base64url), the same form JOSE and
@noble/curves use, not DER. Public keys are uncompressed SEC1 points
(0x04 || X || Y, 65 bytes, base64url).
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes

_CURVE = ec.SECP256R1()


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(_CURVE)


def public_key_b64u(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return b64u_encode(
        pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )


def load_public_key(text: str) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, b64u_decode(text))


def private_key_to_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def private_key_from_pem(pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("not an EC private key")
    return key


def sign(key: ec.EllipticCurvePrivateKey, obj: dict) -> str:
    der = key.sign(canonical_bytes(obj), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return b64u_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def verify(public_key: str, obj: dict, sig: str) -> bool:
    try:
        raw = b64u_decode(sig)
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        load_public_key(public_key).verify(der, canonical_bytes(obj), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False

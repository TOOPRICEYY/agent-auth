"""WebAuthn byte formats for passkeys held on an approver (enclave mode).

In enclave mode the agent's passkey is a key pair made inside the Secure
Enclave of a phone or Mac. The private half never leaves that chip, so the
broker cannot sign. What the broker does instead:

  1. catch the page's navigator.credentials call (auth/webauthn_bridge.py),
  2. write the clientDataJSON the page will receive, naming the page's real
     origin and the site's challenge,
  3. send it to the approver inside the signed approval request,
  4. check what comes back (this module), and hand it to the page.

The approver builds the authenticator data itself (so it alone decides which
site the signature is for), checks that the clientDataJSON names the origin on
its screen, and signs `authenticatorData || SHA-256(clientDataJSON)`, which is
exactly what a site verifies. The apps implement the same rules in
apps/mobile/src/passkeys/ and apps/mac/Sources/ApproverCore/WebAuthn.swift;
protocol/testvectors pin them together.

Only what enclave mode needs is here: ES256 (P-256) keys, "none" attestation,
and a CBOR subset (unsigned and negative integers, byte and text strings,
maps). CBOR is the compact binary JSON WebAuthn uses for keys and attestation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals.canonical import b64u_decode, b64u_encode

# Authenticator data flags (WebAuthn §6.1).
UP = 0x01  # user present
UV = 0x04  # user verified (biometric on the approver)
BE = 0x08  # backup eligible: never set, an enclave key cannot be synced
AT = 0x40  # attested credential data follows
ES256 = -7
# A non-zero AAGUID would claim a specific authenticator model; zero claims nothing.
AAGUID = bytes(16)


class WebAuthnError(ValueError):
    """Something returned by an approver or a page is not acceptable."""


def client_data_json(kind: str, challenge: str, origin: str) -> bytes:
    """The bytes a browser would produce, in the key order Chrome uses.

    `kind` is "webauthn.get" or "webauthn.create"; `challenge` is the site's
    challenge as base64url. The site hashes these exact bytes, so they are
    built once here and travel unchanged to the approver and to the page.
    """
    if kind not in ("webauthn.get", "webauthn.create"):
        raise WebAuthnError("unknown ceremony")
    if not challenge or not set(challenge) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"):
        raise WebAuthnError("the challenge is not base64url")
    if len(unb64u(challenge)) < 16:
        raise WebAuthnError("the site's challenge is too short to be random")
    body = {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


def auth_data(rp_id: str, flags: int, counter: int = 0, attested: bytes = b"") -> bytes:
    """rpIdHash (32) || flags (1) || signCount (4, big-endian) || attested credential data."""
    return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + counter.to_bytes(4, "big") + attested


def attested_credential(credential_id: bytes, public_point: bytes) -> bytes:
    """AAGUID || credentialIdLength (2) || credentialId || COSE public key."""
    return AAGUID + len(credential_id).to_bytes(2, "big") + credential_id + cose_es256(public_point)


def cose_es256(public_point: bytes) -> bytes:
    """A P-256 public key as a COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}."""
    if len(public_point) != 65 or public_point[0] != 4:
        raise WebAuthnError("not an uncompressed P-256 point")
    x, y = public_point[1:33], public_point[33:]
    return bytes([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]) + x + bytes([0x22, 0x58, 0x20]) + y


def attestation_object(authenticator_data: bytes) -> bytes:
    """{"fmt": "none", "attStmt": {}, "authData": ...}, keys in CTAP2 canonical order."""
    return (
        bytes([0xA3])
        + _cbor_text("fmt")
        + _cbor_text("none")
        + _cbor_text("attStmt")
        + bytes([0xA0])
        + _cbor_text("authData")
        + _cbor_bytes(authenticator_data)
    )


def spki_der(public_point: bytes) -> bytes:
    """The key as SubjectPublicKeyInfo DER, which PublicKeyCredential's getPublicKey() returns."""
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_point)
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


@dataclass(frozen=True)
class ParsedAuthData:
    rp_id_hash: bytes
    flags: int
    counter: int
    credential_id: bytes = b""
    public_point: bytes = b""


def parse_auth_data(data: bytes) -> ParsedAuthData:
    if len(data) < 37:
        raise WebAuthnError("authenticator data is too short")
    rp_id_hash, flags, counter = data[:32], data[32], int.from_bytes(data[33:37], "big")
    if not flags & AT:
        if len(data) != 37:
            raise WebAuthnError("unexpected bytes after the authenticator data")
        return ParsedAuthData(rp_id_hash, flags, counter)
    rest = data[37:]
    if len(rest) < 18:
        raise WebAuthnError("attested credential data is too short")
    length = int.from_bytes(rest[16:18], "big")
    credential_id = rest[18 : 18 + length]
    if len(credential_id) != length or not 16 <= length <= 1023:
        raise WebAuthnError("bad credential id length")
    key, end = _cbor_decode(rest, 18 + length)
    if end != len(rest):
        raise WebAuthnError("unexpected bytes after the credential public key")
    if not isinstance(key, dict) or key.get(1) != 2 or key.get(3) != ES256 or key.get(-1) != 1:
        raise WebAuthnError("the credential key is not ES256 on P-256")
    x, y = key.get(-2), key.get(-3)
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
        raise WebAuthnError("bad key coordinates")
    return ParsedAuthData(rp_id_hash, flags, counter, credential_id, b"\x04" + x + y)


def check_auth_data(parsed: ParsedAuthData, rp_id: str, *, creating: bool) -> None:
    """What every result must say: this site, the person was there and verified."""
    if parsed.rp_id_hash != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("the approver signed for a different site")
    if not (parsed.flags & UP and parsed.flags & UV):
        raise WebAuthnError("the approver did not verify the person")
    if parsed.flags & BE:
        raise WebAuthnError("the approver claims this key can be backed up; enclave keys cannot")
    if bool(parsed.flags & AT) != creating:
        raise WebAuthnError("authenticator data has the wrong shape for this ceremony")


def verify_assertion(public_point: bytes, authenticator_data: bytes, client_data: bytes, signature_der: bytes) -> None:
    """The check a site makes: an ES256 signature over authData || SHA-256(clientDataJSON)."""
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_point)
    try:
        key.verify(signature_der, authenticator_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as e:
        raise WebAuthnError("the passkey signature does not verify") from e


def b64u(data: bytes) -> str:
    return b64u_encode(data)


def unb64u(text: str) -> bytes:
    try:
        return b64u_decode(text)
    except ValueError as e:
        raise WebAuthnError("bad base64url") from e


# -- a CBOR subset ---------------------------------------------------------------


def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    if n < 0x100:
        return bytes([major << 5 | 24, n])
    if n < 0x10000:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([major << 5 | 26]) + n.to_bytes(4, "big")


def _cbor_bytes(data: bytes) -> bytes:
    return _cbor_head(2, len(data)) + data


def _cbor_text(text: str) -> bytes:
    raw = text.encode()
    return _cbor_head(3, len(raw)) + raw


def _cbor_decode(data: bytes, at: int, depth: int = 0):
    if depth > 4 or at >= len(data):
        raise WebAuthnError("malformed CBOR")
    major, info = data[at] >> 5, data[at] & 0x1F
    at += 1
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if at + size > len(data):
            raise WebAuthnError("malformed CBOR")
        n = int.from_bytes(data[at : at + size], "big")
        at += size
    else:
        raise WebAuthnError("unsupported CBOR")
    if major == 0:
        return n, at
    if major == 1:
        return -1 - n, at
    if major in (2, 3):
        if at + n > len(data):
            raise WebAuthnError("malformed CBOR")
        raw = data[at : at + n]
        return (raw if major == 2 else raw.decode()), at + n
    if major == 5:
        if n > 16:
            raise WebAuthnError("CBOR map too large")
        out = {}
        for _ in range(n):
            k, at = _cbor_decode(data, at, depth + 1)
            v, at = _cbor_decode(data, at, depth + 1)
            if not isinstance(k, (int, str)) or k in out:
                raise WebAuthnError("bad CBOR map key")
            out[k] = v
        return out, at
    raise WebAuthnError("unsupported CBOR")

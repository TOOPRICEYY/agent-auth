"""A WebAuthn assertion signed by the broker, for a page in the person's own Chrome.

In the broker's own browser a passkey is presented through Chrome's virtual
authenticator (auth/passkey.py), and Chrome builds the signed data. In the
person's Chrome there is no such hook without a debugger attached, so the
broker builds the assertion itself and the companion extension hands it to
the page. The private key stays here, in memory for the one signature.

What makes that safe is the same thing that makes WebAuthn phishing-resistant:
the signature covers `clientDataJSON`, which names the origin, and
`authenticatorData`, which names the relying party by hash. Both are built
here from the origin the phone approved (which the extension read from
Chrome's own record of the tab), never from what the page says. The page
chooses only the challenge, which is the page's to choose. An assertion is
good for that site and that challenge, once.

References: WebAuthn Level 2, sections 6.1 (authenticator data) and 5.8.1
(client data); the signature is ECDSA P-256 / SHA-256 in DER, as a platform
authenticator makes it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.vault.base import PasskeyCredential

FLAG_UP = 0x01  # user present: the person approved on the phone
FLAG_UV = 0x04  # user verified: the phone's approval needs Face ID or Touch ID


class WebAuthnError(Exception):
    pass


def _b64any(text: str) -> bytes:
    """The vault stores ids and keys as standard base64 (as Chrome's DevTools does); accept base64url too."""
    text = text.strip()
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError:
        return b64u_decode(text)


def credential_id_b64u(credential: PasskeyCredential) -> str:
    return b64u_encode(_b64any(credential.credential_id))


def assertion(credential: PasskeyCredential, *, origin: str, rp_id: str, challenge_b64u: str, sign_count: int) -> dict:
    """Build and sign one assertion. Returns the fields the page's credential carries, base64url."""
    if credential.rp_id != rp_id:
        raise WebAuthnError("this passkey is for another site")
    try:
        challenge = b64u_decode(challenge_b64u)
    except ValueError as e:
        raise WebAuthnError("the page's challenge is not base64url") from e
    if not 16 <= len(challenge) <= 1024:
        raise WebAuthnError("the page's challenge is not a plausible length")
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": b64u_encode(challenge), "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([FLAG_UP | FLAG_UV]) + struct.pack(">I", sign_count)
    key = serialization.load_der_private_key(_b64any(credential.private_key_pkcs8.reveal()), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise WebAuthnError("only P-256 passkeys are supported")
    signature = key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": credential_id_b64u(credential),
        "clientDataJSON": b64u_encode(client_data),
        "authenticatorData": b64u_encode(auth_data),
        "signature": b64u_encode(signature),
        "userHandle": b64u_encode(_b64any(credential.user_handle)) if credential.user_handle else "",
    }

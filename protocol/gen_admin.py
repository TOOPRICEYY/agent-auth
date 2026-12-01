"""Writes protocol/testvectors/admin-v1.json: an admin call and its answer, made by the Python broker.

    python protocol/gen_admin.py

The approver apps check against it that they read the broker's answers (its
signature, the sealed box, the contexts) exactly as the broker writes them,
and that a call the broker accepted parses the way they build theirs.
Keys are fixed so the file is stable; boxes use fixed ephemeral keys and nonces.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.admin_api.models import AdminCall, AdminResult, SignedAdminCall, SignedAdminResult, signable
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_encode, canonical_bytes
from agent_auth.approvals.models import SealedText


def key(n: int) -> tuple[str, ec.EllipticCurvePrivateKey]:
    raw = bytes([n]) * 32
    return b64u_encode(raw), ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())


def main() -> None:
    _, broker = key(0x11)
    transport_raw, transport = key(0x22)
    device_raw, device = key(0x33)
    reply_raw, reply = key(0x44)
    eph_raw, eph = key(0x55)
    eph2_raw, eph2 = key(0x66)
    eph3_raw, eph3 = key(0x77)

    call_id = "callAAAAAAAAAAAAAAAAAA"
    secret = b'{"password":"correct horse","username":"gabe"}'
    secret_box = sealed._seal(
        signing.public_key_b64u(transport), secret, sealed.admin_secret_info(call_id, "login"), eph3, b"\x03" * 12
    )
    args = {"origin": "https://github.com", "label": "work", "login": secret_box.model_dump()}
    payload = canonical_bytes({"op": "vault.put", "args": args})
    payload_box = sealed._seal(signing.public_key_b64u(transport), payload, sealed.admin_call_info(call_id), eph, b"\x01" * 12)
    call = AdminCall(
        id=call_id,
        broker_id="brk_vectors",
        device_id="dev_vectors",
        issued_at=1_764_600_000,
        expires_at=1_764_600_120,
        reply_key=signing.public_key_b64u(reply),
        payload=SealedText(epk=payload_box.epk, ct=payload_box.ct),
    )
    signed_call = SignedAdminCall(call=call, sig=signing.sign(device, signable(call)))

    body = {"ok": True, "data": {"origin": "https://github.com", "label": "work", "stored": ["password"]}}
    result_box = sealed._seal(signing.public_key_b64u(reply), canonical_bytes(body), sealed.admin_result_info(call_id), eph2, b"\x02" * 12)
    result = AdminResult(call_id=call_id, broker_id="brk_vectors", issued_at=1_764_600_001, box=SealedText(epk=result_box.epk, ct=result_box.ct))
    signed_result = SignedAdminResult(result=result, sig=signing.sign(broker, signable(result)))

    out = {
        "about": "Made by protocol/gen_admin.py. Private keys are test values: raw P-256 scalars, base64url.",
        "broker_public_key": signing.public_key_b64u(broker),
        "transport_private": transport_raw,
        "transport_public_key": signing.public_key_b64u(transport),
        "device_public_key": signing.public_key_b64u(device),
        "reply_private": reply_raw,
        "call": signed_call.model_dump(mode="json", exclude_none=True),
        "call_canonical": canonical_bytes(signable(call)).decode(),
        "call_info": sealed.admin_call_info(call_id).decode(),
        "result_info": sealed.admin_result_info(call_id).decode(),
        "secret_info": sealed.admin_secret_info(call_id, "login").decode(),
        "payload_plain": payload.decode(),
        "secret_plain": secret.decode(),
        "result": signed_result.model_dump(mode="json", exclude_none=True),
        "result_body": body,
    }
    path = Path(__file__).parent / "testvectors" / "admin-v1.json"
    path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()

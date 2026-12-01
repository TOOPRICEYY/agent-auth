"""Regenerate protocol/schemas and the broker-side test vector.

    python protocol/gen.py

The Python models are the source of truth for the wire format. This writes
their JSON Schemas, plus a signed request made with a fixed, public test key so
the phone's implementation can prove it verifies what the broker signs.
The phone-side vector (testvectors/device-v1.json) is written by
`GEN_VECTORS=1 npm test` in apps/mobile.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import pairing, sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_encode, canonical_bytes, sha256_b64u
from agent_auth.approvals.models import (
    AgentInfo,
    ApprovalRequest,
    Method,
    SignedDecision,
    NewDevice,
    SignedRequest,
    SignedTransferDecision,
    SignedTransferRequest,
    TransferItem,
    TransferRequest,
    WrappedKey,
)

HERE = Path(__file__).parent
TEST_KEY = ec.derive_private_key(0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF, ec.SECP256R1())


def _fixed(first: int) -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    """A public, fixed key: 32 consecutive byte values starting at `first`."""
    raw = bytes(range(first, first + 32))
    return raw, ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())


# The phone's encryption key, the request's one-time reply key, and one vault
# item key. All public test values, so both languages can check every step.
DEVICE_ENC_RAW, DEVICE_ENC = _fixed(101)
REPLY_RAW, REPLY = _fixed(151)
NEW_DEVICE_RAW, NEW_DEVICE = _fixed(61)  # a second phone's encryption key
HANDOFF_BROKER_RAW, HANDOFF_BROKER = _fixed(11)  # the computer's one-time hand-off key
HANDOFF_PHONE_RAW, HANDOFF_PHONE = _fixed(171)  # the phone's one-time hand-off key
_, EPHEMERAL = _fixed(201)
ITEM_KEY = bytes(range(32, 64))
ORIGIN = "https://github.com"
ACCOUNT = "work – “Gabriel”"  # non-ASCII on purpose


def main() -> None:
    from agent_auth import handoff

    for model in (
        SignedRequest, SignedDecision, SignedTransferRequest, SignedTransferDecision,
        handoff.SignedHandoffRequest, handoff.SignedHandoffDecision,
    ):
        path = HERE / "schemas" / f"{model.__name__}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n")

    wrapped = sealed._seal(
        signing.public_key_b64u(DEVICE_ENC),
        ITEM_KEY,
        sealed.vault_key_info(ORIGIN, ACCOUNT, "itm_test"),
        EPHEMERAL,
        bytes(range(12)),
    )
    request = ApprovalRequest(
        id="req_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        account=ACCOUNT,
        methods=[Method.PASSWORD, Method.TOTP],
        agent=AgentInfo(client="claude-code", session="demo"),
        reason='Open a PR. He said: "ship it" \\ é 日本',
        max_ttl_s=3600,
        wants_otp=False,
        reply_key=signing.public_key_b64u(REPLY),
        keys=[
            WrappedKey(item="itm_test", device_id="dev_test", epk=wrapped.epk, ct=wrapped.ct),
            # Sealed to a second phone. dev_test must leave it alone.
            WrappedKey(item="itm_test", device_id="dev_other", epk=wrapped.epk, ct="AAAA"),
        ],
    )
    body = request.model_dump(mode="json")
    device = {
        "device_id": "dev_test",
        "name": "Test phone",
        "public_key": "BPUBLICKEY",
        "enc_public_key": signing.public_key_b64u(DEVICE_ENC),
        "kind": "phone",
        "machine_id": "",
    }
    secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTMyYnl0"
    new_device = NewDevice(device_id="dev_new", name="New phone", enc_public_key=signing.public_key_b64u(NEW_DEVICE))
    transfer = TransferRequest(
        kind="key_transfer",
        id="xfer_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_300,
        device_id="dev_test",
        new_device=new_device,
        items=[TransferItem(item="itm_test", origin=ORIGIN, account=ACCOUNT, epk=wrapped.epk, ct=wrapped.ct)],
    ).model_dump(mode="json")
    card = {
        "v": 1,
        "device_id": "dev_new",
        "name": "New phone",
        "public_key": "BPUBLICKEY",
        "enc_public_key": new_device.enc_public_key,
    }
    vector = {
        "note": "Every key in this file is a fixed, public test value. Never use them for anything.",
        "broker_public_key": signing.public_key_b64u(TEST_KEY),
        "request": body,
        "canonical": canonical_bytes(body).decode(),
        "request_hash": sha256_b64u(canonical_bytes(body)),
        "sig": signing.sign(TEST_KEY, body),
        "device_enc_secret": b64u_encode(DEVICE_ENC_RAW),
        "reply_secret": b64u_encode(REPLY_RAW),
        "item_key": b64u_encode(ITEM_KEY),
        "transfer": {
            "request": transfer,
            "sig": signing.sign(TEST_KEY, transfer),
            "new_device_secret": b64u_encode(NEW_DEVICE_RAW),
            "new_device_card": "agentauth://device#" + b64u_encode(json.dumps(card, separators=(",", ":")).encode()),
        },
        "pairing": {"secret": secret, "device": device, "proof": pairing.proof(secret, **device)},
        "handoff": _handoff_vector(),
    }
    (HERE / "testvectors" / "broker-v1.json").write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


def _handoff_vector() -> dict:
    from agent_auth import handoff

    request = handoff.HandoffRequest(
        kind="handoff",
        id="hnd_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        session="demo",
        reason="Sign in so I can open the PR – “quoted” é",
        agent=AgentInfo(client="claude-code", session="demo"),
        stream_key=signing.public_key_b64u(HANDOFF_BROKER),
    )
    body = request.model_dump(mode="json")
    h = handoff.request_hash(request)
    keys = handoff.stream_keys(HANDOFF_BROKER, signing.public_key_b64u(HANDOFF_PHONE), h)
    down = handoff.Stream.broker(request.id, keys)
    _, frame = down.seal({"t": "frame", "url": ORIGIN + "/login", "w": 2, "h": 1, "jpeg": "/9j/"})
    return {
        "request": body,
        "sig": signing.sign(TEST_KEY, body),
        "request_hash": h,
        "phone_stream_secret": b64u_encode(HANDOFF_PHONE_RAW),
        "keys": [b64u_encode(keys[0]), b64u_encode(keys[1])],
        "frame": frame,
    }


if __name__ == "__main__":
    main()

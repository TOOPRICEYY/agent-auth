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

from agent_auth import pairing
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.models import AgentInfo, ApprovalRequest, Method, SignedDecision, SignedRequest

HERE = Path(__file__).parent
TEST_KEY = ec.derive_private_key(0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF, ec.SECP256R1())


def main() -> None:
    for model in (SignedRequest, SignedDecision):
        path = HERE / "schemas" / f"{model.__name__}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n")

    request = ApprovalRequest(
        id="req_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin="https://github.com",
        account="work – “Gabriel”",  # non-ASCII on purpose
        methods=[Method.PASSWORD, Method.TOTP],
        agent=AgentInfo(client="claude-code", session="demo"),
        reason='Open a PR. He said: "ship it" \\ é 日本',
        max_ttl_s=3600,
        wants_otp=False,
    )
    body = request.model_dump(mode="json")
    device = {"device_id": "dev_test", "name": "Test phone", "public_key": "BPUBLICKEY"}
    secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTMyYnl0"
    vector = {
        "note": "Signed with a fixed test key. Never use this key for anything.",
        "broker_public_key": signing.public_key_b64u(TEST_KEY),
        "request": body,
        "canonical": canonical_bytes(body).decode(),
        "request_hash": sha256_b64u(canonical_bytes(body)),
        "sig": signing.sign(TEST_KEY, body),
        "pairing": {"secret": secret, "device": device, "proof": pairing.proof(secret, **device)},
    }
    (HERE / "testvectors" / "broker-v1.json").write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()

"""Writes protocol/testvectors/update-v1.json: an approved update, as a phone signs it.

    python protocol/gen_update.py

Three programs have to agree on it: the app that signs it, the broker that
carries it, and scripts/updater.py, which acts on it and shares no code with
either. The key is fixed and public. ECDSA signatures differ from run to run,
so the file changes when this is run again, and stays valid.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import updates
from agent_auth.approvals import signing


def main() -> None:
    key = ec.derive_private_key(int.from_bytes(bytes([9]) * 32, "big"), ec.SECP256R1())
    public = signing.public_key_b64u(key)
    approval = {
        "v": 1, "kind": "update_approval", "id": "dXBkYXRlLXZlY3Rvci0xMjM0", "broker_id": "brk_vector", "device_id": "dev_vector",
        "action": "install", "repo": "TOOPRICEYY/agent-auth", "from_commit": "a" * 40, "to_commit": "b" * 40, "digest": "c" * 64,
        "updater_changes": True, "issued_at": 1766500000, "expires_at": 1766500300,
    }
    out = {"public_key": public, "code": updates.key_code(public), "approval": approval, "sig": signing.sign(key, approval)}
    path = Path(__file__).parent / "testvectors" / "update-v1.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()

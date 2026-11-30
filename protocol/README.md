# Protocol v1

Two signed JSON messages cross the trust boundary between the broker and the phone.

- `SignedRequest`: broker to phone. "May I use these methods on this origin, as this account?"
- `SignedDecision`: phone to broker. "Approve / deny the request with this hash."

Signing: ECDSA P-256 with SHA-256 over the canonical form of the inner object.
Signature is raw `r || s`, base64url. Public keys are uncompressed SEC1 points,
base64url. Canonical form: UTF-8 JSON, keys sorted, no whitespace, no floats.

| File | Written by | Checked by |
|---|---|---|
| `schemas/*.schema.json` | `python protocol/gen.py` (from the pydantic models) | reference |
| `testvectors/broker-v1.json` | `python protocol/gen.py` | `apps/mobile` tests |
| `testvectors/device-v1.json` | `GEN_VECTORS=1 npm test` in `apps/mobile` | `tests/test_vectors.py` |

The keys in the vectors are fixed and public. They exist only so each side can
prove it reads what the other writes.

Change the models in `src/agent_auth/approvals/models.py` first, regenerate,
then update `apps/mobile/src/protocol/types.ts` until both test suites pass.
A breaking change means a new `v`.

# Protocol v1

Eight signed JSON messages cross the trust boundary between the broker and the phone.

- `SignedRequest`: broker to phone. "May I use these methods on this origin, as this account?" Carries the sealed vault keys the login needs.
- `SignedDecision`: phone to broker. "Approve / deny the request with this hash." Carries those keys re-sealed to the request's one-time key.
- `SignedFillRequest` / `SignedFillDecision`: the pair for filling a login into the person's own Chrome (`kind: "browser_fill"`). The decision carries the item keys sealed to the Chrome extension's key rather than to the broker, and `browser_mac`, an HMAC-SHA256 over the decision (without that field) under a secret only the phone and the extension hold. See `docs/CHROME_EXTENSION.md`. A fill the agent started carries `asked_by: "agent"`, the agent's `reason` and the tab's title in the request; the decision then carries `asked_by: "agent"` back (the phone's signed word that its screen said so; an approval without it is refused) and may carry `never_for_agent`. Those two decision fields are present only in answers to an agent's request, and are signed and MACed only when present.

- `SignedSessionRequest` / `SignedSessionDecision` (`kind: "browser_session"`): signing the person's Chrome in by session hand-over. The decision releases item keys to the broker (sealed to `reply_key`, as for a login) and carries `browser_mac` for the extension, under its own purpose string. The request names a one-time `sender_key`; the session itself travels outside these messages, sealed to the extension's key with that key as the box's `epk`, under `session_info(request_id, origin)`. `asked_on: "page"` in the request means it was asked for on agent-auth's own page in that Chrome (`asked_by` stays `"agent"`: who pressed is not known); an app that does not know the field shows it as the agent's.
- `SignedHandoffRequest` / `SignedHandoffDecision`: asking the phone to show a page the broker opened without a window. Each carries a one-time public key; the stream keys are derived from the two (`src/agent_auth/handoff.py` describes the stream format).
- `SignedTransferRequest` / `SignedTransferDecision`: the same pair for giving a second phone the vault keys. They carry a required `kind`, so they cannot be read as the login messages. An approving `SignedTransferDecision` also carries an `endorsement`: the old phone's signature over the new device as scanned (`approver_endorsement`), which is what makes the new device count as an approver.

Sealed boxes (ECDH P-256, HKDF-SHA256, AES-256-GCM) are specified in
`src/agent_auth/sealed.py`. The vectors include boxes sealed in Python and
opened in TypeScript, and the reverse.

Signing: ECDSA P-256 with SHA-256 over the canonical form of the inner object.
Signature is raw `r || s`, base64url. Public keys are uncompressed SEC1 points,
base64url. Canonical form: UTF-8 JSON, keys sorted, no whitespace, no floats.

| File | Written by | Checked by |
|---|---|---|
| `schemas/*.schema.json` | `python protocol/gen.py` (from the pydantic models) | reference |
| `testvectors/broker-v1.json` | `python protocol/gen.py` | `apps/mobile` tests, `tests/extension` |
| `testvectors/device-v1.json` | `GEN_VECTORS=1 npm test` in `apps/mobile` | `tests/test_vectors.py` |
| `testvectors/device-webauthn-v1.json` | `GEN_VECTORS=1 npm test` in `apps/mobile` | `tests/test_vectors.py`, the Mac tests |

Enclave mode adds an optional `webauthn` field to `ApprovalRequest` (the
passkey ceremony for the approver holding the key) and to `Decision` (its
answer). The field is **absent**, not null, when unused, so messages without
it are byte-for-byte what older apps sign and hash. The `webauthn` section of
`broker-v1.json` holds a sign-in, a registration, the exact authenticator data
an approver must build for each, and ceremonies every approver must refuse.

`FillRequest.ask` is what a page wants at one step of a sign-in, in its own,
unverified words: `says`, up to eight `choices` and up to eight `inputs`; `show`
is a number to match elsewhere, `cut` says that the page has more than is here.
With `inputs`, an approval carries `answers`, one box per input, sealed like a
typed code. With `choices`, the phone may instead send `verdict: "deny"`,
`instead: "pick"` and the `picked` id. With neither, the page waits for something
done elsewhere: an approval only says "go on" and releases nothing. The broker
withdraws the request when the page goes on by itself. Every such decision
carries `screen: 2`, the phone's word that it showed all this; without it the
broker refuses the approval. `again` with `ask`: the last answer was turned down, or
the page changed as it was given.

`FillRequest.fields` says that the agent, not agent-auth, pointed out what to use
on the page: `parts`, each with `what` it is for and the `label` the page gives it
(unverified), and `differs` where agent-auth would have used others. The approval
carries `screen: 2` here too.

`FillRequest.sends_to` is another origin that the page's own form sends the login
or code to, read from the form by the extension. The phone names it in its own
words; an approval echoes it as `sends_to`, and is refused without. Absent where the
form stays on `origin`; what a page's script sends elsewhere cannot be seen.

`ApprovalRequest` and `FillRequest` may carry `codes`: authenticator seeds only
the named phone can open. It answers with the current code in `otp`. Items in a
`TransferRequest` that are such seeds carry `code: true` and are sealed under
`code_key_info`. Both fields are absent when unused.

The keys in the vectors are fixed and public. They exist only so each side can
prove it reads what the other writes.

Change the models in `src/agent_auth/approvals/models.py` first, regenerate,
then update `apps/mobile/src/protocol/types.ts` until both test suites pass.
A breaking change means a new `v`.

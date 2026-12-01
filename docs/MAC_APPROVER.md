# Mac approver: build spec

A menu-bar app that lets a Mac approve sign-in requests, as a second kind of
approver beside the phone. The broker side is implemented (device kinds,
approver policy, machine ids). This document is what the app must do.

A first implementation is in `apps/mac`. On a real Mac mini it builds clean,
its 19 tests pass, the Secure Enclave self-test passes (one password prompt,
as that Mac has no Touch ID), and a Developer ID signed, hardened-runtime,
sandboxed build works. Pairing and approving on a device have not been tried
yet (see `apps/mac/README.md`). It uses CryptoKit's `SecureEnclave.P256` keys instead of
the `SecKey` calls named below; the properties are the same and the code is
smaller. It also signs its own settings with the Enclave key, which this
document did not ask for: the paired computers and the same-machine allow-list
decide what gets approved, so neither should be editable without a fingerprint.

Items marked **verify** are from memory of Apple's APIs and must be checked
against current documentation before relying on them.

## What makes a Mac a trustworthy approver

The phone is trusted for two reasons: it is a different device from the one
the agent runs on, and its key is behind a biometric. The Mac app has to keep
as much of both as it can.

| Property | How |
|---|---|
| The key cannot be copied | Generated inside the Secure Enclave, non-exportable. Not even root can read it |
| An approval needs a human touch | The key's access control requires biometry for every use. The Enclave enforces this, not the app |
| Software cannot fake the touch | The sensor talks to the Enclave over a hardware path |
| An agent cannot drive it | No CLI, no AppleScript dictionary, no URL scheme that approves. Approve is a button followed by Touch ID |
| Another program cannot borrow the key | Keychain items are bound to the app's code signature; a modified or different binary cannot use them |

What it cannot provide on its own is separation, when the agent runs on this
same Mac. See "Same-machine rule".

## Keys

Two P-256 keys, as on the phone, both in the Secure Enclave:

- **Signing key**: signs decisions. ECDSA with SHA-256.
- **Encryption key**: opens sealed boxes (ECDH). Separate because a key should
  do one job.

Create with `SecKeyCreateRandomKey`, `kSecAttrTokenIDSecureEnclave`,
`kSecAttrKeyTypeECSECPrimeRandom`, 256 bits, and an access control object from
`SecAccessControlCreateWithFlags` using
`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and
`[.privateKeyUsage, .biometryCurrentSet]`.

- `.biometryCurrentSet` means enrolling a new fingerprint invalidates the key.
  That is intended: someone who adds their finger to your Mac does not become
  an approver. The cost is re-pairing after you change fingerprints.
- On a Mac without Touch ID (a Mac mini without a Touch ID keyboard) use
  `.userPresence` instead, which accepts Apple Watch or the login password,
  and show in the UI that this Mac is using the weaker mode.
- One touch should cover both keys. Authenticate one `LAContext` and pass it
  to both operations with `kSecUseAuthenticationContext`. **verify**
- The reason string shown in the system Touch ID sheet must name the site:
  "approve sign-in to https://github.com as work". That sheet is drawn by the
  system, outside the app's window.

## Wire formats (must match the phone byte for byte)

Reference implementations: `src/agent_auth/approvals/signing.py`,
`src/agent_auth/sealed.py`, `apps/mobile/src/crypto/`. Test against
`protocol/testvectors/*.json`; they contain boxes and signatures from both
existing implementations.

- **Canonical JSON**: UTF-8, keys sorted by code point, no whitespace, no
  floats. Implement and test against the `canonical` field in the vectors.
- **Signatures**: raw `r || s`, 64 bytes, base64url without padding.
  `SecKeyCreateSignature` with `ecdsaSignatureMessageX962SHA256` returns DER;
  convert. Verify the broker's signatures with CryptoKit `P256.Signing`.
- **Public keys**: uncompressed X9.63 point (65 bytes), base64url.
  `SecKeyCopyExternalRepresentation` on the public key gives this form.
- **Sealed box**: `shared` = ECDH x-coordinate
  (`SecKeyCopyKeyExchangeResult`, `ecdhKeyExchangeStandard` **verify**);
  `key = HKDF-SHA256(ikm: shared, salt: epk || recipientPub, info: info, 32)`;
  `ct = nonce(12) || AES-256-GCM(key, nonce, plaintext, aad: info)`. CryptoKit
  has HKDF and AES.GCM. For sealing *to* another key (replies), use an
  ephemeral CryptoKit `P256.KeyAgreement` key; no Enclave needed.
- **Contexts** (`info`): canonical JSON objects, listed at the bottom of
  `sealed.py`.

## Pairing

Same protocol as the phone (`src/agent_auth/pairing.py`), with two fields set
differently in the pairing message, both covered by the HMAC proof:

- `kind`: `"mac"`
- `machine_id`: see below

The Mac has no reason to scan a QR code. `agent-auth pair` prints the pairing
link as text; the app accepts it pasted into a field. The link contains the
pairing secret, so treat the paste like a password: do not log it, clear it
after use.

## Machine id and the same-machine rule

`machine_id` = first 32 hex characters of
`SHA-256("agent-auth/machine-id/v1\0" + lowercase(IOPlatformUUID))`, exactly
as `src/agent_auth/machine.py` computes it. The pairing link carries the
broker's value as `broker_machine`.

If the two are equal, the app is paired with a broker on its own Mac. Then:

- The broker refuses its approvals unless `policy.toml` sets
  `same_machine = true` for the site, and does not seal that site's vault keys
  to it. This is the default the owner chose: approval needs a separate device.
- The app must enforce the same rule itself, because the broker on a
  compromised Mac is the one party that cannot be trusted to. Keep an
  allow-list of origins for same-machine approval in the app, changeable only
  after Touch ID, empty by default. A request from the local broker for an
  origin not on the list is shown as blocked, with no Approve button.
- On such a request say so plainly on screen: "requested by an agent on this
  Mac".

## Requests and decisions

Identical to the phone: `apps/mobile/src/approvals/` and
`apps/mobile/src/transfer/` are the reference.

1. Poll the relay mailbox (or receive over the tailnet); treat everything as
   untrusted until the broker's signature verifies against the key learned at
   pairing. A request that fails is counted, never displayed.
2. Show origin, account, methods, which computer asked, and the agent's reason
   labelled as unverified. Bring the window to the front; do not approve from
   a notification.
3. On Approve: one Touch ID. Open each wrapped key addressed to this device
   using the context built from the origin and account **on screen**, re-seal
   to the request's `reply_key`, sign the decision.
4. A deny also requires the signature, so it also requires Touch ID.

## Enclave-mode passkeys

With `agent-auth passkey add --enclave <this Mac>`, the agent's passkey for a
site is made in this Mac's Secure Enclave (`EnclavePasskeys.swift`), with the
same Touch ID requirement as the approver keys. Approving a sign-in signs the
site's challenge with it and the answer in one touch, since both use the same
authentication. The checks (the clientDataJSON must name the origin shown, the
site id must belong to it, the authenticator data is built here) are in
`ApproverCore/WebAuthn.swift` and pinned to the phone's and the broker's by
the shared vectors. The keychain keeps the Enclave handle per key and the list
of sites. There is no delete button for these yet; erasing the app's keychain
items removes them. Not yet run on a Mac.

## Getting vault keys

The Mac is a "new device" in the key transfer of
`src/agent_auth/approvals/transfer.py`. It shows its device card
(`agentauth://device#...`, see `apps/mobile/src/transfer/transfer.ts`) as a QR
code; the phone scans it, signs for the Mac (the card carries `kind` and
`machine_id` so the signature covers them) and re-seals the keys. Until then
the Mac is paired but is not an approver. Run `agent-auth devices
--grant <mac id>` on the computer to start. The Mac only needs to display the
code. Handing keys onward *from* a Mac would need it to scan another device
and is out of scope for the first version.

## Packaging

Developer ID signed, notarized, hardened runtime, sandboxed if the networking
allows. No "disable library validation" entitlement. The keychain access group
ties the keys to this signature, so an unsigned rebuild cannot use them, which
is the property that stops same-user malware from swapping the app.

## What stays weaker than a phone

- On the agent's own Mac, same-user malware can draw over the screen. Touch
  ID cannot be faked, but you could be shown one site while touching for
  another. The system sheet naming the site is the mitigation, not a cure.
  This is why same-machine approval is off unless you opt in per site.
- A Mac is a general-purpose computer with a far larger attack surface than a
  phone's approval app. Policy can require a phone for the sites that matter:
  `approvers = ["phone"]`.

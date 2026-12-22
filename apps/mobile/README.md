# agent-auth mobile app

Approves or denies agent logins. Expo SDK 58, React Native, TypeScript.

```bash
npm install
npm run typecheck
npm test            # pure logic: protocol, crypto, pairing
npx expo start      # needs a development build, see below
```

**Status.** It type-checks and its protocol logic is tested against the
Python broker's vectors. An iOS build is in internal TestFlight testing; there
is no public App Store or TestFlight build yet, so to use it you build it
yourself as below. Expect rough edges.

It needs a development build rather than Expo Go, because of the camera, secure
storage with biometrics and push. Before push works, set an EAS project id
(`extra.eas.projectId` in `app.json`) and replace the placeholder bundle ids
(`com.example.agentauth`).

| Path | What |
|---|---|
| `app/index.tsx` | Inbox of pending requests |
| `app/pair.tsx` | QR scanner for `agent-auth pair` |
| `app/approval/[id].tsx` | The request, and Approve / Deny |
| `app/transfer/[id].tsx` | Add another phone as an approver: scan it, then share the vault keys |
| `app/settings.tsx` | Paired computers, this phone's code, agent passkeys held here, erase keys |
| `app/+native-intent.tsx`, `src/linking.ts` | What an `agentauth://` link may open: a screen, never an action |
| `src/protocol/` | Wire types and canonical JSON (twin of the Python side) |
| `src/crypto/` | P-256 signing and sealed boxes (twin of `agent_auth/sealed.py`); `DeviceKey` is the seam for hardware-backed keys |
| `src/approvals/` | Verify requests, release vault keys, build and sign decisions |
| `src/approvals/outbox.ts` | Every answer between Face ID and the relay taking it, so one that does not arrive is said on the request, on the list and in a local notification |
| `src/transfer/` | Key transfer to a second phone, and the device card it scans |
| `src/passkeys/` | Enclave-mode passkeys: the checks and byte formats (`ceremony.ts`, pure and tested) and the list of keys held here (`enclave.ts`) |
| `modules/enclave-passkeys/` | Local Expo native module (iOS, Swift): makes passkey keys in the Secure Enclave and signs with them after Face ID. Autolinked from `modules/`; built into the app, so it needs a development or TestFlight build. Absent on Android, where enclave mode is not offered |
| `app/codes.tsx`, `src/import/codes.ts` | Import from authenticator apps and setup QR codes: read, match to logins, encrypt for phones only |
| `src/approvals/phoneCode.ts`, `src/otp/totp.ts` | Work out an authenticator code here after an approval; the seed never leaves |
| `app/import.tsx`, `src/import/` | Import from another password manager: read the export, pick, check addresses, encrypt here, send |
| `modules/credential-exchange/` | Local Expo native module (iOS 26, Swift) that receives the export. `extension/` is a credential provider that does nothing: iOS lists an app as an export target only if it has one. `plugins/withCredentialExchange.js` adds it as a target at prebuild, with bundle id `<app>.credential-exchange`, so signing needs an App ID for it and the AutoFill Credential Provider capability on both |
| `src/storage/` | Pairings (one per computer) and this phone's single identity |
| `src/pairing/`, `src/relay/`, `src/notifications/`, `src/otp/` | As named |

Rules the screens follow: a request is verified against the paired computer's
key before any of it is shown; the agent's free-text reason is labelled as
unverified; there is no approve action on the notification itself.
A screen says "Approved" only once the relay has taken the answer. If the
connection dropped before that was confirmed, it says so instead.

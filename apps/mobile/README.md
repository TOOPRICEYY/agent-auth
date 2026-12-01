# agent-auth mobile app

Approves or denies agent logins. Expo SDK 58, React Native, TypeScript.

```bash
npm install
npm run typecheck
npm test            # pure logic: protocol, crypto, pairing
npx expo start      # needs a development build, see below
```

**Not yet run on a device.** It type-checks and its protocol logic is tested
against the Python broker's vectors, but nobody has launched it. Expect small
fixes on first run.

It needs a development build rather than Expo Go, because of the camera, secure
storage with biometrics and push. Before push works, set an EAS project id
(`extra.eas.projectId` in `app.json`) and replace the placeholder bundle ids
(`com.example.agentauth`).

| Path | What |
|---|---|
| `app/index.tsx` | Inbox of pending requests |
| `app/pair.tsx` | QR scanner for `agent-auth pair` |
| `app/approval/[id].tsx` | The request, and Approve / Deny |
| `app/settings.tsx` | Paired computer, unpair |
| `src/protocol/` | Wire types and canonical JSON (twin of the Python side) |
| `src/crypto/` | P-256 signing and sealed boxes (twin of `agent_auth/sealed.py`); `DeviceKey` is the seam for hardware-backed keys |
| `src/approvals/` | Verify requests, release vault keys, build and sign decisions |
| `src/pairing/`, `src/relay/`, `src/notifications/`, `src/otp/` | As named |

Rules the screens follow: a request is verified against the paired computer's
key before any of it is shown; the agent's free-text reason is labelled as
unverified; there is no approve action on the notification itself.

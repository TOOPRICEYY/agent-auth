# agent-auth approver for Mac

A menu bar app that lets a Mac approve sign-in requests, beside the phone.
The design and its reasons are in [`docs/MAC_APPROVER.md`](../../docs/MAC_APPROVER.md).

**Status.** On a real Mac mini (Swift 6.4.2) it builds clean, its 19 tests
pass (`ApproverCore` against the same vectors the broker and the phone app
use), the Secure Enclave self-test passes with one password prompt (that Mac
has no Touch ID), and a Developer ID signed, hardened-runtime, sandboxed build
works. Pairing with a broker and approving a real request have not been tried
yet. Run the self-test below on your own Mac before trusting it.

## Build and check

Needs Xcode 15 or later (or its command line tools) on macOS 13 or later.

```bash
cd apps/mac
swift test                                  # protocol agreement with the broker and the phone
swift run AgentAuthApprover --self-test     # Secure Enclave on this Mac; expect exactly ONE system prompt
scripts/make-app.sh                         # builds build/agent-auth approver.app
open "build/agent-auth approver.app"
```

The self-test makes throwaway keys, opens a box and signs with them, and
checks that one prompt covered both. It never touches the real keys.

## Use

1. Open the app (a shield appears in the menu bar) and choose **Create keys**.
2. On the computer run `agent-auth pair`, copy the link it prints, paste it
   under **Computers** and choose **Pair**. Touch ID is asked for once.
3. Make this Mac an approver and give it the vault keys (pairing alone does
   neither): run `agent-auth devices --grant <device id>`
   on the computer and scan the code shown under **This Mac** with the phone
   that already approves.
4. When an agent asks to sign in, the window comes forward. Read the site and
   account, then **Approve** or **Deny**. Either needs Touch ID, and the
   system's Touch ID prompt names the same site and account: compare them.

### Pairing from the app

Under Computers, **Start pairing…** asks the agent-auth on this Mac for a
pairing link and shows it as a code for your phone to scan (or pairs this Mac
with it). No Terminal.

Starting a pairing is the first step to a new approver, and this app runs as
you, the same user as the agent. So it has no way of its own to do it: it
runs the command you would type, `agent-auth pair --start`, through the same
gate. In separate-user mode that is the broker's account, and macOS asks for
an administrator's password in its own dialog. The program it runs is the one
named in `/etc/agent-auth/client.json`, believed only if root owns that file
and its directory. In ordinary mode it runs `agent-auth` directly, which the
agent could also do; that is what ordinary mode means.

The link holds the pairing secret. The app keeps it in memory for five
minutes and never writes it down.

## Rules the app keeps

- **A separate device approves, by default.** A request from an agent-auth on
  this same Mac has no Approve button unless you added that site under
  **Computers**, which itself needs Touch ID. The computer enforces the same
  rule; the app does not rely on it.
- **Nothing outside the window can approve.** No command line, no AppleScript,
  no URL scheme, no approving from a notification.
- **Keys never leave the Secure Enclave.** Every signature and every opening
  of a vault key happens inside it, after Touch ID. On a Mac without Touch ID
  the login password or an Apple Watch is accepted instead, and the app says so.
- **Its own settings are signed.** The list of paired computers and the list
  of sites allowed on this Mac are signed with the Enclave key and checked on
  every start. If either was changed without Touch ID the app switches
  approvals off until you reset pairing.
- **Unverified messages are never shown.** Anything not signed by a paired
  computer is counted and discarded.

## Layout

| Path | What |
|---|---|
| `Sources/ApproverCore` | Canonical JSON, signatures, sealed boxes, request checks, building decisions, pairing. No Apple-only APIs beyond CryptoKit |
| `Sources/AgentAuthApprover` | Secure Enclave keys, keychain, signed settings, the window |
| `Tests/ApproverCoreTests` | Agreement with `protocol/testvectors` |

## Not done yet

- Receiving requests over the tailnet instead of the relay.
- Handing vault keys onward from a Mac (it can receive them, not give them).
- Notarized release builds; `scripts/make-app.sh` signs with an identity if
  you give it one.

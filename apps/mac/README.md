# agent-auth approver for Mac

A menu bar app that lets a Mac approve sign-in requests, beside the phone.
The design and its reasons are in [`docs/MAC_APPROVER.md`](../../docs/MAC_APPROVER.md).

**Status.** An earlier version was built on a real Mac mini (Swift 6.4.2):
the Secure Enclave self-test passed with one password prompt (that Mac has no
Touch ID), and a Developer ID signed, hardened-runtime, sandboxed build
worked. Since then pairing, approving, importing and managing have been run
on Linux against a real broker and relay, with software keys in place of the
Enclave and no window. The window itself, Touch ID and the sandbox have not
been tried with this version. Run the self-test below on your own Mac before
trusting it.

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
2. Under **Computers** choose **Pair a computer…**, paste the link that `agent-auth pair`
   prints on the computer, and choose **Pair with Touch ID…**. It asks once. The app
   then asks the computer where this Mac stands and says so:
   - *owner*: the first approver paired. It can approve, change any rule and
     add approvers.
   - *approver*: it can approve, block and lock, and make rules stricter. What
     only the owner may do is shown, but switched off.
   - *waiting*: paired, but not an approver yet.
3. If it is waiting, an approver you already have must confirm it: on the
   phone open the computer, then Devices, choose this Mac, and scan the code
   under **This Mac**. (Or run `agent-auth devices --grant <device id>` on the
   computer.) **Check…** beside the computer asks again.
4. When an agent asks to sign in, the window comes forward. Read the site and
   account, then **Approve** or **Deny**. Either needs Touch ID, and the
   system's Touch ID prompt names the same site and account: compare them.
   The window then says what became of it, also when a request expired, was
   answered on another device, or your answer was not accepted.

If the agent runs on this same Mac and this Mac is your only approver, logins
cannot be stored: nothing could unlock them. Pair a phone, or allow the site
twice, since both sides keep the rule: under **Manage**, **Sites** (the
computer's rule) and under **Computers** (this app's).

### Pairing another device

**Add a phone or another Mac…**, under Computers or under Manage, Devices,
gets a pairing link and shows it as a code for the phone to scan. The owner
can do this for any paired computer, with Touch ID.

A computer that is not paired yet cannot be asked that way. For the
agent-auth on this Mac, an unsigned build can run the command you would type,
`agent-auth pair --start`. This app runs as you, the same user as the agent,
so it goes through the same gate: in separate-user mode that is the broker's
account, and macOS asks for an administrator's password in its own dialog. The
program it runs is the one named in `/etc/agent-auth/client.json`, believed
only if root owns that file and its directory. In ordinary mode it runs
`agent-auth` directly, which the agent could also do; that is what ordinary
mode means.

A signed build is sandboxed, and whatever it starts is confined to its
sandbox, so it cannot run `agent-auth`. It shows the command to paste into
Terminal instead.

The link holds the pairing secret. The app keeps it in memory for five
minutes and never writes it down.

### Importing logins

Under **Manage**, **Vault**, choose a password export. The app shows the sites
in it, and imports the ones you pick. Through the relay an export can be about
110 KB (700 logins from Chrome are about 90); to the agent-auth on this same Mac,
20 MB. A signed build may read and delete only the file you chose.

### When something is wrong

| The window says | Do |
|---|---|
| The relay could not be reached | Nothing: it keeps trying, and the line goes away |
| The relay no longer knows this pairing | Remove the computer and pair again |
| This Mac does not hold the keys | Deny still works. Have another approver give this Mac the keys. Approving is switched off because it would end the request for every device |
| The list of paired computers was changed without Touch ID | Reset pairing and pair again. This also happens once when you move from an unsigned build to a signed one, which keeps its files elsewhere |

## Rules the app keeps

- **A separate device approves, by default.** A request from an agent-auth on
  this same Mac has no Approve button unless you added that site under
  **Computers**, which itself needs Touch ID. The computer has the same rule
  and its own switch for it; neither relies on the other.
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
| `Sources/ApproverCore` | Canonical JSON, signatures, sealed boxes, request checks, building decisions, pairing, the relay and admin clients, what happened to each request. No Apple-only APIs beyond CryptoKit |
| `Sources/AgentAuthApprover` | Secure Enclave keys, keychain, signed settings, the window |
| `Tests/ApproverCoreTests` | Agreement with `protocol/testvectors`, and the admin client against a small stand-in for the broker |

## Not done yet

- Receiving requests over the tailnet instead of the relay.
- Handing vault keys onward from a Mac (it can receive them, not give them).
- Notarized release builds; `scripts/make-app.sh` signs with an identity if
  you give it one.

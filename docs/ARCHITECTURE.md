# agent-auth architecture

## The problem

An AI agent driving a browser keeps hitting login walls. The two usual answers
are both bad: paste the password into the chat (it is now in a transcript, a
log and a model's context), or log in yourself every time (you are the
bottleneck). Second factors make it worse, because they exist precisely to
require *you*.

agent-auth is a **login broker**: a small trusted program that sits between the
agent and the browser, holds the secrets, and uses them on the agent's behalf
only when your phone says yes.

## The one rule

> A secret is used only if (a) the page is the exact origin that secret belongs
> to, and (b) a paired phone has signed an approval naming that exact request.
> The agent gets the signed-in session and never the secret.

Everything below is in service of that sentence. "Origin" means scheme + host +
port (`https://github.com`), the unit a browser itself isolates. It is stricter
than "domain": `https://github.com.evil.example` and `http://github.com` are
different origins.

## Who is trusted with what

| Party | Trusted for | Not trusted for |
|---|---|---|
| **You** (at the phone) | The decision | Reading long text carefully every time, so the screen is short |
| **Broker** (daemon on your computer) | Holding secrets, typing them, enforcing policy | — |
| **Phone app** | Holding the approval key, showing the request truthfully | — |
| **Agent** (the model and its MCP client) | Nothing. It may be prompt-injected | Seeing secrets, choosing where they go, approving |
| **Relay** (network mailbox) | Delivering messages, eventually | Integrity. It cannot forge an approval |
| **Push provider** (Apple, Google, Expo) | Waking the phone | Knowing what the request is |
| **The website** | Being itself, if the origin matches | Anything else it claims |

## Components

```
        your computer                                         your phone
 ┌───────────────────────────────────┐                  ┌──────────────────────┐
 │  agent (Claude Code, Cursor, …)   │                  │  agent-auth app      │
 │        │ MCP tools, no secrets    │                  │  (apps/mobile)       │
 │        ▼                          │                  │                      │
 │  MCP server  (thin stdio client)  │                  │  device key (P-256,  │
 │        │ HTTP on 127.0.0.1        │                  │  biometric-gated)    │
 │        ▼                          │                  └─────────▲────────────┘
 │  BROKER DAEMON  (src/agent_auth)  │   signed request           │ fetch + verify
 │   orchestrator ─ policy ─ audit   │ ───────────────►┌──────────┴───────────┐
 │   approvals    ─ vault            │                 │  RELAY               │
 │   auth methods:                   │ ◄───────────────│  (services/relay)    │──► push
 │    password · totp · otp ·        │   signed decision│  mailbox, no keys   │   (doorbell)
 │    passkey · push_2fa · human     │                 └──────────────────────┘
 │        │ Playwright / CDP         │
 │        ▼                          │
 │  your real browser profile        │
 └───────────────────────────────────┘
```

**MCP server** (`mcp_server.py`). What the agent talks to. Tools: `login`,
`list_accounts`, plus upstream's `sign_in`, `complete_sign_in`, `browse`,
`list_sessions`, `revoke`. No tool reads or writes a secret, pairs a device or
edits policy. Those are CLI commands a person runs.

**Broker daemon** (`daemon.py` and the packages beside it). The trusted core.
Owns the browser, the vault, policy, the approval state machine and the audit
log. Local only, bound to `127.0.0.1`.

**Relay** (`services/relay`). The one network-facing piece. A phone cannot be
dialled directly, so something must hold a message until the phone collects it
and ask Apple/Google to wake the phone. That is all it does. Self-hosted; a
tailnet address is the simplest home for it.

**Phone app** (`apps/mobile`, Expo/React Native). Pairs with one computer,
shows requests, signs decisions.

**Protocol** (`protocol/`). JSON Schemas and cross-language test vectors for
the two signed messages. The Python models are the source; the schemas and
vectors are generated; both languages are tested against them.

## One login, start to finish

1. The agent calls `login("demo", "https://github.com/login", reason="open the PR")`.
2. The broker opens the page in your real browser profile (upstream's trick: you
   are usually already signed in, and then nothing below happens at all).
3. **Detect.** The broker looks at the page: password box, code box, passkey
   prompt, "approve on your phone", CAPTCHA, or nothing.
4. **Policy.** Is this method allowed on this origin? If not, no push is sent.
5. **Approve.** The broker signs an `ApprovalRequest` (origin, account label,
   methods, agent, reason, expiry) and posts it to the relay, which rings the
   phone. You read it, tap Approve, pass Face ID; the app signs a `Decision`
   containing the hash of that request. The broker verifies the signature
   against the paired phone's public key, plus hash, expiry and single use.
6. **Perform.** Only now does the method read the vault and type into the page,
   re-checking the origin at the moment of typing.
7. Steps 3 to 6 repeat for the next challenge (password, then TOTP). The one
   approval covers the whole login.
8. **Audit.** The outcome is appended to a hash-chained log, without secrets.
9. The agent receives `signed_in`, `needs_human`, `denied` or `failed`, and
   carries on with `browse`.

## Choices, and why

**Start from agent-login rather than from nothing.** Its idea (attach to the
browser profile you already use) removes most logins outright, which beats any
way of automating them. Its human hand-off stays as the floor: when the broker
has nothing stored, or policy says "never automate this site", or detection is
unsure, the window is handed to you. That path is also the safest, since the
secret goes from your fingers to the site through nothing of ours.

**An approval is a signature, not a link.** ntfy-approve and bao-broker approve
by having the phone open a URL. That is simple, but then whoever can reach the
URL can approve, so the whole network path has to be private and trusted. Here
the phone holds a private key and signs the decision; the relay and push
provider can drop messages but cannot make one. This is the same shape as
WebAuthn itself and as OpenID's CIBA flow (a login on one device approved on
another).

**The decision names the request by hash.** Signing only "approve request #17"
would let a relay swap the contents behind the id. The app signs
SHA-256(canonical request), so the approval is welded to the origin and account
you actually read.

**Canonical JSON, restricted.** A signature covers bytes, so both languages
must serialise identically. We use sorted keys and no whitespace (RFC 8785,
"JCS") and forbid floats, which removes the one part of JCS that is hard to get
right. Test vectors in both directions pin it.

**P-256 rather than Ed25519.** Phone secure hardware (Secure Enclave,
StrongBox) only does P-256, and it is what WebAuthn's ES256 uses, so the
passkey code needs it regardless.

**Pairing uses the screen as a second channel.** The relay sits between the
phone and the broker and could substitute its own key during pairing. So the
broker shows a QR code containing a random secret; the phone sends its public
key with an HMAC under that secret. Only a device that saw your screen can
produce it.

**Push is a doorbell.** The notification carries a request id and no details.
The app fetches the signed request and verifies it before rendering. Site names
stay away from Apple, Google and Expo, and a forged push has nothing behind it.

**No Approve button on the lock screen.** Approving without reading where the
login goes is the habit this exists to prevent. Tapping the push opens the
request; approving needs a biometric.

**Push fatigue is handled by cost, not by number matching.** Number matching
(type the two digits shown on the login screen) works when you started the
login and are looking at that screen. Here the agent started it and you may be
elsewhere, so there is nothing to match. Instead: requests expire in two
minutes, at most three can be pending, and a Deny locks that origin and account
out for ten minutes, so re-asking until you give in does not work.

**One approval per login; grants for repeat work.** Asking twice in ten seconds
(password, then TOTP) trains you to stop reading. Policy can also allow a timed
grant ("approve for 1 hour") per site, capped at eight hours, for jobs that log
in repeatedly. The default is ask every time.

**Policy is a file the agent has no tool to edit** (`~/.agent-auth/policy.toml`):
which methods are allowed per origin, whether timed grants are offered, which
sites are human-only.

### The authentication methods

Each is one module in `src/agent_auth/auth/` behind a single interface: given
the challenge on screen, answer it or say a human is needed.

| Method | How it works | Secret held | Notes |
|---|---|---|---|
| `session` | Reuse the browser profile you are already signed in with | none | Upstream's behaviour; needs no approval |
| `password` | Type username and password into the pinned origin | password | Handles identifier-first flows |
| `totp` | Compute the authenticator code (RFC 6238) and type it | TOTP seed | Holding the seed *is* holding the factor; approval is what keeps it a second factor |
| `otp` | Site sends an SMS/email code; you enter it in the app; it returns inside the signed decision | none | A relay, since the code does not exist until the site sends it |
| `passkey` | The agent's own passkey, presented through Chrome's virtual authenticator | passkey private key | See below |
| `push_2fa` | The site pushes to *its* app (Duo, Google); we tell you why your phone is buzzing and wait | none | Stub |
| `human` | Hand over the visible window | none | CAPTCHA, unknown challenges, human-only sites |

**Passkeys.** Your own passkeys cannot be used remotely, by design: the
platform wants a local biometric, and the phone-to-computer flow requires
Bluetooth proximity so it cannot be relayed. So the agent gets *its own*
passkey. Most sites allow several per account. You enrol one more whose private
key lives in the vault, and at login the broker loads it into Chrome's built-in
virtual authenticator (the DevTools `WebAuthn` domain browser test suites use),
lets Chrome answer the challenge, and removes it again. Chrome, not the broker,
binds the signature to the real origin, so phishing resistance is intact. You
can revoke the agent by deleting that one passkey on the site. The cost is that
a software key can be copied by anything that can read the vault, which is the
same exposure as the password next to it. `pando85/passless` does this at the
OS level (a virtual USB security key) and is a candidate second backend, on
Linux only.

### Technology

- **Broker in Python**, because upstream is (FastAPI + Playwright + the MCP SDK)
  and rewriting working code buys nothing.
- **Relay in Python/FastAPI** too: about 200 lines, same toolchain, in-memory
  for now.
- **App in Expo / React Native**: one codebase for iOS and Android, and it
  ships push, secure storage, biometrics and a QR scanner as modules. Crypto is
  `@noble/curves`, pure JS, so it runs unchanged in tests and on the phone.
- **One repo.** The three parts share a wire protocol and must change together.

## Isolation levels: what actually stops the agent

Being honest about this matters more than any feature.

| Level | Setup | What a hostile agent can still do |
|---|---|---|
| **0. Tools only** | Agent has MCP tools and no shell | Act inside sessions you approved. It cannot read secrets or approve |
| **1. Shell, same OS user** (Claude Code default) | Agent can run commands as you | Call the daemon's localhost API directly, read `~/.agent-auth` and your browser's cookie jar, and ask the OS keystore for the vault key. Approval is then a speed bump and an audit trail, not a boundary |
| **2. Separate OS user** | Daemon, vault and browser profile run as another user (`DavidJDrake/secure-browser`'s pattern) | Back to level 0. This is the configuration to aim for |

The scaffold runs at whatever level you run it. Level 2 packaging (a system
service and a socket the agent's user can reach) is not built yet. Until then,
phone approval is a real control for tool-only agents and an audit trail plus
speed bump for shell-capable ones. Note also what approval does *not* cover:
once signed in, the agent can do anything that session can. Scoping actions
after login (hallpass-browser's confirm-before-Publish gate) is a separate
feature.

## What the relay can see

Today: request contents (origin, account label, reason), decisions, and
relayed OTP codes, all in clear, because only signing is implemented. It can
read them and cannot alter them. The fix is to encrypt both envelopes with a
key agreed at pairing (ECDH over the same P-256 keys, then AES-GCM); the
envelope field is already opaque to the relay so this changes no API. Until
then, host the relay yourself for anything sensitive, and treat the OTP method
as tailnet-only.

## What is real and what is a stub

| Piece | State |
|---|---|
| Approval protocol: signing, verification, hash binding, replay, expiry, cooldown, grants | Implemented, tested in Python and TypeScript, cross-language vectors |
| Pairing (QR secret + HMAC) | Implemented end to end, CLI tested against the relay |
| Relay service | Implemented, in-memory, tested |
| Orchestrator, origin pinning, policy file, audit log | Implemented, tested |
| Password and TOTP methods | Implemented, tested against a fake site in real Chromium |
| Passkey virtual authenticator, enrol and sign in | Implemented, tested against a local WebAuthn page; real-site button finding is a sketch |
| Challenge detection | Heuristic; expect per-site recipes |
| OTP method | Broker side written; phone capture is manual entry |
| Mobile app | Screens and logic written, type-checks, pure logic unit-tested; **not yet run on a device** |
| Local encrypted vault, Bitwarden vault | Stubs (an in-memory vault exists for tests) |
| `push_2fa`, ntfy channel, hardware-backed phone key, envelope encryption, OS-user isolation | Stubs or not started |

## Prior art, and what was taken from each

| Project | Taken |
|---|---|
| omdivyatej/agent-login | The base: real-profile reuse, daemon + thin MCP, human hand-off |
| techgniouss/hallpass-browser | Origin pinning, sealed vault design, in-broker TOTP, hash-chained audit log |
| DavidJDrake/secure-browser | Separate-OS-user isolation as the real boundary; no code-execution tool on the browser |
| cvillarr23/bao-broker | Approve-once / approve-for-a-while grants, short single-use requests, rate limits |
| achton/ntfy-approve | Phone as the approval surface; ntfy as a no-app fallback channel |
| pando85/passless | A software authenticator the automation owns; "authentication authority, not post-login authority" |
| justin06lee/ghostly | Vaultwarden as a vault backend where sharing is done in a UI you already use |
| lifan-builds/agent-autofill | SMS code capture ideas |
| Standards | WebAuthn/CTAP2, RFC 6238 (TOTP), RFC 8785 (JCS), OpenID CIBA (decoupled approval) |

## Next, in the order I would do it

1. Local encrypted vault and `agent-auth vault add`, so the tested methods have real secrets to use.
2. Run the app on a device; add the EAS project id so push tokens are issued.
3. Envelope encryption, then hardware-backed phone key.
4. Level 2 isolation packaging.
5. Per-site recipes for detection, starting with the sites you use.

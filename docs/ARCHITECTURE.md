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
| **Broker** (daemon on your computer) | Typing a secret during an approved login, enforcing policy | Holding secrets at rest. It stores only ciphertext it cannot open |
| **Phone app** | Holding the approval key and the key that unlocks the vault, showing the request truthfully | — |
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
 │  the session's own profile        │
 └───────────────────────────────────┘
```

**MCP server** (`mcp_server.py`). What the agent talks to. Tools: `login`,
`list_accounts`, `set_default_account`, plus upstream's `sign_in`, `complete_sign_in`, `browse`,
`list_sessions`, `revoke`. No tool reads or writes a secret, pairs a device or
edits policy. Those are CLI commands a person runs.

It is written on `client.py`, which any other Python program on this computer can
use the same way ([CLIENT.md](CLIENT.md)).

**Broker daemon** (`daemon/`, whose `__init__.py` lists what each file is for, and the packages beside it). The trusted core.
Owns the browser, the vault file, policy, the approval state machine and the
audit log. Local only: bound to `127.0.0.1`, every call needs a bearer token
from a file only you can read (`~/.agent-auth/daemon.token`; a device-signed control
centre call and the blank sign-in page are the exceptions), and requests
whose `Host` header is not localhost are refused. The last one stops DNS
rebinding, where a web page re-points its own domain at 127.0.0.1 so your
browser lets it talk to local services.

**Relay** (`services/relay`). The one network-facing piece. A phone cannot be
dialled directly, so something must hold a message until the phone collects it
and ask Apple/Google to wake the phone. That is all it does. Self-hosted; a
tailnet address is the simplest home for it.

**Phone app** (`apps/mobile`, Expo/React Native). Pairs with one or more of
your computers under a single identity, shows requests, signs decisions, and
on Approve releases the vault keys that one login needs.

**Sync listener** (`src/agent_auth/sync`). A separate small process that
exchanges the encrypted vault with your other computers over Tailscale.

**Protocol** (`protocol/`). JSON Schemas and cross-language test vectors for
the two signed messages. The Python models are the source; the schemas and
vectors are generated; both languages are tested against them.

## One login, start to finish

1. The agent calls `login("demo", "https://github.com/login", reason="open the PR")`.
2. The broker opens the page in that session's own browser profile. If the
   session is still signed in from last time, nothing below happens at all.
3. **Detect.** The broker looks at the page: password box, code box, passkey
   prompt, "approve on your phone", CAPTCHA, or nothing.
4. **Policy.** Is this method allowed on this origin? If not, no push is sent.
5. **Approve.** The broker signs an `ApprovalRequest` (origin, account label,
   methods, agent, reason, expiry) and posts it to the relay, which rings the
   phone. Attached are the locked keys for the vault items this login needs
   and a one-time public key for the answer. You read it, tap Approve, pass
   Face ID; the app unlocks those keys, re-locks them to the one-time key, and
   signs a `Decision` containing the hash of that request. The broker verifies
   the signature against the paired phone's public key, plus hash, expiry and
   single use.
6. **Perform.** Only now can the broker decrypt the items, and the method types
   into the page, re-checking the origin at the moment of typing.
7. Steps 3 to 6 repeat for the next challenge (password, then TOTP). The one
   approval covers the whole login.
8. **Audit.** The outcome is appended to a hash-chained log, without secrets.
9. The agent receives `signed_in`, `needs_human`, `denied`, `no_answer`,
   `unavailable` or `failed`, and
   carries on with `browse`.

## Choices, and why

**Start from agent-login rather than from nothing.** Its idea of a long-lived browser session that stays signed in removes most
logins outright, which beats any way of automating them. (Its way of getting
there, opening the profile you browse with, is removed: it destroyed that
profile's cookies, current Chrome refuses it, and it gave the agent every
login you have without asking. See the README.) Its human hand-off stays as the floor: when the broker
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
sites are human-only. An agent with a shell as your OS user can still edit it;
see [THREAT_MODEL.md](THREAT_MODEL.md). Reference:
[CONFIGURATION.md](CONFIGURATION.md#policytoml).

### The vault: ciphertext on the computer, keys on the phone

The usual design encrypts the vault under one key kept in the OS keychain. The
weakness is that the computer then holds everything needed to read it, so
"the phone must approve" is a rule the broker follows, and any program running
as you can skip the broker and ask the keychain itself. Here approval is made
a cryptographic requirement instead:

- Every stored secret is encrypted under its own random 256-bit key
  (AES-256-GCM, an authenticated cipher: it detects tampering as well as
  hiding content).
- That key is saved nowhere in the clear. It is stored only inside a *sealed
  box* addressed to your phone: encrypted to the phone's public key, so only
  the phone's private key opens it. (Construction: ephemeral P-256 ECDH, then
  HKDF-SHA256, then AES-256-GCM. `src/agent_auth/sealed.py` writes it out.)
- To use a secret, the broker sends the sealed box with the approval request.
  On Approve the phone opens it and re-seals the key to a one-time public key
  the broker generated for that single request.

What follows from that:

- **Adding** a secret needs only the phone's public key, so `agent-auth vault
  add` works with the phone in your pocket.
- **Reading** a secret is impossible without the phone taking part. A copy of
  `vault.json`, of your whole home directory, or of the broker's own keys reads
  nothing.
- **A lying broker gets nothing.** Each box is sealed under a context naming
  its origin, account and item, and the phone rebuilds that context from the
  origin and account *on its screen*. A compromised computer that displays
  "github.com" while attaching the bank's key produces a box that does not
  open. This is tested in both languages.
- **The relay learns nothing.** Released keys and one-time codes travel sealed
  to the per-request key, and a captured reply is useless for any other
  request.
- An "approve once" releases keys that live in memory for that login only. An
  "approve for 1 hour" keeps them in the daemon's memory for the hour; that is
  what a timed grant means, and why it stays off by default.

The phone holds two keys: one signs decisions, one opens boxes. Separate keys
for separate jobs, so a weakness in one use cannot be turned on the other.

Limits, stated plainly. During an approved login the secret is in the daemon's
memory and then in the page. Items are sealed to the phones paired when they
were added; lose every phone and the vault is unreadable, which is acceptable
because it holds copies of credentials you can enter again. The file is not
signed, so someone who can write to it can delete entries or plant their own
(they cannot read yours).

Imports (`agent-auth vault import`) go through the same path: each login
from a browser or password-manager export becomes ordinary items, each with
its own key sealed to the approvers its site accepts. Deduplication happens
without reading the vault, which the computer cannot do: by origin, account
and kind for passwords and seeds, and by credential id (kept in clear item
metadata) for passkeys. Parsers live in `src/agent_auth/vault/importers.py`.

The iPhone app can also receive logins from another password manager directly
(iOS Credential Exchange). There the phone does all of it: it reads the export
in memory, builds the finished items and seals their keys itself, and the
computer stores ciphertext (`vault.import_sealed`). The computer does tell the
phone which approvers a site accepts, so the phone checks each one: it seals
only to itself and to approvers whose signed endorsements lead back to its own
key. A tampered computer can therefore leave an approver out, but cannot slip
in a key of its own. Code: `apps/mobile/src/import/` and
`src/agent_auth/admin_api/import_ops.py`.

**Authenticator seeds that stay on phones.** An item of kind `phone_totp` holds
a TOTP seed like any other, but its key is sealed to phones only, under a
context of its own (`agent-auth/phone-code-key/v1`). A request that wants a code
carries the item's ciphertext and that sealed key in `codes`. The phone opens
both, works out the current code and returns it in the `otp` field that also
carries typed codes. No message returns the seed's key: the phone opens an
ordinary `keys` entry under the ordinary context, where this one does not open.
So a broker that lies about what it is asking for still gets one code per
approval. An app from before this ignores `codes` and shows the field for typing
one. Such a code always has an approval of its own (`PhoneCodeMethod` in
`src/agent_auth/auth/totp.py`), asked for when the site wants the code, because
one sent along with the password could be stale by then. Phone side:
`apps/mobile/src/approvals/phoneCode.ts`; importing from authenticator apps:
`apps/mobile/src/import/codes.ts`.

The file keeps items immutable and remembers deletions, so two copies merge
without conflicts. Sync between machines is built on that.

### Sync between your computers, over Tailscale

What moves is `vault.json`: ciphertext and labels. No key that opens it ever
leaves a phone, so sync has to protect *integrity* (nobody else may add or
delete entries) far more than secrecy. Three layers, each covering what the
one below cannot:

1. **Tailscale** encrypts the traffic (WireGuard) and decides which devices
   can connect at all. The listener binds to the machine's tailnet address
   only, never a wildcard, and refuses any source address outside the tailnet
   ranges. It does not exist on your LAN or the internet.
2. **Signed messages.** Being on the tailnet is not enough. Each machine has a
   sync key, used for nothing else, and every message is signed with it and
   checked for recipient, freshness and reuse. A shared or compromised tailnet
   node that was never linked is ignored.
3. **The vault's own encryption.** Even a linked machine that turns hostile
   reads nothing.

Linking two machines uses the same idea as pairing a phone: each must learn the
other's public key by a path the network cannot tamper with. `agent-auth sync
invite` prints a one-time code; you paste it into `agent-auth sync join` on
the other machine. The code carries the first machine's key and a secret. The
second machine proves it holds the code with an HMAC (a keyed hash) over its
own key, so the secret itself never crosses the network.

A sync is one round trip: send my vault, receive the merged result. Merging
is order-free and repeat-safe (a deletion anywhere wins, everything else is a
union), so lost, duplicated or replayed messages cannot corrupt anything, and
an old copy turning up later cannot bring back something you deleted. Sync
runs after each `vault add` or `remove`, every five minutes, and on `agent-auth
sync now`.

The listener is its own process, not part of the daemon. The daemon is the one
process that ever holds a decrypted secret; the listener parses messages from
the network. Kept apart, a bug in the listener exposes ciphertext and a sync
key, not passwords.

The limit: a linked machine can delete entries or plant its own. That is the
unavoidable power of anything allowed to write to a shared store. Unlink a
machine you no longer trust with `agent-auth sync remove`.

Each computer pairs with the phone itself (scan its QR code once). Trust in a
phone's key comes from that scan on that screen, not from another machine
vouching for it. The phone presents the same identity everywhere, which is
what lets a secret added on one machine be unlocked on another.

### Adding a second phone: transferring keys without moving a private key

A new phone can unlock anything saved after it was paired, because new items
are sealed to every paired phone. Older items are sealed only to the old
phone. The obvious fix, copying the old phone's private key across, is the
wrong one: a key that can be moved can be copied, and it could never live in
secure hardware. What the new phone needs is the vault's item keys, sealed to
its *own* key. So the old phone re-seals them:

1. Pair the new phone with the computer as usual.
2. `agent-auth devices --grant <new phone>` sends the old phone a signed
   request holding every item key (still sealed to the old phone) and naming
   the new phone's key.
3. On the old phone you scan a code shown on the new phone's screen. That scan
   is the only place the new phone's key is trusted from. If it is not the key
   the computer named, the old phone stops and shares nothing.
4. The old phone opens each key and re-seals it to the scanned key. The
   computer stores the new boxes beside the old ones.

Step 3 is the point of the design. A compromised computer is exactly the party
that would name its own key as "the new phone" and collect the whole vault.
It cannot, because nothing the computer sends can change what is on the new
phone's screen. The computer never sees an item key; it carries boxes it
cannot open in both directions.

Transfer messages are a separate signed type from login approvals, with a
required `kind` field, so one can never be mistaken for the other.

### Who counts as an approver

Pairing a device records it. It does not make it an approver. A device counts
only if it is the first one paired with this computer, or if an approver that
already counts has signed for it. That signature is made in step 3 above, in
the same biometric unlock as the key transfer: the old phone signs an
*endorsement* naming the new device's id, name, both public keys, its kind
(phone or Mac) and the computer it runs on, all exactly as its camera read
them from the new device's screen. The broker stores the signature in
`devices.json` and re-checks the whole chain back to the first approver every
time it reads the list. Anything that fails is treated as absent: no vault key
is sealed to it and no decision from it is accepted.

Why. The list decides who new secrets are sealed to. If being in the file
were enough, anything able to write the file could add its own key and
receive every secret stored from then on. A signature only your phone's key
can make closes that. Because the kind and computer are signed from the scan,
a computer also cannot record a same-machine Mac approver as "a phone" to get
round the separate-device rule.

Limits, stated plainly. The first approver is marked by a flag in the same
file, and the check is code. Something that can rewrite both can replace the
first approver (which cuts off every real one, so the next login fails) or
remove the check. Removing a device is also only as strong as the file: its
old signature would verify again if the entry were put back. Running the
broker as a separate OS user ([SEPARATE_USER.md](SEPARATE_USER.md)) is what
keeps an agent away from the file and the code; the signatures are a second
layer under it, and the only layer in the default single-user setup. Only
phones can sign for a new device today, because it takes a camera; a setup
whose first approver is a Mac cannot add a second approver yet.

Removing a phone (`agent-auth devices --remove`) stops its approvals being
accepted, and ends at once any standing approvals it had given. `agent-auth
grants` lists standing approvals and `agent-auth grants --revoke` ends them
all without waiting for them to run out. It does not un-share what that phone could already unlock; if a
phone is lost or stolen, change the passwords it had access to.

### Approvers: phones, Macs, and the separate-device rule

An approver is any device holding a paired key. Two kinds exist: `phone` (the
app in `apps/mobile`) and `mac` (a menu-bar app specified in
[MAC_APPROVER.md](MAC_APPROVER.md), code in `apps/mac`; pairing and approving with it not yet tried). A Mac approver keeps its
keys in the Secure Enclave and needs Touch ID for every approval, so its key
storage is stronger than the current phone app's.

What a Mac cannot always offer is distance from the agent. Approval is worth
something because it happens on a device the agent's computer cannot reach
into. So the default is: **an approver on the same computer as the agent is
not accepted.** A Mac approves for your other machines; a login requested on
that Mac needs the phone or a different Mac. Policy can relax or tighten this
per site:

```toml
[site."https://staging.example"]
same_machine = true        # accept the approver app on this computer

[site."https://payroll.example"]
approvers = ["phone"]      # Macs are never accepted here
```

The rule is applied in three places, in increasing order of strength. The
broker refuses a decision from an approver the site does not accept. The vault
never seals that site's keys to such an approver, so it has nothing to release
even if asked. And the Mac app enforces the same-machine rule itself, with its
own opt-in list behind Touch ID, because a compromised broker is the one party
that cannot be trusted to refuse.

"Same computer" is recognised by a hashed operating-system machine identifier
that both sides compute. It is a declaration, not proof; it prevents the
default-on convenience, and the hard guarantee is the key sealing above.

### The authentication methods

Each is one module in `src/agent_auth/auth/` behind a single interface: given
the challenge on screen, answer it or say a human is needed.

| Method | How it works | Secret held | Notes |
|---|---|---|---|
| `session` | Reuse the session's own profile while it is still signed in | none | Needs no approval; the profile is the agent's, not yours |
| `password` | Type username and password into the pinned origin | password | Handles identifier-first flows |
| `totp` | Compute the authenticator code (RFC 6238) and type it | TOTP seed | Holding the seed *is* holding the factor; approval is what keeps it a second factor |
| `totp`, seed on the phone | The phone computes the code after its own approval; the broker types it | none, one code at a time | How the iPhone app stores codes. Policy calls it `totp` too |
| `otp` | Site sends an SMS/email code; you enter it in the app; it returns encrypted inside the signed decision | none | A relay, since the code does not exist until the site sends it |
| `passkey` | The agent's own passkey, presented through Chrome's virtual authenticator (default), or signed on an approver's Secure Enclave (enclave mode, opt-in) | passkey private key (default); none (enclave mode) | See below |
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
a software key can be copied by whoever can decrypt the vault, which is the
same exposure as the password next to it: it needs your phone's approval. `pando85/passless` does this at the
OS level (a virtual USB security key) and is a candidate second backend, on
Linux only.

**Enclave-mode passkeys (opt-in, per passkey).** `agent-auth passkey add
--enclave <approver>` makes the agent's passkey inside that approver's Secure
Enclave instead (the iPhone app or the Mac approver), so the private key never
exists anywhere else. The broker keeps only the public key and which approver
holds it. Because the key cannot come to the browser, the browser's request
goes to the key:

1. For the length of one ceremony, the broker attaches a bridge to the page
   over the DevTools Protocol (`auth/webauthn_bridge.py`): a binding the page
   can call, and a script that routes `navigator.credentials.get`/`create`
   for public-key requests through it. Chrome reports which JavaScript context
   made each call, so the origin comes from Chrome, not from the page. Calls
   from embedded frames and from any other origin are refused.
2. The broker writes the clientDataJSON (type, the site's challenge, the
   origin) and sends an approval request whose signed `webauthn` field carries
   it, with the site id (rp_id) and which keys may answer. Only the approver
   holding the key can approve; no standing grant is offered.
3. The approver checks, from that request alone, that the clientDataJSON
   names the origin on its screen and that the rp_id belongs to it. It builds
   the authenticator data itself (site hash, user-present and user-verified
   flags, counter 0, not backup-eligible), and the Enclave signs
   `authenticatorData || SHA-256(clientDataJSON)` after Face ID or Touch ID.
4. The broker verifies the signature against the stored public key and the
   site hash before handing the page a PublicKeyCredential built from it.
   Registration works the same way with a new key and "none" attestation.

Why the DevTools Protocol and not Chrome's `webAuthenticationProxy` extension
API, which exists for exactly this (remote desktop sign-in): that API needs an
extension loaded in the browser, and branded Chrome no longer loads unpacked
extensions from the command line the broker starts it with. Chromium's source
confirms the API hands the extension the caller's real origin, so it is the
right route for your own everyday Chrome through the companion extension; that
is listed under "Next". The CDP route has one cost: the page receives a
credential object built by script rather than by Chrome's authenticator, which
a site inspecting its own JavaScript closely could detect.

The trade, which is why it is opt-in: the approver must be online for every
sign-in, each sign-in needs a biometric there (no timed grants), and the key
cannot be backed up or transferred, so each approver enrols its own.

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
| **1. Shell, same OS user** (Claude Code default) | Agent can run commands as you | It cannot read the vault: the keys are on the phone. It can read the daemon token and your browser's cookie jar, so it can take sessions that are already signed in. It can also modify the broker's own code or files, and a modified broker can leak a secret *the next time you approve its use*. So approval stays a hard gate on each secret, but not on what a tampered broker does with it afterwards. Two concrete forms of this need no code change at all, only file access: it can add an approver key of its own to `devices.json`, after which every secret you store *from then on* is also sealed to that key; and it can use `broker_key.pem` to send your phone a correctly signed request whose reply key is its own, so that if you approve it, the released vault keys open for the agent instead of the broker. Neither reaches a secret you never approve after the tampering, and neither can be closed by more cryptography on this side, because whatever the broker can read and sign with, a same-user agent can too. Only level 2 closes them. The full list is in [THREAT_MODEL.md](THREAT_MODEL.md#an-agent-with-a-shell-as-your-os-user-level-1) |
| **2. Separate OS user** | Daemon, vault and browser profile run as another user (`DavidJDrake/secure-browser`'s pattern) | Back to level 0. This is the configuration to aim for |

It runs at whatever level you run it. Level 2 is `scripts/install-separate-user.sh`,
described in `docs/SEPARATE_USER.md`; `agent-auth doctor` says which level an
installation actually gives and what weakens it. On Linux the daemon
also marks itself non-dumpable and turns off core dumps, which stops another
process of the same user from reading its memory through `/proc` or a
debugger. Note also what approval does *not* cover:
once signed in, the agent can do anything that session can. Scoping actions
after login (hallpass-browser's confirm-before-Publish gate) is a separate
feature.

## What the relay can see

It can read request metadata: origin, account label, the agent's reason, and
whether you approved. It cannot alter any of it. It cannot read vault keys or
one-time codes, which cross it sealed to a key made for that one request.
Hiding the metadata too means encrypting whole envelopes with a key agreed at
pairing; the envelope field is already opaque to the relay, so that changes no
API. Until then, host the relay yourself (a tailnet address is ideal) if which
sites you sign in to is itself sensitive.

## What is real and what is a stub

| Piece | State |
|---|---|
| Approval protocol: signing, verification, hash binding, replay, expiry, cooldown, grants | Implemented, tested in Python and TypeScript, cross-language vectors |
| Pairing (QR secret + HMAC) | Implemented end to end, CLI tested against the relay |
| Relay service | Implemented, in-memory, tested |
| Orchestrator, origin pinning, policy file, audit log | Implemented, tested |
| Password and TOTP methods | Implemented, tested against a fake site in real Chromium |
| Passkey virtual authenticator, enrol and sign in | Implemented; tested against a local WebAuthn page and, by hand, against webauthn.io in real Chrome. `agent-auth passkey add` enrols one. Unusual sign-in buttons need a `passkey_button` entry in policy |
| Enclave-mode passkeys (`passkey add --enclave`) | Broker side implemented and tested in real Chromium against a local WebAuthn page, with a Python stand-in for the approver; protocol pinned by shared vectors (Python, TypeScript, Swift). iPhone: native Secure Enclave module and screens written, **not yet built or run on a device**. Mac: written, compiled and unit-tested in CI only, **not yet run on a Mac**. Not yet tried against a real site |
| Challenge detection | Heuristic; expect per-site recipes |
| OTP method | Broker side written; phone capture is manual entry; the code is encrypted end to end |
| Vault with phone-held keys, `agent-auth vault add/list/remove` | Implemented; tested in both languages and by a real login from the encrypted file |
| Daemon token, Host check, memory hardening | Implemented, tested (memory hardening is Linux only) |
| Mobile app | Screens and logic written, type-checks, pure logic unit-tested. An iOS build is in internal TestFlight testing; no public build. Keys are software keys in the platform keychain behind a biometric, not yet hardware-backed |
| Vault sync over Tailscale: link, signed exchange, merge | Implemented; tested in-process and run between two real processes on loopback. **Not yet run across a real tailnet** |
| Hand-off streamed to the phone app (separate-user mode) | Broker, relay and phone app written; broker side tested against a real page, crypto tested across both languages. **Phone screen not yet run on a device**; Mac app does not show hand-offs |
| Approver kinds, per-site approver policy, separate-device default | Implemented and tested on the broker |
| Chrome companion extension: fill a login into your own browser | Implemented for passwords, authenticator codes and typed codes ([CHROME_EXTENSION.md](CHROME_EXTENSION.md)). Tested in all three languages against shared vectors, and end to end in real Chromium with the extension, native messaging, daemon and relay running. **Not yet tried in a person's everyday Chrome, and the phone's fill screen not yet tried on a device**. Passkeys not yet |
| Mac approver app | Written in `apps/mac` (Swift, CryptoKit Secure Enclave keys, signed settings). On a real Mac mini: builds clean, 19 tests pass, the Secure Enclave self-test passes (password prompt; that Mac has no Touch ID), and a Developer ID, hardened-runtime, sandboxed build works. **Pairing and approving on a device not yet tried** |
| Key transfer to a second phone | Implemented on both sides with shared vectors; the phone screens are untested on a device |
| Approvers signed for by an existing phone | Implemented on the broker and in the phone app with shared vectors; the phone screen is untested on a device |
| `push_2fa`, ntfy channel, hardware-backed phone key, metadata encryption, OS-user isolation, broker key in the OS keystore | Stubs or not started |

## Prior art, and what was taken from each

| Project | Taken |
|---|---|
| omdivyatej/agent-login | The base: daemon + thin MCP, human hand-off (its real-profile reuse was removed) |
| techgniouss/hallpass-browser | Origin pinning, in-broker TOTP, hash-chained audit log |
| DavidJDrake/secure-browser | Separate-OS-user isolation as the real boundary; no code-execution tool on the browser |
| cvillarr23/bao-broker | Approve-once / approve-for-a-while grants, short single-use requests, rate limits |
| achton/ntfy-approve | Phone as the approval surface; ntfy as a no-app fallback channel |
| pando85/passless | A software authenticator the automation owns; "authentication authority, not post-login authority" |
| lifan-builds/agent-autofill | SMS code capture ideas |
| Standards | WebAuthn/CTAP2, RFC 6238 (TOTP), RFC 8785 (JCS), OpenID CIBA (decoupled approval) |

## Next, in the order I would do it

1. Finish on-device testing of the app (TestFlight) and sync across a real tailnet; add the EAS project id so push tokens are issued.
2. Per-phone push targets on the relay (today the last phone paired gets the push; others must open the app).
3. Hardware-backed phone keys (Secure Enclave / StrongBox), then metadata encryption.
4. Level 2 isolation packaging.
5. Per-site recipes for detection, starting with the sites you use.
6. Enclave-mode passkeys in your own Chrome through the companion extension,
   using `chrome.webAuthenticationProxy`; a passkey list with delete in the
   Mac approver (the iPhone app has one).

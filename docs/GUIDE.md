# agent-auth user guide

How to set up and run agent-auth. For why it is built this way, read
[ARCHITECTURE.md](ARCHITECTURE.md); for what it protects against, read
[THREAT_MODEL.md](THREAT_MODEL.md).

- [The pieces you run](#the-pieces-you-run)
- [Install the command line](#install-the-command-line)
- [Run a relay](#run-a-relay)
- [Get the phone app](#get-the-phone-app)
- [Pair a phone](#pair-a-phone)
- [Restarting the daemon](#restarting-the-daemon)
- [Store logins](#store-logins)
- [Give the agent its own passkey](#give-the-agent-its-own-passkey)
- [What a login looks like](#what-a-login-looks-like)
- [Set per-site policy](#set-per-site-policy)
- [Sync the vault between computers](#sync-the-vault-between-computers)
- [Add a second phone](#add-a-second-phone)
- [Remove or replace a phone](#remove-or-replace-a-phone)
- [Attaching a browser you started](#attaching-a-browser-you-started)
- [The audit log](#the-audit-log)
- [Troubleshooting](#troubleshooting)

## The pieces you run

| Piece | Where | Needed for |
|---|---|---|
| MCP server + broker daemon | The computer the agent runs on | Everything. The MCP server starts the daemon on `127.0.0.1:19876` |
| Relay | Anywhere both the computer and phone can reach | Phone approvals |
| Phone app | Your phone | Phone approvals; it holds the keys that open the vault |
| Sync listener | Each computer that shares a vault, on its tailnet address | Vault sync only. Started automatically once linked |

Without a relay and a phone you still get named browser sessions that you sign
in to by hand (`sign_in` / `complete_sign_in`). Stored passwords, TOTP and
passkeys need the phone, because only the phone can unlock them.

## Install the command line

Installing the MCP server (see the [README](../README.md#install)) does not
put `agent-auth` on your `PATH`. Every setup step below is a command you run
yourself, so install it:

```bash
uv tool install 'agent-auth[qr] @ git+https://github.com/TOOPRICEYY/agent-auth'
```

The `qr` extra draws the pairing QR code in the terminal. Without it, pairing
prints a link instead.

The command line and the MCP server share state in `~/.agent-auth`. Keep them
on the same version: `uv tool upgrade agent-auth` after the MCP server
updates, or pin both to the same commit.

## Run a relay

The relay is a mailbox. The phone cannot be dialled directly, so the broker
leaves signed requests there and the relay asks Apple or Google (through
Expo) to wake the phone. It holds no key that can approve anything. It can
read request metadata (which site, which account label, the agent's reason),
so host it yourself.

### On this computer (the usual way)

```bash
agent-auth relay install     # once
agent-auth relay status      # any time: is it up, and reachable only the way it should be
```

`relay install` does four things:

1. Creates an admin token (creating a mailbox needs it) in `~/.agent-auth`.
2. Registers the relay as a service that starts at login and restarts if it
   stops: a launchd agent on macOS, a systemd user unit on Linux.
3. Has it listen on **loopback only** (`127.0.0.1:8787`).
4. Runs `tailscale serve` to put HTTPS in front of it at
   `https://<machine>.<tailnet>.ts.net:8443`, reachable from your tailnet and
   nowhere else.

Why HTTPS, when the tailnet already encrypts: phones insist on it. iOS (App
Transport Security) and Android both refuse plain `http://` from an app, and
the app does not ask for an exception. Tailscale issues a real certificate
for the machine's tailnet name, so nothing has to be trusted by hand. This
needs MagicDNS and "HTTPS Certificates" switched on in the Tailscale admin
console (DNS page); `relay install` says so if they are not.

`agent-auth pair` with no arguments then uses this relay. The phone is given
the HTTPS address; the broker talks to the loopback one, so its half does not
depend on the tailnet.

If the `agent-auth-relay` package is missing, install both together:

```bash
uv tool install --with 'agent-auth-relay @ git+https://github.com/TOOPRICEYY/agent-auth#subdirectory=services/relay' 'agent-auth[qr] @ git+https://github.com/TOOPRICEYY/agent-auth'
```

In [separate-user mode](SEPARATE_USER.md) the installer does all of this
itself, and runs the relay as a third account of its own.

### Somewhere else

Run `agent-auth-relay` (or the container: `docker build -t agent-auth-relay
services/relay`) on a server, **behind HTTPS**, with an admin token, and name
it when pairing:

```bash
agent-auth pair --relay https://relay.example.com --relay-token "$(cat ~/.agent-auth-relay-token)"
```

The relay refuses to listen on anything but loopback or a Tailscale address
unless `RELAY_PUBLIC=1` says TLS is terminated in front of it. Never expose it
over plain HTTP: approvals would still be unforgeable, but request metadata
and bearer tokens would be readable in transit.

### What it remembers

With `RELAY_STATE` set (the installed service sets it), the list of mailboxes
is saved, with tokens hashed, so a restart does not unpair anything. Requests
in flight are kept in memory only; if it restarts, the
broker puts back the ones still waiting. If a relay does lose its mailboxes, `agent-auth pair`
notices and makes a new one; phones then need pairing again.

Settings: [services/relay/README.md](../services/relay/README.md).

## Get the phone app

The app is in `apps/mobile` (Expo / React Native, iOS and Android). An iOS
build is in internal TestFlight testing; there is no public App Store or
TestFlight link yet. Until there is, build it yourself as an Expo development
build; see [apps/mobile/README.md](../apps/mobile/README.md).

Push notifications need an EAS project id in `app.json`. Without one the
phone is not woken, and you open the app to see pending requests. Push today
goes to the most recently paired phone only.

A Mac can also approve, as a second approver beside the phone. The menu-bar
app is in `apps/mac`; it keeps its keys in the Secure Enclave and asks for
Touch ID (or the login password on a Mac without it) on every decision. It
builds and passes its Secure Enclave self-test on a real Mac, but pairing and
approving with it have not been tried end to end yet, so keep the phone as
your main approver. By default
it is not accepted for logins requested on the same Mac (see
[CONFIGURATION.md](CONFIGURATION.md#policytoml)). Setup:
[apps/mac/README.md](../apps/mac/README.md).

## Pair a phone

```bash
agent-auth pair
```

For a relay elsewhere add `--relay https://… --relay-token …`. A QR code appears.
In the app, choose Pair a computer and scan it. The terminal confirms:

```
Paired with <phone name> (<device id>, phone). The running daemon picks it up by itself.
```

Why the QR code: the relay sits between the phone and the computer and could
substitute its own key. The QR code carries a one-time secret that never
crosses the network; the phone proves it saw your screen by sending its public
keys with an HMAC under that secret. A pairing attempt without that proof is
rejected.

The QR code contains a secret. Do not screenshot or share it.

`agent-auth devices` lists paired approvers.

## Restarting the daemon

You should not need to. The daemon notices a new pairing and an edited
`policy.toml` by itself, and changes made from the phone or Mac app apply at
once. If it is stuck, stop it:

```bash
pkill -f 'agent.auth serve'
```

On a Mac install it comes back by itself (it runs at boot as
`com.agentauth.broker`). Elsewhere the next agent request starts it, or run
`agent-auth serve` in a terminal to keep it in the foreground and watch its
log. `agent-auth status` shows whether it is up.

## Store logins

```bash
agent-auth vault add https://github.com/login --label work           # username + password
agent-auth vault add https://github.com/login --label work --totp    # also the authenticator seed
agent-auth vault add https://github.com/login --label work --totp-only
agent-auth vault list
agent-auth vault remove https://github.com --label work               # or --kind password|totp|passkey
```

- The URL is reduced to its origin (`https://github.com`). The secret will
  only ever be typed into a page on that exact origin.
- Secrets are read from a hidden keyboard prompt. The command refuses to run
  without a terminal, and secrets are never accepted as arguments, so they do
  not end up in shell history or in an agent's tool call.
- Only HTTPS origins (and `http://localhost`) are accepted.
- `--label` names the account. It is what the phone shows, and how the agent
  picks between several accounts on one site (`list_accounts`, then
  `login(..., account="work")`). See the next section for a default.
- Pair first: each secret is sealed to the paired approvers when it is added.
  An approver that the site's policy does not accept (for example a Mac
  approver where `approvers = ["phone"]`) does not get a copy.

**Several accounts on one site.** One can be the default, which is used when
the agent names none. Without a default the agent has to ask you which.

```bash
agent-auth vault default https://github.com                # show it
agent-auth vault default https://github.com --label work   # set it
agent-auth vault default https://github.com --none
```

- The apps can set it, and so can the agent (`set_default_account`). The
  audit log and the apps say who changed it last and what it was before.
- To use another account once, tell the agent which (it passes `account`), or
  pick another on the approval screen, in an app that offers it. That takes
  the request back, and a new one for the other account comes to your phone.
- A request on your phone keeps its account, whatever happens to the default.
- A default belongs to the address the login is stored for, and is used on an
  address you linked to it too. It is kept per computer and is not synced.
- A session that is signed in already stays as it is. The agent is told that
  this may be with another account.

**About TOTP.** An authenticator app makes its codes from a secret, the *seed*:
whoever has the seed can make every future code. It can be kept in two ways.

- **On your phones only.** This is how the iPhone app stores codes (see
  [Codes from an authenticator app](#codes-from-an-authenticator-app)). When a
  site asks for a code, your phone asks you, works out that one code and sends
  it. The computer never has the seed, not even after an approval. The price is
  a second approval in a sign-in, one for the password and one for the code.
- **Released to the computer.** `vault add --totp`, the Mac app and imports
  from a file store the seed this way. One approval covers password and code,
  and the computer has the seed in memory while it signs in. If something has
  taken over the computer at that moment, it can keep it.

If you want neither, keep the seed in your own authenticator app: the login
stops at the code prompt, and you type the code on your phone.

## Import from a password manager

There are two ways in. **From the iPhone app**, Apple Passwords, 1Password or
Bitwarden hands your logins straight to agent-auth: no file, and passkeys come
too. **On the computer**, `agent-auth vault import` and the Mac app read an
export file.

### On the iPhone, app to app

This uses Credential Exchange, the iOS 26 feature by which one password
manager passes logins to another. It carries passwords, authenticator seeds
and passkeys with their private keys, and needs an iPhone on iOS 26 or later.
Start in the app that has the logins:

| From | Steps |
|---|---|
| Apple Passwords | … button, Export Data to Another App, choose what to send, agent-auth |
| 1Password | your account (top left), Settings, Advanced, Start Export, agent-auth |
| Bitwarden | Settings, Vault, Export vault, Export vault to another app, agent-auth |

(The menus belong to those apps and can move. The same steps are in the app:
a computer's Accounts, *Import from a password manager…*.)

1. **Pick the logins.** None are ticked to start with, because importing one
   lets the agent ask to use it. The rest are forgotten when you leave.
2. **Check the addresses.** agent-auth saves a login for one exact address. Your
   password manager is looser and may hold `amazon.com` for a page at
   `www.amazon.com`. Put right here, the login works at once; otherwise the two
   addresses have to be linked on the phone before it can be used there. Tap an
   address to change it. It is never changed for you, and a passkey can
   only move within the site it was made for.
3. **Import with Face ID.** The phone encrypts each item to the approvers that
   site accepts, then sends it. The computer never holds the plain text.

Existing passwords and codes are kept unless you turn on *Replace*. An approver
that this phone has never scanned, directly or through one it has, is left out
and named: its key would be only the computer's word. Give it the logins
afterwards with `agent-auth devices --grant <device>`.

The Android app cannot receive these; use a file on the computer.

### Codes from an authenticator app

In the iPhone app: a computer's Accounts, *Import from an authenticator app…*.

| From | How |
|---|---|
| Google Authenticator | Menu, Transfer accounts, Export accounts. Scan the QR code from another screen, or on the same phone take a screenshot, choose *Copy and Delete*, and paste it. Long lists come as several codes; the app counts them |
| 2FAS, Aegis | Export a backup with a password and open the file. Delete it afterwards |
| Ente Auth, and other apps that show a QR code | One code at a time: show it there, scan or paste it here. Ente's encrypted file needs up to a gigabyte of memory to open, by design, which this app does not have |
| Microsoft Authenticator, Authy, Duo | They do not let codes out. Set up two-step sign-in again at the site and scan its QR code with your old app and here |
| A site's setup page | Scan its QR code |

Then say which login each code is for. The app suggests logins by the name in
the QR code but picks none itself, because that name is only what somebody
wrote there. It shows the current digits: they should match your old app.
Codes that count instead of using the time, and Steam's, are left out and named.

The phone encrypts each seed to itself and your other phones, never to a Mac or
the computer. **Keep the old app, or each site's recovery codes**: if this is
your only paired phone and you lose it, the codes here are gone.

Codes saved before this existed can be moved: *Codes saved earlier* on the same
screen. The computer's readable copy is deleted from its vault. A backup of
that vault still has it, encrypted to your approvers; to be rid of it for good,
set up two-step sign-in again at the site.

Update agent-auth on **every** linked computer before importing codes this way.
A computer with an older version refuses to sync a vault that holds them.

### On the computer, from an export file

Bring logins over from an export instead of typing them one by one:

```bash
agent-auth vault import ~/Downloads/passwords.csv                       # preview: sites only, imports nothing
agent-auth vault import ~/Downloads/passwords.csv --site github.com --site gitlab.com
agent-auth vault import ~/Downloads/passwords.csv --choose              # asked site by site
agent-auth vault import bitwarden.json --sites-from sites.txt           # one origin per line, # comments allowed
```

What it reads (detected from the content, not the file name):

| Source | How to export | Passwords | Authenticator seeds | Passkeys |
|---|---|---|---|---|
| Chrome, Edge, Brave, Opera | Password manager, Settings, Export passwords (CSV) | yes | no | **no**: not in the export |
| Firefox | about:logins, ..., Export logins (CSV) | yes | no | **no**: Firefox stores none |
| Apple Passwords / Safari / iCloud Keychain | Passwords app, File, Export All Passwords to File (CSV) | yes | yes (`OTPAuth` column) | **no**: Apple only hands passkeys to another app through Credential Exchange, never to a file |
| 1Password | File, Export, 1PUX (or CSV) | yes | yes | **no**: left out of 1PUX and CSV |
| Bitwarden | Tools, Export vault, `.json` (choose *Password protected*) or `.zip` | yes | yes | **yes**: `fido2Credentials`, with the private key |
| Bitwarden | Export vault, `.csv` | yes | yes | no |
| Any tool writing a FIDO Credential Exchange Format (CXF) JSON document | | yes | yes | **yes** |

The only file route for passkeys is Bitwarden's JSON or ZIP export. For passkeys
in Apple Passwords or 1Password, use the iPhone route above. Only P-256 (ES256)
passkeys are accepted, because that is what Chrome's virtual authenticator
can load; others are listed as not importable.

How it behaves, and why:

- **Nothing is imported until you name the sites.** A bare run is a preview
  that lists origins and what each has (password, seed, passkeys, already
  stored), never usernames or secrets. An export usually holds hundreds of
  sites; importing a site makes it available to the agent, so each one is
  your explicit choice. After selection you type `import` at the terminal to
  confirm, so a process without your terminal cannot import on its own.
- **Each item is stored exactly as `vault add` stores it:** its own key,
  sealed to the approvers that site's policy accepts. The account label is the
  username from the export (or `default`), and the phone shows it.
- **Linked computers get the imports on the next sync,** which runs at the end
  of the import. Run it on whichever linked computer has the file.
- **Existing entries are kept.** A password or seed already stored for the
  same site and username is skipped; `--replace` overwrites it. A passkey
  already stored (same credential id) is skipped, but its counter is raised if
  the export's is higher. `--kind password|totp|passkey` (repeatable) limits
  what is imported.
- **The file is not trusted to be tidy.** Identical duplicates merge. Two
  different passwords (or keys) for the same site and username are a conflict:
  neither is imported and the site is listed, so you can add the right one by
  hand. App logins (`android://`), browser-internal entries and non-HTTPS
  sites are skipped and listed with the reason.
- **Passkey counters are kept** as exported (CXF has none, so 0). See the
  caveat below.
- **Password-protected Bitwarden exports are opened in memory.** You are asked
  for the export password at a hidden prompt; PBKDF2 and Argon2id exports are
  supported. Prefer this: the file on disk stays encrypted. Exports locked to
  your Bitwarden account cannot be read by anything but Bitwarden.

Handling the export file, which holds every password in plain text:

- Export straight to a local folder, not iCloud Drive, Dropbox or a synced
  Downloads folder, and not into a directory Time Machine is about to copy.
- Nothing from the file is written anywhere but the vault: it is parsed in
  memory, and the output and audit log name origins only.
- In separate-user mode, run it as yourself as usual
  (`agent-auth vault import ~/Downloads/passwords.csv --choose`). It opens the
  file as you and hands the broker's account the open file, so that account
  never gets permission to read your folders. Prompts (`--choose`, the
  confirmation, an export password) are asked on the terminal, not stdin.
- Delete it as soon as the import is done: `rm -P file` on macOS (then empty
  the Trash) or `shred -u file` on Linux. On SSDs and copy-on-write file
  systems overwriting is not guaranteed, so the real protection is not letting
  the file reach a backup or cloud folder in the first place.

**From the Mac app.** Manage › Vault › *Import from a password manager*
does the same for the computer chosen at the top of Manage, which can be this
Mac or another paired computer:

1. Choose the export. The app sends it, sealed to that computer's broker, in a
   signed call that needs Touch ID. The broker parses it with the same code as
   the command line and answers with the site list only (no usernames, no
   secrets). For a password-protected Bitwarden export the app asks for its
   password, which travels sealed the same way.
2. Tick the sites to import (none are ticked to start with), then
   *Import with Touch ID*. The file is sent once more, because the broker
   keeps it no longer than one call.
3. The app offers to overwrite and delete the export. It warns that copies
   can remain in Downloads, iCloud Drive, Time Machine, local snapshots and the
   Trash, and that overwriting on an SSD is best effort.

Through a relay (a computer other than this Mac) the export must fit in one
relay message, about 190 KB; larger files are refused with a pointer to the
command line on that computer.

**Imported passkeys are copies of your own.** That differs from
`agent-auth passkey add`, which gives the agent a separate passkey:

- Revoking the agent means deleting your passkey from the site.
- The agent's copy counts signatures from the exported counter upward. Your
  own copy (in iCloud Keychain or Bitwarden, which typically report 0) does
  not move with it. A site that enforces counters may then see your own
  device's lower number as a cloned key. Most sites ignore counters for synced
  passkeys, but some do not. Where a site allows several passkeys, prefer
  `passkey add`.

## Give the agent its own passkey

Your own passkeys cannot be used remotely; that is the point of them. Most
sites let one account register several passkeys, so the agent gets its own:

```bash
agent-auth passkey add https://github.com/settings/security --label work
```

1. A window opens on that page in the `default` session's profile (choose
   another with `--session`). Sign in there first if needed.
2. Press the site's "add a passkey" button. For this one page, Chrome's
   built-in virtual authenticator answers instead of Touch ID or a security
   key.
3. The new private key is sealed to your approvers and stored in the vault.
   Using it later needs an approval like any other secret.

To revoke the agent, delete that passkey in the site's security settings. It
is a software key: whoever can decrypt the vault item can use it, which is the
same exposure as a stored password and needs the same approval.

### Enclave mode: the key stays on your phone or Mac (opt-in)

The default above keeps the agent's passkey in the vault, so the computer holds
it, briefly, during each approved sign-in. Enclave mode keeps it on one
approver instead:

```bash
agent-auth devices                                   # find the approver's name or id
agent-auth passkey add https://github.com/settings/security --label work --enclave "Gabriel's iPhone"
```

1. The window opens as before. Press the site's "add a passkey" button.
2. The approver asks you to approve **creating** a passkey for that site. On
   Approve (Face ID or Touch ID), it makes a new key pair inside its Secure
   Enclave and sends back only the public half. The vault records that public
   half and which approver holds the key; nothing secret is written on the
   computer.
3. At each sign-in the broker catches the page's passkey request, sends the
   site's challenge to that approver inside the approval request, and the
   approver checks the site, signs with the Enclave key after Face ID or Touch
   ID, and returns the signature only.

What you gain: the private key can never be copied, by the computer, by the
app, or by anyone holding the vault. A compromised computer can at most obtain
the individual sign-ins you approve; it cannot take the key away and use it
later.

What it costs, so you can choose:

- **The approver must be online for every sign-in.** No approver, no sign-in.
- **No standing approvals.** Each signature answers one challenge, so "approve
  for 1 hour" is not offered; every sign-in asks.
- **No backup, no transfer.** The key cannot leave that approver. Each approver
  enrols its own passkey; if you lose it, delete that passkey on the site and
  enrol again. `agent-auth devices --grant` does not move it.
- **Two prompts on the iPhone.** One Face ID for the passkey (the Enclave asks
  itself), one for signing the answer. On a Mac one Touch ID covers both.
- Sites must accept P-256 (ES256) passkeys, which nearly all do; the Enclave
  makes no other kind.

You can mix modes: an account can have a vault passkey and an enclave one. When
both exist, the enclave one is used. `agent-auth vault remove ... --kind passkey`
forgets either kind on the computer; delete an enclave key on the phone under
Settings, Agent passkeys, and on the site.

If a site's sign-in button is not recognised, add a `passkey_button` recipe
for it in [policy](CONFIGURATION.md#policytoml).

## What a login looks like

The agent calls `login(name, url, account?, reason)`. The broker opens the page
in the session's own profile, visibly, and loops up to six steps: detect the
challenge, check policy, get approval once, perform.

On the phone you see the site's origin, the account label, the methods it will
use, which computer asked, and the agent's reason, marked as unverified
because the agent wrote it. Approve needs a biometric. There is no Approve
button on the notification. For SMS or email codes, the request has a code
field; type the code the site sent you.

What the agent gets back:

| Status | Meaning |
|---|---|
| `signed_in` | Done. The agent continues with `browse` |
| `needs_human` | Something it cannot or may not automate: CAPTCHA, a federated hop to another origin, an unknown page, nothing stored. Finish in the open window, then the agent calls `complete_sign_in` |
| `needs_choice` | Several accounts for that site; the agent should ask which |
| `denied` | You said no |
| `no_answer` | Nobody answered on the phone or Mac in time. Nothing was refused; the agent should ask you whether to try again |
| `unavailable` | Nobody could be asked: no approver is paired, too many requests are already waiting, or the site is in its 10-minute cooldown after a Deny. The detail says which |
| `failed` | Origin mismatch, the vault could not be unlocked, or the login did not finish |

If the site allows timed grants and you chose "approve for a while", later
logins to that site and account go through without asking until it runs out.
`agent-auth grants` lists what is approved ahead of time;
`agent-auth grants --revoke` ends all of it now. Removing an approver ends the
grants it gave.

Limits that protect you from being worn down: requests expire after 2
minutes, at most 3 can be pending, and a Deny locks that site and account out
for 10 minutes.

## Set per-site policy

Policy is a file you edit, `~/.agent-auth/policy.toml`. No MCP tool can
change it. Common uses:

```toml
[site."https://mybank.example"]
methods = ["human"]        # never automate; always hand me the window

[site."https://github.com"]
approval = "grant"         # let me approve "for an hour" from the phone
max_grant_ttl = "1h"

[site."https://payroll.example"]
approvers = ["phone"]      # a Mac approver is never accepted here
```

Full reference, including the separate-device rule and `same_machine`:
[CONFIGURATION.md](CONFIGURATION.md#policytoml). An edit applies at once,
with no restart. A misspelt key is an error, not a silently ignored rule.

## Sync the vault between computers

Needs [Tailscale](https://tailscale.com) on each computer. Pair your phone
with each computer first; trust in the phone's key comes from scanning that
computer's QR code, not from another computer vouching for it.

```bash
agent-auth sync invite     # computer A: prints a one-time code, valid 10 minutes
agent-auth sync join       # computer B: paste the code at the prompt
agent-auth sync now        # any time
agent-auth sync peers      # list linked computers
agent-auth sync remove <node-id>
```

Sync also runs after each `vault add` or `remove` and every 5 minutes while
the listener runs. The listener binds only to the tailnet address (port
19877) and refuses addresses outside the tailnet. Only ciphertext moves.

Treat the invite code like a password until it is used. A linked computer can
add or delete vault entries (it cannot read them), so unlink any computer you
stop trusting.

## Add a second phone

The first phone (or Mac) you pair is an approver straight away. Every device
after that is only *recorded* by `agent-auth pair`. It becomes an approver
when a phone that already is one confirms it:

```bash
agent-auth pair                                     # scan with the new device (the iPhone app needs an https relay)
agent-auth devices                                  # the new one is listed as NOT AN APPROVER YET
agent-auth devices --grant <new-device-id>          # choose the confirming phone with --via <id>
```

Then open the app on the old phone and scan the code shown on the new device
(Settings, this device's code; on a Mac, under **This Mac**). One Face ID or
fingerprint does two things:

- The old phone signs for the new device as it scanned it: its keys, whether
  it is a phone or a Mac, and which computer it runs on. The computer keeps
  that signature and checks it each time. An entry added to `devices.json`
  without one is ignored.
- The old phone re-seals each saved login's key to the key it scanned, so the
  new device can unlock what was stored before it existed.

If what was scanned differs from what the computer recorded, nothing is
shared and nothing changes. No private key leaves either device, and the
computer never sees an item key.

Both apps must be current: a phone app from before this change shares the
keys but does not sign, and the command tells you to update it.

**Upgrading with more than one device already paired:** the earliest-paired
device stays an approver; the others are listed as not yet approvers until
you run `devices --grant` for each. If the earliest is a Mac, pair again
starting with a phone: only a phone can confirm another device.

## Remove or replace a phone

```bash
agent-auth devices --remove <device-id>
```

This stops that phone's approvals being accepted and ends any timed grants it
gave. It does not take back what
the phone could already unlock: if a phone is lost or stolen, change the
passwords and reset the TOTP seeds of the accounts in the vault.

If you lose your only phone, the vault cannot be read by anyone, including
you. Pair a new phone, `vault remove` the old entries and add them again.

## Attaching a browser you started

By default each session runs in its own profile under
`~/.agent-auth/profiles/<name>`, launched by the daemon. To have the agent
drive a browser you started yourself:

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --remote-debugging-port=9222 --user-data-dir="$HOME/.agent-auth/attached-chrome"
AGENT_AUTH_CDP=http://127.0.0.1:9222 agent-auth serve
```

- Use a `--user-data-dir` that is not your normal profile. Current Chrome
  refuses remote debugging on its default profile, and pointing automation at
  your real profile is what upstream did and this project removed.
- In this mode **every named session shares that one browser and its
  cookies**, and `revoke` does not delete anything. Session separation only
  exists in the default mode.
- While remote debugging is on, any local process that can reach port 9222
  can control that browser. Close it when you are done.

To choose the browser for the default mode instead:
`AGENT_AUTH_CHANNEL=chrome|msedge|chromium`.

## The audit log

```bash
agent-auth audit            # last 20 entries
agent-auth audit -n 100
agent-auth audit --verify   # check the hash chain
```

Every approval, denial, login outcome and vault change is appended to
`~/.agent-auth/audit.jsonl`, without secrets. Each entry includes the hash of
the one before, so editing or removing an entry in the middle is detected.
Truncating the end is detected only against a count you noted earlier, and
anything that can rewrite the whole file as you can rewrite the chain; treat
it as a record, not as tamper-proof.

## Troubleshooting

| Symptom | Check |
|---|---|
| Tool calls fail with "daemon down" or connection errors | `agent-auth status`; the log is `~/.agent-auth/daemon.log` |
| `missing or wrong daemon token` | The caller is not running as your OS user, or is using a different `AGENT_AUTH_HOME` than the daemon |
| Phone gets nothing | Relay restarted? Then pair again. No EAS project id? Open the app by hand |
| `login` returns `needs_human` on a normal login page | Detection did not recognise it. Finish by hand; open an issue with the site's origin |
| `failed: origin mismatch` | The page redirected somewhere other than the stored origin. This is the protection working; check the URL you stored |
| Sync says Tailscale is not installed or not up | `tailscale ip -4` must print an address. Log: `~/.agent-auth/sync.log` |
| First start is slow | It may be installing uv, Python packages or Chromium. Later starts are fast |

Start over completely: stop the daemon and delete `~/.agent-auth`. That
deletes the vault, pairings, sessions and policy.

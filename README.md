# agent-auth

A login broker for AI agents. When an agent hits a login wall, agent-auth asks
your phone, you see which site and which account, you approve with Face ID,
and the broker types the password, the authenticator code or presents a
passkey. **The agent gets a signed-in browser session. It never sees the
secret.**

It runs as a local MCP server, so it works with Claude Code, Cursor and any
other MCP client.

> **Status: early, pre-release.** The broker, the encrypted vault, the approval
> protocol and the password, TOTP and passkey paths are implemented and tested.
> The iOS approval app is in internal TestFlight testing and is not publicly
> available yet; to use phone approvals today you build the app yourself. The
> Mac approver app (`apps/mac`) builds and passes its Secure Enclave self-test
> on a real Mac, but pairing and approving with it have not been tried yet. There is no installer. Read
> [Security model](#security-model-in-one-screen) before you store anything
> you care about. The full status table is in
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#what-is-real-and-what-is-a-stub).

## How it works

```
 agent ──MCP──► broker daemon (your computer, 127.0.0.1) ──signed request──► relay ──push──► phone app
                    │  holds only ciphertext                                              │
                    │  ◄──────────── signed decision + vault keys, sealed to a one-time key ─┘
                    ▼
               the session's own browser profile  →  types the secret into the exact origin
```

1. The agent calls `login("work", "https://github.com/login", reason="open the PR")`.
2. The broker opens that page in the session's own browser profile. If the
   session is still signed in, that is the end of it.
3. Otherwise the broker detects what the page wants (password, code, passkey,
   CAPTCHA), checks your per-site policy, and sends a **signed** approval
   request to your phone.
4. You read the site and account on the phone and approve with a biometric.
   The phone signs the decision and releases the keys for exactly that
   login's secrets.
5. The broker decrypts them, types them into the page (only if the page is
   the exact origin they belong to), and the agent carries on with `browse`.

The secrets themselves are encrypted under keys that only your phone holds,
so the computer cannot read its own vault without an approval. Design and
rationale: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Install

Needs [Node](https://nodejs.org) 18+ (for `npx`). The first run installs
[uv](https://docs.astral.sh/uv/) (a Python runner) if it is missing, then
fetches agent-auth and a Python runtime. Sessions use Chrome or Edge if
installed; otherwise Playwright's Chromium is downloaded.

**Claude Code**

```bash
claude mcp add agent-auth -- npx -y github:TOOPRICEYY/agent-auth
```

**Cursor** (`~/.cursor/mcp.json`) or any client with an `mcpServers` file:

```json
{
  "mcpServers": {
    "agent-auth": { "command": "npx", "args": ["-y", "github:TOOPRICEYY/agent-auth"] }
  }
}
```

**Already have uv?** Skip Node:

```json
{
  "mcpServers": {
    "agent-auth": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/TOOPRICEYY/agent-auth", "agent-auth"]
    }
  }
}
```

> **Pin what you run.** Both commands above fetch the latest default branch
> every time a fresh cache is built, so whoever can push to this repository
> decides what your broker runs. For anything beyond a trial, pin a commit you
> have reviewed: `git+https://github.com/TOOPRICEYY/agent-auth@<commit-sha>`
> with `uvx`. The `npx` shim cannot be pinned yet. It also installs uv with
> `curl … | sh` from astral.sh if uv is missing; install uv yourself first if
> you would rather not.

For development, install from a clone instead; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Use it

### Without a phone: sessions you sign in to yourself

This works straight after install, with nothing stored and nothing paired.
Ask the agent:

> Use agent-auth. Sign in to https://example.com/login as session `demo`, then tell me what you see.

1. A browser window opens on the session's own, empty profile.
2. You sign in there yourself. Never paste a password into the chat.
3. Tell the agent you are done; it calls `complete_sign_in`, then `browse`.

The session stays signed in between runs, so next time the agent goes
straight to `browse`. The agent never opens the browser profile you use day to
day (see [Your browser is never touched](#your-browser-is-never-touched)).

### With a phone: brokered logins

The setup steps use the `agent-auth` command line, which the MCP install does
not put on your `PATH`. Install it once (it shares `~/.agent-auth` with the
MCP server), or prefix each command with `npx -y github:TOOPRICEYY/agent-auth`:

```bash
uv tool install --with 'agent-auth-relay @ git+https://github.com/TOOPRICEYY/agent-auth#subdirectory=services/relay' 'agent-auth[qr] @ git+https://github.com/TOOPRICEYY/agent-auth'
```

1. **Install the relay**, the mailbox your phone and computer meet at. It
   runs on this computer, starts again at login, and is reachable only from
   your own devices through [Tailscale](https://tailscale.com), which must be
   installed here and on the phone:

   ```bash
   agent-auth relay install
   ```

   It listens on loopback only; `tailscale serve` puts HTTPS in front of it
   on this machine's tailnet name. Phones need HTTPS: iOS and Android refuse
   plain http from an app. If it says HTTPS certificates are not enabled,
   switch them on in the Tailscale admin console (DNS page) and run it again.
   A relay hosted elsewhere works too:
   [docs/GUIDE.md](docs/GUIDE.md#run-a-relay).

2. **Install the approval app** on your phone. There is no public build yet;
   build it from [apps/mobile](apps/mobile/README.md).

3. **Pair** the phone with this computer. A QR code appears; scan it in the
   app.

   ```bash
   agent-auth pair
   ```

4. **Store a login.** Secrets are typed at a hidden prompt, never passed as
   arguments, and are sealed to the phone you just paired.

   ```bash
   agent-auth vault add https://github.com/login --label work --totp
   ```

   Already have them in a password manager? `agent-auth vault import <export>`
   previews a Chrome, Firefox, Apple Passwords, 1Password or Bitwarden export
   and imports only the sites you name; Bitwarden JSON also brings passkeys.
   On an iPhone, those apps can hand logins and passkeys straight to agent-auth.
   See [Import from a password manager](docs/GUIDE.md#import-from-a-password-manager).

5. Ask the agent to `login`. Your phone rings. (The daemon notices the
   pairing by itself; no restart.)

Passkeys (including enclave mode, where the key never leaves your phone or Mac), policy, syncing the vault between computers and adding a second
phone are covered in **[docs/GUIDE.md](docs/GUIDE.md)**.

## MCP tools

| Tool | What it does |
|---|---|
| `login(name, url, account?, reason)` | Sign in with stored credentials after phone approval. Returns `signed_in`, `needs_human`, `needs_choice`, `denied`, `no_answer`, `unavailable` or `failed`. With nothing stored, it reuses a live session or hands the window to you. |
| `list_accounts(url?)` | Stored logins: site, label, methods, and which is the site's default. Never secrets. |
| `set_default_account(url, account)` | Change which login the site uses when none is named. You see that the agent changed it. |
| `sign_in(name, url)` | Open a visible window for you to sign in by hand. |
| `complete_sign_in(name)` | Save the session after you signed in. |
| `browse(name, url?)` | Load a page in the session and return its text. |
| `list_sessions()` | Named sessions and whether a window is open. |
| `revoke(name)` | Delete a session and its browser profile. |

For an agent that needs a whole browser, `agent-auth chrome guard` is a second
MCP server: a Chrome of the agent's own, which it cannot see into while a
login is filled. See
[docs/CHROME_EXTENSION.md](docs/CHROME_EXTENSION.md#a-chrome-of-the-agents-own-with-a-guard).

No tool reads or writes a secret, pairs a device or changes policy. The
one setting an agent can change is a site's default account. The rest are CLI
commands you run yourself (`agent-auth --help`).

## Your browser is never touched

Each named session gets its own browser profile under
`~/.agent-auth/profiles/<name>`. agent-auth never launches a browser on a
profile it did not create.

Upstream [agent-login](https://github.com/omdivyatej/agent-login) reused your
real Chrome profile so you were "already logged in". That was removed: under
automation Chrome uses a mock keychain, so the run made the profile's cookies
unreadable (reproduced on macOS: signed out of everything); Chrome 136+
refuses automation of its default profile anyway; and it handed the agent
every login you have without asking.

If you want the agent to drive a browser you started, run it with remote
debugging and a profile directory that is **not** your normal one, and point
the daemon at it with `AGENT_AUTH_CDP`. In that mode every session shares that
one browser. See [docs/GUIDE.md](docs/GUIDE.md#attaching-a-browser-you-started).

## Security model in one screen

What agent-auth guarantees, and what it does not. The full analysis, with
attack paths, is in **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)**.

**It does:**

- Keep secrets out of the agent's context, transcripts and logs. No MCP tool
  returns one.
- Make reading the vault require your phone. `vault.json` holds ciphertext;
  every item key is sealed to the phone's public key. A copy of the file, or
  of your whole home directory, reads nothing.
- Pin every secret to one exact origin (`https://github.com`, not
  `github.com.evil.example`, not `http://github.com`), checked again at the
  moment of typing.
- Bind each approval to the exact request you read, by hash, with a device
  signature the relay cannot forge. Requests expire after 10 minutes (you can
  change that) and leave the phone when the agent stops waiting; at most 3
  can be pending, and a Deny blocks that site and account for 10 minutes.
- Count a device as an approver only if it was the first one paired or an
  existing phone signed for it after scanning its code. Adding a key to
  `devices.json` by hand adds nothing.

**It does not:**

- **Contain an agent that has a shell as your OS user.** That is the default
  for Claude Code. Such an agent cannot silently read the vault, but it can
  take sessions that are already signed in, read the daemon's token and
  signing key, and modify the broker's code or `policy.toml`. A tampered
  broker can then keep a secret **the next time you approve its use**. Your
  defence at this level is to approve only logins you were expecting, for
  work you asked for. Real containment is **separate-user mode**: the
  daemon, vault and keys under their own OS account, installed with
  `sudo scripts/install-separate-user.sh`. `agent-auth doctor` says which
  level you have. See [docs/SEPARATE_USER.md](docs/SEPARATE_USER.md).
- Limit what the agent does after it is signed in. Approval covers the login,
  not the actions.
- Protect you from prompt injection. `browse` returns page text to the agent;
  a hostile page can try to steer it.
- Hide which sites you sign in to from the relay operator. Host the relay
  yourself.

## Limits

- Sites that bind sessions to a device, IP or browser fingerprint (Google,
  banks) may refuse automation or the stored session.
- Challenge detection is heuristic. Unusual login pages fall back to
  `needs_human`; federated logins (a hop to Google or Okta) are always handed
  to you for now.
- CAPTCHAs and the site's own push prompts (Duo, Microsoft) are handed to you.
- SMS and email codes are typed into the phone app by you; nothing reads them
  automatically yet.
- Tested on macOS and Linux. Windows is untested.

## Documentation

| Document | For |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | Setting up and running it: relay, pairing, vault, passkeys, policy, sync, second phone, troubleshooting |
| [docs/CLIENT.md](docs/CLIENT.md) | Using agent-auth from your own Python program or agent, without MCP |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | `policy.toml`, environment variables, files under `~/.agent-auth` |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Who is trusted with what, attack paths, what each isolation level buys |
| [docs/SEPARATE_USER.md](docs/SEPARATE_USER.md) | Running the broker as its own OS account, so an agent with a shell cannot tamper with it |
| [docs/UPDATES.md](docs/UPDATES.md) | Updating a computer from your phone, one signed approval per version: what it protects against, setup, limits |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design choices and why, and the real-versus-stub table |
| [docs/CHROME_EXTENSION.md](docs/CHROME_EXTENSION.md) | Filling a stored login into your own Chrome, approved on your phone, whether you click, the agent asks, or an agent with only a browser presses a button on agent-auth's own page: setup, design, limits |
| [docs/MAC_APPROVER.md](docs/MAC_APPROVER.md) | Design spec for the Mac approver app; the code is in [apps/mac](apps/mac/README.md); pairing and approval not yet tried on a device |
| [protocol/README.md](protocol/README.md) | The signed wire messages and test vectors |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Developing, testing, and the rules for security-sensitive changes |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |

## Repository layout

```
src/agent_auth/      broker daemon, MCP server and CLI (Python)
  auth/              one module per login method
  approvals/         signed request / decision protocol, devices, key transfer
  vault/ policy/ audit/ sync/
  chrome_extension/  companion extension for your own Chrome (JavaScript)
services/relay/      mailbox + push doorbell between broker and phone (Python)
apps/mobile/         approval app (Expo / React Native)
apps/mac/            Mac menu-bar approver (Swift, Secure Enclave)
protocol/            JSON Schemas and cross-language test vectors
docs/                guide, configuration, threat model, architecture
```

## Credits and license

Built on [omdivyatej/agent-login](https://github.com/omdivyatej/agent-login)
(MIT): the daemon-plus-thin-MCP shape and the human hand-off. Ideas from other
projects are credited in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#prior-art-and-what-was-taken-from-each).

MIT. See [LICENSE](LICENSE).

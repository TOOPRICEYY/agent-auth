# agent-auth

A login broker for AI agents. The agent asks to sign in to a site; your phone
shows where and as whom; you approve; the broker types the password, the
authenticator code or presents a passkey. **The agent gets the signed-in
session and never the secret.**

Built on [omdivyatej/agent-login](https://github.com/omdivyatej/agent-login)
(MIT), which contributes the base idea: reuse the browser you are already
logged into, so most logins never happen at all. agent-auth adds what to do
when one does.

> **Status: early.** The approval protocol, pairing, relay, the encrypted
> vault, and the password, TOTP and passkey paths are implemented and tested.
> The phone app has not been run on a device yet. See the status table in
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), which also explains every
> design choice.

## Layout

```
src/agent_auth/        broker daemon + MCP server (Python)
  auth/                one module per method: password, totp, otp, passkey, push_2fa, human
  approvals/           signed request / decision protocol, grants, channels
  vault/  policy/  audit/
services/relay/        mailbox + push trigger between broker and phone (Python)
apps/mobile/           approval app (Expo / React Native)
protocol/              JSON Schemas and cross-language test vectors
docs/ARCHITECTURE.md   the why
```

## Develop

```bash
uv venv && uv pip install -e '.[dev,qr]' -e services/relay
python -m pytest                      # browser tests need Chromium: python -m playwright install chromium

cd apps/mobile && npm install
npm run typecheck && npm test
```

## Pair a phone

```bash
RELAY_PUSH=none agent-auth-relay                 # somewhere the phone can reach; see services/relay
agent-auth pair --relay http://<relay-host>:8787   # shows a QR code
```

Scan it in the app. `agent-auth devices` lists paired phones, `agent-auth audit
--verify` checks the log has not been altered. `agent-auth grants` shows what is
approved ahead of time, and `agent-auth grants --revoke` ends it now.

## Store a login

```bash
agent-auth vault add https://github.com/login --totp   # asks for the password and authenticator seed at a hidden prompt
agent-auth vault list
agent-auth vault remove https://github.com
```

To give the agent its own passkey for a site (most sites allow several per
account), sign in there yourself and let agent-auth capture one more:

```bash
agent-auth passkey add https://github.com/settings/security
```

Press the site's "add a passkey" button in the window that opens. Delete that
passkey on the site whenever you want to revoke the agent.

Secrets are only accepted from the keyboard, never as arguments. Each one is
encrypted under a key that only your paired phone can unlock, so pair first.
The computer cannot read the vault on its own; see "The vault" in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Sync the vault between your computers

Both machines need Tailscale. Pair your phone with each one, then:

```bash
agent-auth sync invite      # on one machine: prints a one-time code
agent-auth sync join        # on the other: paste the code at the prompt
agent-auth sync now         # any time; it also runs after changes and every 5 minutes
```

Only ciphertext moves, only over the tailnet, and only between machines you
linked.

## Add a second phone

```bash
agent-auth pair --relay http://<relay-host>:8787    # scan with the new phone
agent-auth devices                                  # note the new phone's id
agent-auth devices --grant <new-phone-id>           # then follow the prompt on the old phone
```

The old phone scans a code on the new phone's screen and re-locks the vault
keys for it. No private key leaves either phone.

MCP tools: `login`, `list_accounts`, and from upstream `sign_in`,
`complete_sign_in`, `browse`, `list_sessions`, `revoke`.

---

## The agent gets a browser profile of its own

The agent's browser never opens the profile you browse with. Each named
session has its own profile under `~/.agent-auth/profiles/`. You sign in there
once (or the broker does it for you, with your approval), and the session
stays signed in between runs.

Upstream opened your real Chrome profile instead, so that you were "already
logged in". That is removed, because live testing showed it is harmful:

- **It could sign you out of everything.** Automation starts Chrome with a
  mock keychain. Chrome then cannot read the cookies your own Chrome encrypted
  with the real keychain, and your own Chrome cannot read what the agent's run
  wrote. Reproduced on macOS with Chrome 158: after one agent session the
  profile had no readable cookies left.
- **Current Chrome refuses it anyway.** Chrome 136 and later will not be
  automated on their default profile directory.
- **It gave the agent every login you have, with no approval**, which is the
  opposite of what this project is for.

## Install

> **Until the open pull requests are merged, the default branch of this
> repository is still upstream's code**, without the approval, vault or
> hardening work, and with the browser mode described above as harmful. The
> commands below install the default branch. To run the work in progress, add
> `#<branch>` to the repository in each command, for example
> `github:TOOPRICEYY/agent-auth#fix/live-chrome`.

Needs [Node](https://nodejs.org) (for `npx`). Nothing else — the first run installs its Python runtime by itself.

### Cursor

Add to `~/.cursor/mcp.json` (merge with your existing servers):

```json
{
  "mcpServers": {
    "agent-auth": {
      "command": "npx",
      "args": ["-y", "github:TOOPRICEYY/agent-auth"]
    }
  }
}
```

Reload MCP / restart Cursor. You should see `sign_in`, `complete_sign_in`, `browse`.

### Claude Code

```bash
claude mcp add agent-auth -- npx -y github:TOOPRICEYY/agent-auth
```

First launch takes a minute: it installs `uv` (a Python runner) if you don't have it, then fetches the server. After that it's instant.

## Try it

Ask the agent:

> Use agent-auth. Sign into https://example.com/login as session `demo`, then tell me what you see.

1. A browser window opens on that session's own profile. It starts empty.
2. Sign in there if you are doing it by hand. Do not paste the password in chat.
3. Tell the agent you are signed in.
4. It calls `complete_sign_in`, then `browse`.

To let the agent use a browser you run yourself, start it with remote
debugging and a profile directory that is not its default, then point the
daemon at it:

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --remote-debugging-port=9222 --user-data-dir="$HOME/.agent-auth/attached-chrome"
AGENT_AUTH_CDP=http://127.0.0.1:9222 agent-auth daemon
```

Pick the browser used for session profiles with
`AGENT_AUTH_CHANNEL=chrome|msedge|chromium`.

## How it is shaped

- **Daemon** on `127.0.0.1:19876` owns Playwright and named profiles.
- **MCP stdio** is a thin client. If the daemon is down, it starts one.

`mcp` is the default command. Sessions run in Chrome or Edge if installed; Playwright's Chromium is downloaded only if neither is. Sessions live in `~/.agent-auth/`. Delete a site with `revoke`, or rm that folder.

## Already have uv?

Skip Node and run the Python entry point directly:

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

CLI checks:

```bash
npx -y github:TOOPRICEYY/agent-auth status
npx -y github:TOOPRICEYY/agent-auth serve
```

## Limits

This is session-sharing with your consent. Sites that bind logins to device/IP (Google, banks, some shops) may reject the headless replay. Device-bound cookies cannot be copied off the machine by design.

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
--verify` checks the log has not been altered.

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

The rest of this file is upstream's documentation of session reuse, which still
applies.

## Why this is different: it reuses the browser you're already logged into

Most agent browser tools spin up a **blank Playwright profile**. Blank means no cookies, so every run dumps you back on a login screen — you re-authenticate, re-do 2FA, re-solve the bot check, every single time. The session dies with the process.

agent-auth does the opposite. It finds the Chromium-based browsers you actually have (Chrome, Brave, Arc, Edge, Vivaldi, Opera, …), picks the one with the **freshest cookies** — i.e. the browser you were just using — and opens *that real profile*. So:

- **You're usually already logged in.** The sites you have open in your normal browser are open for the agent too. No fresh sign-in.
- **No credentials anywhere near the model.** The password lives in your browser's keychain, not in the chat or the logs.
- **Sessions persist.** Close the chat, come back tomorrow — the profile (and its logins) are still there.

"Freshest cookies" is the whole trick: instead of guessing which browser or making you configure a profile path, it reads the last-modified time on each browser's cookie store and uses the one you're living in. Override any time with `AGENT_AUTH_BROWSER=chrome|brave|arc|msedge`.

## Install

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

1. **Quit the browser if it is already running** (one process per profile).
2. We pick the Chromium-based browser you actually use (freshest cookies: Chrome, Brave, Arc, Edge, Vivaldi, Opera, …) and open **that** profile — you should already be logged in.
3. Only sign in if that site still asks. Do not paste the password in chat.
4. Tell the agent you are signed in.
5. It calls `complete_sign_in`, then `browse`. Leave that window alone while the agent works.

Safari (and Firefox) are not in this path — Playwright cannot reuse Safari's profile. If Safari is your only browser, install Chrome/Brave/Edge or set `AGENT_AUTH_ISOLATED=1` (empty profile, you log in once).

Force a browser with `AGENT_AUTH_BROWSER=chrome|brave|arc|msedge|…`. Isolated empty profiles: `AGENT_AUTH_ISOLATED=1`. Attach to a browser started with remote debugging: `AGENT_AUTH_CDP=http://127.0.0.1:9222`.

## How it is shaped

- **Daemon** on `127.0.0.1:19876` owns Playwright and named profiles.
- **MCP stdio** is a thin client. If the daemon is down, it starts one.

`mcp` is the default command. We open whatever Chromium browser you already live in; we only download Playwright Chromium if none is installed. Sessions live in `~/.agent-auth/`. Delete a site with `revoke`, or rm that folder.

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

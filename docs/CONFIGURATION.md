# Configuration reference

- [policy.toml](#policytoml)
- [Environment variables](#environment-variables)
- [Files under ~/.agent-auth](#files-under-agent-auth)

## policy.toml

`~/.agent-auth/policy.toml` holds your standing rules per site. You write it;
no MCP tool can read or change it. The daemon reads it once, so restart the
daemon after editing (see the [guide](GUIDE.md#restarting-the-daemon)). If the
file is missing, the defaults below apply.

An unknown key or table (`aprovers`, `[sites."…"]`) is an error, so a typo
cannot leave a site silently on the looser default.

```toml
[default]
approval = "always"
max_grant_ttl = "1h"
methods = ["session", "password", "totp", "otp", "passkey", "push_2fa", "human"]

[site."https://github.com"]
approval = "grant"
max_grant_ttl = "8h"

[site."https://mybank.example"]
methods = ["human"]

[site."https://payroll.example"]
approvers = ["phone"]

[site."https://staging.example"]
same_machine = true

[site."https://webauthn.io"]
passkey_button = "Authenticate"
```

Site keys are URLs and are reduced to their origin, so
`[site."https://github.com/login"]` applies to `https://github.com`. A
`[site]` table inherits anything it does not set from `[default]`.

| Key | Values | Default | Meaning |
|---|---|---|---|
| `approval` | `"always"`, `"grant"`, `"never"` | `"always"` | `always`: every login is approved on the phone, and an approval covers that one login. `grant`: the phone also offers "approve for a while", up to `max_grant_ttl`. `never`: no approval is requested. Stored secrets can only be unlocked through an approval, so on such a site password, TOTP and passkey logins cannot proceed; only session reuse and the human hand-off work |
| `max_grant_ttl` | `"90s"`, `"15m"`, `"8h"`, or seconds | `"1h"` | Longest timed grant offered when `approval = "grant"`. Capped at 8 hours whatever you write |
| `methods` | list from `session`, `password`, `totp`, `otp`, `passkey`, `push_2fa`, `human` | all | Methods allowed on this site. `["human"]` means never automate: the window is always handed to you |
| `approvers` | non-empty list from `"phone"`, `"mac"` | both | Which kinds of approver are accepted. Vault keys for this site are not sealed to the other kinds at all |
| `same_machine` | `true`, `false` | `false` | Whether an approver running on the same computer as the agent is accepted. See below |
| `passkey_button` | text, up to 80 characters | none | The label of the button that starts a passkey sign-in, for sites the built-in patterns do not recognise |
| `login_url` | an `https://` address on that site | none | The page the broker signs in on. Set, the broker goes there itself and the address the agent gave is not used for signing in. Per site only, never under `[default]`. See below |
| `fill_in_browser` | `true`, `false` | `true` | Whether this site's login may be used in your own Chrome, each time after an approval. `false` turns off the fill, the hand-over and the passkey there. See below |
| `manual_fill` | `true`, `false` | `true` | Where `fill_in_browser` is on: whether a fill may be started from the extension's own menu. See below |

**Timed grants.** While a grant is live, the released vault keys stay in the
daemon's memory, and any login to that site and account by any agent session
goes through without asking. That is what a grant means, and why the default
is `always`. A grant ends when it expires, when the daemon stops, when the
approver that gave it is removed or no longer accepted for the site, or when
you run `agent-auth grants --revoke`. `agent-auth grants` lists the live ones.

**The separate-device rule.** Approval is worth something because it happens
on a device the agent's computer cannot reach into. So by default an approver
on the same computer as the agent (today, only the Mac approver app in
`apps/mac` can be) is refused, and the site's vault keys are not sealed to it.
`same_machine = true` relaxes that for one site, or for all under `[default]`.
"Same computer" is recognised by a hashed OS machine id that the approver
declares when pairing. It is a declaration, not proof; the stronger guarantee
is that the keys are never sealed to it. Details:
[ARCHITECTURE.md](ARCHITECTURE.md#approvers-phones-macs-and-the-separate-device-rule).

**Filling into your own Chrome.** The companion extension may ask to fill a
site's stored login into your own browser, after an approval on your phone.
That is on for every site unless you set `fill_in_browser = false`, for a site
or under `[default]`.
Only a password, an authenticator code or a typed code can be filled, and only
the methods the site's `methods` allow. Where it is on, the agent may also ask
for a fill of the tab in front (you approve each on the phone, which says the
agent asked); `agent_fill = false` keeps a site to fills you start yourself.
The agent may also ask for your Chrome to be signed in by session hand-over,
where no password enters that browser; `agent_session = false` turns that off.
See [CHROME_EXTENSION.md](CHROME_EXTENSION.md).

**Which page a password is typed into.** An approval names a site and an
account. The address comes from the agent. On most sites that is harmless: the
only password box is the login form. On a site that also serves other people's
pages (a forum, a code host, a site builder) one of those pages could carry a
password box of its own. `login_url` takes the choice away from the agent for
that site. Without it, the broker opens the address the agent gave, and when
that is not the site's front page the request on your phone starts with the
path in square brackets, for example `[page /~someone/form]`.

**Fills from the extension's menu.** A fill started from the menu is shown on
the phone as "Started from the extension menu in Chrome". The broker cannot
tell a person's click from a program driving that Chrome. On a computer the
agent drives unattended, set `manual_fill = false` (for a site or under
`[default]`): then the only fills that reach the phone are ones the agent
asked for, labelled as the agent's.

**Edits take effect at once.** The daemon re-reads this file when it changes.
If the new file has a mistake, the daemon refuses the agent's calls and says
what is wrong until the file is fixed; it does not carry on with the old rules.

**How often the phone can ring.** Whatever the policy, the broker sends at
most 8 requests to your approvers in any ten minutes and 30 in any hour,
counting logins, fills, hand-overs and hand-offs together, and a request
nobody answered makes that site wait 30 seconds. Change that wait, from 0 to 600
seconds, from the approver app or here:

```toml
[prompts]
unanswered_wait_s = 30
answer_within_s = 600
```

`answer_within_s` is how long a request waits for your answer before it
expires: 10 minutes, or anything from 60 to 1800 seconds. It counts for every
sign-in, fill and hand-off from the next request on, not for pairing a device
or a key transfer. A request goes away sooner if the agent, or the Chrome it
is for, stops waiting. An agent whose client gives up on a tool after a minute
is told "waiting" before that and calls again; you are not asked twice.

The two limits and the wait after a Deny are fixed. The count is kept in
`prompts.json` and survives a restart.

**What policy cannot protect against.** An agent with a shell as your OS user
can edit this file. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Environment variables

Broker (the `agent-auth` command, the MCP server and the daemon):

| Variable | Default | Meaning |
|---|---|---|
| `AGENT_AUTH_HOME` | `~/.agent-auth` | Where all state lives. Ignored by the broker's own account in separate-user mode, which always uses its own home |
| `AGENT_AUTH_PORT` | `19876` | Daemon port on `127.0.0.1` |
| `AGENT_AUTH_CHANNEL` | try `chrome`, then `msedge`, then bundled Chromium | Browser for session profiles: `chrome`, `msedge`, `chromium` (Playwright's own). In separate-user mode an installed browser is used only if root alone can change it |
| `AGENT_AUTH_BROWSER` | unset | For `agent-auth mcp`: the name of the linked Chrome this agent drives, where several are linked. See [CHROME_EXTENSION.md](CHROME_EXTENSION.md#more-than-one-chrome) |
| `AGENT_AUTH_CDP` | unset | Attach to a browser you started with `--remote-debugging-port`, e.g. `http://127.0.0.1:9222`. All sessions then share that browser. See the [guide](GUIDE.md#attaching-a-browser-you-started) |
| `AGENT_AUTH_SYNC_BIND` | the machine's Tailscale IPv4 address | Address for the sync listener. Must be a tailnet or loopback address; anything else is refused |

The MCP server passes its environment to the daemon it starts, so set these in
your MCP client's server entry (`"env": {...}`) or in the shell that runs
`agent-auth serve`.

Relay: see [services/relay/README.md](../services/relay/README.md)
(`RELAY_HOST`, `RELAY_PORT`, `RELAY_ADMIN_TOKEN`, `RELAY_PUSH`, `APNS_*`, `NTFY_URL`).

## Files under ~/.agent-auth

The directory is created with mode `0700`; secret-bearing files are `0600`.
That keeps out other OS users. It does not keep out programs running as you.

| File | Contents | Sensitive? |
|---|---|---|
| `vault.json` | Encrypted secrets, labels and origins; item keys sealed to your approvers | Ciphertext. Reveals which sites and labels you stored |
| `policy.toml` | Your per-site rules | Integrity matters: editing it changes what is allowed |
| `devices.json` | Paired approvers and their public keys | Integrity matters: adding a key here adds an approver |
| `broker.json`, `broker_key.pem` | Broker id and the key that signs approval requests (plaintext PEM for now) | Yes. See the threat model |
| `relay.json` | Relay URL, mailbox id, broker token | Yes: lets the holder post requests to your phone |
| `daemon.token` | Bearer token for the local daemon API | Yes: lets the holder drive your sessions |
| `browser.token` | Bearer token for the calls the Chrome extension makes (collecting an approved fill or session). The agent's token does not open them | Yes |
| `links.json` | Addresses you linked on your phone, where a login of another address may be used too | Integrity matters: adding a row widens where a login may go |
| `prompts.json` | When the approvers were last asked, for the limit on how often the phone can ring | No |
| `page-prompts.json` | The same for requests from the sign-in page, which has a lower limit of its own | No |
| `profiles/<name>/` | Each session's browser profile, cookies included | Yes: signed-in sessions |
| `meta.json` | Session names, last URL, timestamps | Low |
| `audit.jsonl` | Hash-chained event log, no secrets | Reveals activity |
| `sync.json`, `sync_key.pem`, `peers.json`, `sync_invite.json` | This machine's sync identity and key, linked computers, a pending invite | Yes: integrity of the synced vault |
| `chrome.json`, `chrome-native-host` | Which extension ID may connect, and the launcher Chrome starts for it (written by `agent-auth chrome install`) | Integrity matters: see [CHROME_EXTENSION.md](CHROME_EXTENSION.md#what-it-does-not-protect-against) |
| `admin_sessions.json` | Open read sessions of approver apps (public keys), so a restart does not cost a Face ID | Integrity: writing it lets someone read what the apps show |
| `daemon.log`, `daemon.log.1`, `sync.log` | Logs | Low |

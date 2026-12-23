# End-to-end sandbox

One throwaway Linux machine (a container) on which every part of agent-auth
runs for real, played by the same accounts and processes as on a real
install, with stand-ins only where the real thing is Apple hardware.

```
sandbox/run.sh                 # build the image from this checkout, run every scenario
sandbox/run.sh -x             # stop at the first failure
```

Results land in `sandbox/out/`: `report.md` (what passed, what failed and
why, measurements), `junit.xml`, and the logs of every service (daemon,
relay, phones, Chromium, the agent's MCP server, the installer, `doctor`).
CI runs it on every pull request (`.github/workflows/ci.yml`, job `sandbox`).

## What runs, and as whom

| Part | In the sandbox | Real or stand-in |
|---|---|---|
| Installer | `scripts/install-separate-user.sh --user aa-agent --relay-url https://relay.sandbox.test:8443 --relay-push ntfy`, as root | real |
| Broker | the daemon, as `agentauth`, started by the agent's tools through the sudoers rule | real |
| Relay | as `agentauthrelay`, started exactly as its systemd unit says (the container has no systemd) | real |
| HTTPS in front of the relay | a TLS forwarder with a sandbox CA | stand-in for `tailscale serve` |
| Push | the relay's ntfy provider, pointed at the virtual phone's own port | stand-in for APNs (the app registers APNs; the relay code path differs only in the provider) |
| Phone | `apps/mobile/sandbox/virtual-phone.ts`, as `aa-phone` | the app's own code from `apps/mobile/src` (pairing, verification, key release, fill/session/transfer decisions, admin client, storage). Keychain, Face ID, camera are stand-ins |
| Mac approver | a second virtual device that pairs as kind `mac` from another machine id | protocol-level only; the Swift app is not run |
| Agent | an MCP client speaking to `/opt/agent-auth/bin/agent-auth mcp` as `aa-agent` | real |
| Agent's Chrome | Chromium (Chrome for Testing) as `aa-agent`, its normal profile folder, the extension loaded unpacked, native host from `agent-auth chrome install` | real, except the extension copy is granted localhost up front (the real grant is a click) |
| Websites | `tests/fakesite.py`: password + TOTP login, a page behind the login, three origins; `tests/realsites.py`: sign-in pages in the shapes real sites use | stand-in |

The virtual phone counts Face ID prompts (every Keychain read that needs
authentication) and can be told to cancel the next ones, so the scenarios
check "one prompt per approval" and "a cancelled prompt does not come back by
itself" (the control-centre Face ID loop). It refuses `http://` relays, as
iOS App Transport Security does for this app.

## Scenarios

Files run in order and build on each other, like a first hour with agent-auth:
pairing and the import happen in the first two, so a later file cannot be run on its own.

- `test_10_install_and_pair.py`: installer output, `doctor` clean from the agent's account, the agent cannot read the broker's files, relay over HTTPS, the phone refuses an http relay, pairing through the real QR link.
- `test_20_agent_login.py`: import from a Bitwarden export over stdin, the agent's tools, a login approved on the phone (one Face ID covers password and TOTP), the push says nothing about the site, browse signed in, deny and lockout, a blocked site never rings the phone.
- `test_30_control_centre.py`: the Home screen's four reads cost one Face ID, a write costs one more, a Mac approver is pending until confirmed (its answers are passed over meanwhile) and then approves a login, a 673-account import through the relay, a cancelled Face ID, an admin call right after a broker restart.
- `test_40_chrome_extension.py`: native host for the agent's Chromium, `fill_in_my_browser` (digits match the toolbar, password then code), `sign_in_my_browser` (session hand-over, nothing typed in that Chrome), a single-page app and a multi-page sign-in with a code, each on one approval, per-site fill policy, blocked site, deny with "never".

## What only real Apple hardware can test

These need the Mac mini and an iPhone. The Mac mini thread runs them; this
sandbox does not pretend to.

| Area | Why the sandbox cannot | How to test on the Mac mini |
|---|---|---|
| macOS install: `_agentauth` accounts, LaunchDaemons for broker and relay, broker up at boot | launchd, dscl, macOS permissions | Run the installer, reboot, then from the phone open the control centre before any agent runs. `sudo launchctl print system/com.agentauth.broker` must show it running |
| Mac approver app (Swift): Touch ID, Secure Enclave keys, menu bar, the window coming back after a password prompt, Manage › Vault import window | AppKit, Secure Enclave | Build with full Xcode, pair it, import a real 673-account export through its window, then trigger an admin password prompt and check the window returns to the front |
| iPhone app UI: Face ID, Keychain, camera scans, APNs delivery, the control centre's screens | iOS | TestFlight build. Open a computer's control centre and count Face ID prompts (expect one); cancel it and check no prompt reappears until pull to refresh |
| Real Google Chrome with the Claude extension | Google Chrome ignores `--load-extension`; the Claude extension is the agent | Load agent-auth's extension unpacked in Chrome, let the agent drive Chrome to a sign-in page, approve on the iPhone |
| Tailscale serve and MagicDNS, tailnet sync between two Macs | a tailnet | `agent-auth relay status` and `sync now` on two machines |
| Passkeys in enclave mode | the phone's Secure Enclave | Register and use a passkey on webauthn.io with enclave mode on |

The virtual phone can also pair with a real Mac's broker (it needs only Node
and the relay's HTTPS name), so the protocol scenarios can be pointed at the
Mac mini later; that is not wired up yet.

## Running outside the container

The scenarios refuse to run unless `AGENT_AUTH_SANDBOX=1` and root, because
they create accounts, edit `/etc/hosts` and trust a new CA. On a throwaway
Linux machine with Node 22, Python 3.11+ and Chromium:

```
cd apps/mobile && npm ci && node sandbox/build.mjs && cd ../..
python -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.lock && .venv/bin/pip install --no-deps -e . -e services/relay
sudo AGENT_AUTH_SANDBOX=1 .venv/bin/python -m pytest sandbox
```

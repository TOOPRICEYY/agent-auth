# Separate-user mode

The broker runs as its own operating-system account, so an agent that can run
commands as you cannot read or change the broker's files, keys or code.

## Why this is the fix, and cryptography is not

The broker's promises (the agent never sees a secret, every use is approved)
rest on the broker keeping some things from the agent: its signing key, the
list of approvers, the policy file, its own code.

An operating system does not separate two programs run by the same user. If
the agent has a shell as you and the broker also runs as you, the agent can
read and rewrite all of those. Two attacks follow that need no code change:

- **Add an approver.** Write a key of the agent's own into `devices.json`.
  Every secret you store from then on is also sealed to that key.
- **Forge a request.** Use `broker_key.pem` to send your phone a correctly
  signed request whose reply key is the agent's. If you approve it, the vault
  keys you release open for the agent, not the broker.

More signatures inside the broker cannot stop this: whatever the broker can
read or sign with, a same-user agent can too, and it can replace the code
that checks. The operating system *does* separate different users. That is
the boundary this mode uses.

## What it sets up

| Thing | Where | Who can touch it |
|---|---|---|
| Vault, approvers, keys, policy, audit log, browser profiles | the service account's home (`/var/db/agent-auth` on macOS, `/var/lib/agent-auth` on Linux), mode 700 | the service account only |
| The program | `/opt/agent-auth`: each version in `versions/`, and `venv`, a link to the one that runs | root only |
| The Chrome extension's files | `/opt/agent-auth/chrome-extension` | root only |
| Config saying "the broker is that account, that program" | `/etc/agent-auth/client.json` | root writes, everyone reads. The client refuses it if anyone else could have written it |
| The agent's token | `/etc/agent-auth/client.token` | you (and so the agent). Opens the agent's tools only |
| The administrator token | in the service account's home | the service account only |
| One sudoers line | `/etc/sudoers.d/agent-auth` | lets you run exactly `<program> serve` as the service account, with a cleaned environment, and nothing else |

The agent can still do what its tools allow: ask for a login, use a session,
start the daemon. It cannot administer the broker, because that means running
a command as the service account, and that asks for your password.

## Install

```bash
sudo scripts/install-separate-user.sh              # for the user who ran sudo
sudo scripts/install-separate-user.sh --migrate    # also copy your existing ~/.agent-auth state
sudo scripts/install-separate-user.sh --lock-python  # macOS with python.org Python: make it root-only first
/opt/agent-auth/bin/agent-auth doctor              # run as yourself; says which level you have and why
```

Point the agent's MCP configuration at `/opt/agent-auth/bin/agent-auth`.

### The Python it runs on

A virtual environment does not contain Python. It points at an interpreter
and standard library somewhere else, and the broker imports from there. A
Python from Homebrew, pyenv, conda or uv's default location belongs to *you*,
so an agent running as you could edit a standard-library file and have its
code run as the service account. The installer therefore accepts an
interpreter only if you can change nothing in it or above it, and `doctor`
checks the same thing afterwards. A Python with a directory of its own is
checked whole; for the system Python, which shares `/usr` with everything
else, its program file and its standard-library directories are checked.
When a candidate is rejected the installer names the file you could change. In order, it tries the system Python, a
python.org install (root-owned under `/Library/Frameworks` on macOS), and
then, if there is a `uv` that you cannot modify, downloads a standalone Python
into `/opt/agent-auth/python`. On a Mac with only Homebrew's Python and
Homebrew's `uv`, both belong to you, so neither is used: install Python from
python.org first.

The python.org installer makes its framework writable by the `admin`
group, so administrators can `pip install` into it without `sudo`. If you are
an admin, that is you, so the installer rejects it until it is root-only. Add
`--lock-python` and the installer does that after asking (`chown -R
root:wheel` and `chmod -R go-w` on `/Library/Frameworks/Python.framework`);
afterwards, installing packages into that Python needs `sudo`.

### Updating it

Run the installer again from a fresh clone, or approve
[updates on your phone](UPDATES.md): a phone paired with `agent-auth pair` can,
and you need not sit at the computer for it. That adds one part that runs as
root, the updater.

The version that was there is set aside until the new one's relay answers, and
on a Mac its broker (on Linux an agent starts that later). If they do not, and
the old ones did, the installer puts the old version back with its service
definitions, starts it, and says so. It does the same when it is interrupted,
and after a power cut when it is run again. (Run it again soon after one: the
next run goes back to the old version first, then installs the new one.) The vault,
the paired phones and the relay's mailboxes stay where they are throughout.
`tests/upgrade_e2e.py` does this with an install in use, on a Mac too.

### What runs as root during the install

The installer is root, so anything it runs is root. The rule it follows is
that only the system's own tools run as root, and everything that came from
somewhere else runs as an account made for building, which owns nothing. It is
not the broker's account: if that one had been taken over, a program left in
it could change what is being built, and with it what root runs next:

- Bare commands (`chown`, `tar` and so on) are looked up only in the system
  directories. `sudo` on macOS keeps your `PATH`, and a tool planted in a
  directory you own would otherwise be run as root.
- A candidate Python, or `uv`, is not run by anyone until its file and every
  directory above it are known to be out of your reach. A Python you could
  modify is rejected without being started.
- Creating the environment, `pip`, and the package's build code run as the
  build account, on a copy of the source it made for itself. The result comes
  back as data and root writes the files out anew, the same way as for an
  update approved on the phone (it is the same code, in `scripts/updater.py`).
- Being owned by root does not make that result trusted, so root never runs
  anything in it, its Python included. What the installer needs of the relay's
  code (its service definition, its HTTPS address) comes straight from the
  checkout, like the installer itself, and runs with the verified Python.

The script itself is the exception, and cannot be otherwise. Run it from a
copy of this repository you trust: installing from a checkout an agent has
already been able to edit lets the agent choose what the broker is, and gives
it root through the script.

`--migrate` copies files that were writable by you until now. If an agent with
a shell has already run as you, look at `devices` afterwards for approvers you
do not recognise, or start clean and pair again.

### Starting the broker

On macOS the installer also runs the broker at boot, as a LaunchDaemon
(`com.agentauth.broker`) that drops to `_agentauth` and is restarted if it
stops. Without it the broker starts only when an agent first calls it, and
until then a paired phone finds nobody at this computer: no approvals, no
status. Its log is `/var/db/agent-auth/.agent-auth/daemon.log`, which the
broker opens itself. If an agent's tools have already started a broker, the
boot service stands by (`serve --wait`) and takes over when that one stops;
and tools that find no broker give the boot service 20 seconds to start one
before they do it themselves. Re-running the installer stops it, replaces the code, and
starts it again; `--uninstall` removes it.

On Linux the broker is still started on demand through the sudoers rule,
because the hand-off window needs your display, which a boot service does not
have. Re-running the installer stops it, so that the next call from an agent
starts the new code; an agent that is running need not be restarted.

### The relay

The installer also sets up the relay, the mailbox the phone and the broker
meet at, because nothing reaches the phone without it:

- It runs as a **third account**, `_agentauthrelay` (`agentauthrelay` on
  Linux), started at boot by launchd or systemd. It is the one piece that
  answers the network, so it is kept apart from the broker: breaking into it
  reaches no vault, key or policy, only the mailbox, which is designed to be
  untrusted anyway.
- It listens on loopback. `tailscale serve` puts HTTPS in front of it, inside
  your tailnet only. The installer runs Tailscale's program as root only if
  you could not have replaced that file; otherwise as you.
- Creating a mailbox takes an admin token. There are two copies, one in each
  service account's directory, each readable by its owner alone. The agent has
  neither, so it cannot make mailboxes, and `pair` still takes your password.
- `/etc/agent-auth/relay.json` (root-owned) records the address. `doctor`
  checks that the relay is up, that it does not answer on your ordinary
  network address, that the HTTPS address works, and that Tailscale Funnel
  (which would publish it to the internet) is off.

Without Tailscale the install completes and says what is missing; run it
again afterwards. `--relay-url https://…` names your own HTTPS front instead,
and `--no-relay` skips the relay when yours runs elsewhere.

## Day to day

```bash
sudo -H -u _agentauth /opt/agent-auth/bin/agent-auth vault add https://github.com/login --label work
/opt/agent-auth/bin/agent-auth pair          # asks for your password; the phone may then approve updates too
sudo -H -u _agentauth /opt/agent-auth/bin/agent-auth devices
```

(The account is `agentauth` on Linux.) Running `agent-auth vault add …` as
yourself hands over through `sudo` in the same way.

**Type the full path.** A same-user agent can put its own `agent-auth` on your
`PATH`, or alias it in your shell profile, and collect the password you type
into it. It cannot change `/opt/agent-auth`.

## What it does not fix

- **The password you type on this computer.** Administering the broker means
  `sudo`, and `sudo` means typing your password on the machine the agent runs
  on, as the user the agent runs as. An agent with a shell can change your
  shell profile or your `PATH` so that the next `sudo` you type is its own
  program, and keep the password. With that password it can become the broker's
  account and read everything this mode protects. The same goes for a site
  password typed at `vault add`. Typing the full path of `agent-auth` closes
  one way in, not all of them: the terminal, the shell and `sudo` itself are
  found the same way. This was reviewed in the December 2026 audit and
  **left as it is by decision**; the two ways to close it are a third account
  for the agent (so the agent no longer runs as the user who types the
  password) and administering only over SSH from another computer. Until one
  of them is in place: add logins from the Mac approver app or by import
  where you can, do administration in a fresh terminal you opened yourself,
  and treat a `sudo` prompt you did not expect as hostile.
- **A browser you could replace.** The broker's account runs an installed
  Chrome or Edge only if root alone can change it and every folder above it.
  Chrome dragged into `/Applications` does not qualify (the folder is writable
  by every administrator account), so there the broker uses the Chromium that
  Playwright installs into its own home. `doctor` says which one is in use.
- **Passwordless sudo.** If you (and so the agent) can `sudo` anything without
  a password, there is no boundary. `doctor` checks and says so.
- **Your screen.** A window the broker opens for you to sign in by hand is on
  your display, where other programs of yours can look and click (always on
  X11; on macOS only programs you gave Accessibility or Screen Recording
  permission, which often includes your terminal). So in this mode the broker
  types credentials only into a browser with no window. The hand-off window
  holds no secret of the broker's, only what you type into it.
- **The hand-off window may not open at all.** A process of another account
  needs permission to use your display. On Linux/X11: `xhost
  +SI:localuser:agentauth`. On macOS this is unverified; if it fails, sign in
  by storing the login in the vault instead of by hand.
- **Phishing you.** The agent can still write to your terminal, your shell
  profile and your files. It cannot approve on your phone.
- **Root.** Anything running as root owns the machine.

## Checked how

`tests/separate_user_e2e.sh` installs the mode for a fresh account on Linux and
then plays the agent: reading the broker's files, writing next to its program,
running a shell or an admin command as the service account, passing extra
arguments or environment to the daemon, using its token on an administrator
call, and planting a config of its own. Each must fail. CI runs it. The macOS
account creation (`dscl`) has not been run yet.

### Signing in by hand

In this mode the broker's browser belongs to another account and is outside
your desktop session, so a window it opened would never appear on your
screen. Instead, when the agent calls `sign_in` (or a login needs you: a
CAPTCHA, an unfamiliar login page, a site with nothing stored), the page opens
on your phone:

1. The phone shows a request: the site, the session, and the agent's reason.
   Approve with Face ID or a fingerprint, or decline.
2. The phone then shows the page, with the origin it is at above it, updated
   with every picture. Tap a field, type in the box below the picture, use the
   Tab, Enter and Backspace buttons, scroll, or go back.
3. Tap **I'm signed in**, then tell the agent, which calls `complete_sign_in`.

Pictures and keystrokes are encrypted between the computer and that phone
only. The relay carries ciphertext; another phone on the same mailbox cannot
read or inject anything; and the agent's `browse` refuses the session until
the hand-off ends. The page cannot be sent to an address you type: the only
navigation is by tapping links on the page, and Back.

Not yet: the Mac approver app does not show hand-offs (use a phone), and
`agent-auth passkey add` still needs a window, so it is unavailable in this
mode.

### The daemon's log

The daemon writes its log to `daemon.log` in the service account's
`~/.agent-auth`, not yours, so an agent cannot read or rewrite it. Read it
with `sudo -u <service user> cat <that path>`. At 10 MB it is moved to
`daemon.log.1` and started afresh.

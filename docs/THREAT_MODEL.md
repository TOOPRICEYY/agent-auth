# Threat model

This document says what agent-auth protects, against whom, and where it stops.
It is meant to be read before you trust agent-auth with a credential, and kept
true as the code changes: a pull request that changes any statement below must
update this file (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

The design itself is explained in [ARCHITECTURE.md](ARCHITECTURE.md). This file
does not repeat the reasons; it lists the consequences.

## The guarantee

> A stored secret is used only if (a) the page is the exact origin the secret
> belongs to, and (b) a paired approver has signed a decision naming that
> exact request. The agent gets the signed-in session and never the secret.

The rest of this document is about the conditions under which that sentence
holds, and what an attacker can do without breaking it.

## What is being protected

| Asset | Where it lives |
|---|---|
| Passwords, TOTP seeds, the agent's passkey private keys (default, vault mode) | `vault.json`, encrypted per item; each item key sealed to your approvers' public keys |
| The agent's passkey private keys (enclave mode, opt-in) | The Secure Enclave of the one approver that made each key. Not in the vault, not on the computer, not exportable |
| Approval authority | The approver's private signing key, on the phone |
| Vault unlock authority | The approver's private encryption key, on the phone |
| Signed-in sessions | Browser profiles under `~/.agent-auth/profiles/` |
| Integrity of policy, paired devices, the vault | Files under `~/.agent-auth/` |
| Which sites you use | Vault labels, the audit log, and approval requests passing through the relay |

## Assumptions

- Your phone, its OS and the approval app are not compromised, and only you
  can pass its biometric.
- You read the approval screen before approving.
- The broker code you run is the code in this repository at the version you
  installed (see [Supply chain](#supply-chain)).
- The OS keeps other users out of `~/.agent-auth` (mode `0700`).
- TLS and the browser's origin model work.

## Isolation levels

How much the guarantee is worth depends mostly on one question: **can the agent
run arbitrary code as your OS user?**

| Level | Setup | Summary |
|---|---|---|
| 0 | Agent has MCP tools and no shell (or a shell in a sandbox that cannot see your home directory) | The guarantee holds. The agent can act inside sessions, and can ask for logins you then approve or deny |
| 1 | Agent has a shell as your OS user. **This is the default for Claude Code and most coding agents** | The agent cannot silently read the vault. Everything else on your account is within its reach, including what happens to a secret after you approve its use. Details below |
| 2 | Daemon, vault and browser profiles run as a separate OS user; the agent reaches the daemon only through the local API with a token that carries no administration | Back to level 0. Installed with `scripts/install-separate-user.sh`; see [SEPARATE_USER.md](SEPARATE_USER.md). Verified on Linux, not yet on macOS |

If you want the strongest result available today, run the agent at level 0:
an MCP client without a shell tool, or a coding agent confined to a container
or VM that does not mount your home directory, talking to a broker outside it.

## Adversaries

### A prompt-injected agent with MCP tools only (level 0)

Assume the model can be talked into anything by a web page, an email or a
file.

It **can**:

- Call `login` for any site and account in your vault, with a misleading
  `reason`. The phone labels the reason as unverified and shows the origin
  and account from the signed request, which the agent does not control.
- Spam requests. At most 3 are pending, each expires after 10 minutes
  (`answer_within_s`, at most 30), and a Deny locks that site and account out
  for 10 minutes. See "A request that waits" below.
- Do anything a signed-in session allows, once a login succeeds or a session
  already exists. Approval covers the login, not the actions after it.
- Ride a timed grant: while one is live for a site, any login to it goes
  through without asking. `agent-auth grants` lists live grants and
  `agent-auth grants --revoke` ends them.
- Read whatever pages it browses, and be steered by them.

It **cannot**:

- Obtain a password, TOTP seed, passkey key or one-time code. No tool returns
  one.
- Choose where a secret is typed. The broker types only into the exact origin
  the secret was stored for, and checks again at the moment of typing.
- Pair a device, store or remove a secret, or change policy. Those are CLI
  commands, and `vault add` refuses to run without a terminal.

### An agent with a shell as your OS user (level 1)

This agent can read and write every file you can, run any program, and watch
anything a same-user process can watch. agent-auth was designed so that this
agent still cannot **silently** decrypt the vault: the item keys are sealed to
your phone, and no file on the computer opens them. That is the main thing
level 1 keeps.

What such an agent **can** do, concretely:

1. **Take sessions that are already signed in.** It can read the session
   profiles' cookie stores, or call the daemon API with the token from
   `~/.agent-auth/daemon.token`. Treat every signed-in session as available
   to it.
2. **Get a secret released by an approval you give.** With
   `broker_key.pem`, `relay.json` and `vault.json` it can build a correctly
   signed approval request for, say, `https://github.com` as `work`, with a
   one-time reply key of its own. The phone shows exactly that, truthfully.
   If you approve it, the reply is sealed to the attacker's key and it reads
   the password. Modifying the broker's installed code achieves the same
   thing more simply. **At level 1, approving a login means trusting
   whatever is running as you with that secret.** Approve only logins you
   were expecting, for work you asked the agent to do.
3. **Add itself as an approver: no longer by writing a file.** A device
   counts only if it was the first one paired, or if an approver that already
   counts signed for it after you scanned the new device's code and confirmed
   with a biometric. The signature covers the new device's keys, its kind and
   the computer it runs on, and is checked every time the list is read. A key
   written into `devices.json` by hand is ignored: nothing is sealed to it and
   its approvals are refused. What is left at this level is cruder and
   noticeable. It can rewrite the file so that its own key is the *first*
   approver, which cuts your real approvers off (your next login fails and
   `agent-auth devices` shows a device you do not know), or it can patch the
   code that checks. Mark two devices as first and everything stops with an
   error. Level 2 (a separate OS user) removes its ability to write the file
   or the code at all.
4. **Loosen policy.** It can edit `policy.toml`: switch a site to timed
   grants of up to 8 hours, re-enable methods you disabled, or set
   `same_machine = true`.
5. **Capture secrets as you type them.** It can replace the `agent-auth`
   command on your `PATH` and record what you enter at the `vault add`
   prompt.
6. **Read the daemon's memory during an approved login or a live grant.** On
   Linux the daemon makes itself non-dumpable, which blocks same-user
   debuggers and `/proc/<pid>/mem`. On macOS and Windows there is no
   equivalent yet.
7. **Delete or rewrite state.** It can delete vault entries, pairings and
   sessions, and rewrite the audit log wholesale (the hash chain detects
   edits in the middle, not a full rewrite).

None of these needs a bug. They follow from running as the same user. The fix
is level 2, or level 0.

### Other local users and local web pages

- Other OS users cannot read `~/.agent-auth` (mode `0700`, files `0600`).
- The daemon listens on `127.0.0.1` only. Every request needs a bearer
  token from a file only you can read, with two exceptions: the control
  centre's calls, which a paired device signs, and the blank page at
  `/agent-auth/sign-in`, which is the same few words for everyone and does
  nothing by itself.
- Requests whose `Host` header is not `127.0.0.1` or `localhost` are refused.
  This stops DNS rebinding, where a web page re-points its own domain at
  127.0.0.1 so your browser will talk to local services for it.
- In `AGENT_AUTH_CDP` mode, the browser you started exposes its remote
  debugging port to every local process. Anything that can reach that port
  controls that browser and its sessions.

### A malicious or look-alike website

- Secrets are pinned to an origin: scheme, host and port. `github.com.evil.example`,
  `http://github.com` and `https://github.com:8443` are all different from
  `https://github.com`. Hostnames are converted to punycode, so look-alike
  Unicode hosts do not match.
- Secrets are typed only into HTTPS origins (or `localhost`).
- A login that moves to another origin, legitimately (a Google or Okta hop) or
  not, is handed to you rather than followed.
- Vault-mode passkeys are presented through Chrome's own WebAuthn
  implementation, which binds the signature to the real origin.
- Enclave-mode passkeys are answered by the broker on the page's behalf. The
  broker takes the calling page's origin from Chrome's own record of the
  JavaScript context (over the DevTools Protocol), refuses calls from embedded
  frames and from any origin but the account's, and writes the clientDataJSON
  itself. The approver then refuses unless that clientDataJSON names the
  origin on its screen and the site id belongs to it, and it builds the
  authenticator data (which names the site) itself. A look-alike page cannot
  get a signature that its target would accept.
- In your own Chrome (the extension, `fill="passkey"`), a vault-mode passkey's
  assertion is built by the broker, naming the origin Chrome reports for the
  tab, and a relying-party id that is not that host or a parent domain of it
  is refused.
- A site can still put hostile text in front of the agent through `browse`.
  See prompt injection above.

### The relay, the network and the push provider

The relay is a mailbox. Assume whoever runs it is curious and may be hostile.

It **can** read request metadata: origin, account label, methods, the agent's
reason, the computer's broker id, and whether you approved. It can drop or
delay messages, so it can deny service. If it runs without
`RELAY_ADMIN_TOKEN`, anyone who can reach it can create mailboxes.

It **cannot** forge or alter an approval (decisions are signed by the phone
and bind the request by hash), replay one (single use, and only until the request expires), read
released vault keys or one-time codes (sealed to a key made for that one
request), or substitute its own key during pairing (the phone proves with an
HMAC that it saw the QR code on your screen).

Hiding metadata from the relay is designed for but not built. Until then,
self-host it, ideally on a tailnet.

The installed relay (`agent-auth relay install`, or the separate-user
installer) listens on loopback, with `tailscale serve` providing HTTPS to
your tailnet only. What that leaves:

- **Every device and user in your tailnet can reach it.** They need a mailbox
  token to do anything, and the admin token to create a mailbox. A shared
  tailnet, or Tailscale Funnel switched on for that port, widens who that is;
  `doctor` reports Funnel.
- **Any local user can reach the loopback port**, including the agent. Same
  tokens apply. In same-user mode the agent can read the admin token and the
  broker's mailbox token, as it can everything else of yours (level 1).
- **Whoever controls Tailscale on the machine can repoint the HTTPS address.**
  On a Mac that is the login user, so a same-user agent could put itself
  between phone and relay. That makes it a hostile relay, which the design
  already assumes: it can read metadata and drop messages, not approve.
- In separate-user mode the relay has its own account, so a flaw in the
  network-facing code does not reach the broker's files.

Push notifications carry only a request id. Apple, Google and Expo learn that
an approval was requested and when, not where. With `RELAY_PUSH=apns` Expo is
not involved at all. The APNs key kept by the relay can send a notification
to the app on any phone whose device token it knows; such a notification
still carries nothing the app acts on without a signed request behind it.
Anyone holding that key could at most ring your phone. Revoke it in the
Apple Developer account if it leaks.

### Someone with your phone

The app's two private keys are software P-256 keys stored in the platform
keychain or keystore, marked this-device-only and readable only after a
biometric or passcode check. They are not yet generated inside the Secure
Enclave or StrongBox, so a compromise of the phone OS could extract them.
Hardware-backed keys are planned.

If a phone is lost: `agent-auth devices --remove <id>` stops its approvals
being accepted, but it does not take back what that phone can decrypt. Change
the passwords and reset the TOTP seeds stored in the vault.

### A request that waits

A request waits 10 minutes for an answer, or as long as you set (1 to 30).
Longer than the 2 minutes it used to be, which changes this:

- **Approved for nobody, or for a task since dropped.** The request is tied to
  the agent's call. When the agent stops, cancels, or does not come back for
  90 seconds, or the Chrome it is for closes, the broker takes the request off
  the phone and refuses an answer that is already on its way. An agent that
  keeps waiting for something you no longer want is still answered by an
  Approve, so the app shows how long ago the request was made. The exception
  is signing in by hand (`sign_in`): it is not tied to a call, because you
  tell the agent when you are done.
- **The page moved on.** An approval names a site and account, not a moment.
  The tab is checked again after the approval, codes are made after it, and
  agent-auth's own browser loads a sign-in form afresh if it has stood open
  for more than two minutes.
- **More time to guess or copy.** An answer has to be signed by your phone for
  that one request, so a longer life gives the relay nothing it can use but
  the chance to deliver a real answer later, up to the expiry. What your
  answer releases still works once and, for a once-only approval, for two
  minutes after you give it.
- **More requests side by side.** Not more than before: at most 3 wait, one
  for Chrome, and the limit of 8 in ten minutes stands.
- **A secret page kept longer.** While the agent's own Chrome waits for you it
  stays paused, for the whole time.

The agent cannot change the setting. Making it longer takes the owner's
device and Face ID; any approver may make it shorter.

### Someone with your computer's disk, or a backup

- The vault is unreadable without an approver.
- Session profiles contain live cookies. Assume anyone with the disk can use
  them. Use full-disk encryption, and `revoke` sessions you no longer need.
- `broker_key.pem`, `relay.json` and `daemon.token` are plaintext. With them,
  someone can send approval requests to your phone that look like your
  computer's (see level 1, item 2). Moving the broker key into the OS keystore
  is planned.

### A password manager export

`agent-auth vault import` reads a file that holds your passwords in plain
text. agent-auth keeps that exposure as short as it can: the file is parsed in
memory, nothing from it is logged or cached, output and the audit log name
origins only, password-protected Bitwarden exports are decrypted in memory,
and in separate-user mode the file is fed on stdin so the broker's account
never gets read access to it. What it cannot do is protect the file before and
after: anything that can read your Downloads folder, your cloud folders or
your backups while it exists can read every password in it. Export, import and
delete in one sitting, and keep it out of synced folders.

An import never widens what the agent can reach on its own: a bare run is a
preview, each site must be named (or picked at a prompt), and the import is
confirmed by typing at the terminal. Imported passkeys are copies of your own,
so revoking the agent's copy means revoking yours, and the agent's signature
counter can diverge from your own device's (see the guide).

### An import received on the phone

With Credential Exchange there is no file. iOS passes the logins from one app
to the other after you choose both, and the phone encrypts what you pick
before anything leaves it. What remains exposed:

- The whole export is in the app's memory until you leave the import screen,
  including logins you do not pick. It is never written down or logged.
- The computer learns the sites and account names you pick, never the secrets.
- Any app can offer an export, so the names and addresses in it are only as
  true as that app. Nothing is ticked for you, and the address each login will
  be used at is shown before you confirm.

### A linked sync peer

Sync moves only ciphertext, over Tailscale, between computers you linked with
a one-time code, and every message is signed with a per-machine sync key. A
tailnet node that was never linked is ignored.

A linked computer that turns hostile **cannot read** the vault, but **can**
delete entries everywhere or plant entries of its own. A planted entry cannot
expose your secrets; it could make the agent sign in to an account the
attacker controls. Unlink computers you stop trusting with
`agent-auth sync remove`.

### Supply chain

The install commands in the README fetch the latest default branch of this
repository, and the `npx` shim installs uv with `curl … | sh` when uv is
missing. Whoever can push to the repository, or tamper with those downloads,
decides what your broker runs, and a tampered broker gets every secret you
later approve. Pin a reviewed commit with `uvx --from
git+https://github.com/TOOPRICEYY/agent-auth@<commit-sha>`, and install uv
yourself.

With updates approved on your phone ([UPDATES.md](UPDATES.md)), pushing to
the repository is no longer enough. An installed copy changes only to a
version that is on the configured branch and that your phone signed for, by
its hash. Two things remain. If you approve a malicious version, it is
installed. And the first install, or any later one at the computer with
`sudo`, trusts the checkout it is run from.

### Filling into your own Chrome

The companion extension ([CHROME_EXTENSION.md](CHROME_EXTENSION.md)) puts a
stored login into the browser you use yourself. It may do so for any site
unless you set `fill_in_browser = false`; the approval on the phone is the
gate, once for every use. What the default costs: an agent can have the phone
ask about any site with a stored login, within the prompt budget, where before
it could for the sites you had named. A request for a typed code, which needs
nothing stored, is refused for sites with neither a login nor rules of their
own, so a page the agent opens cannot make the phone ask for a code. What
the extension changes:

- **For an agent with MCP tools only (level 0): it can ask, and nothing
  more.** `fill_in_my_browser` names a site; the extension acts only on a
  tab Chrome says is on that site (in front or not), and only after
  the phone approves a request that says the agent asked. The answer goes to
  the extension, and the agent hears how it ended. On by default;
  `agent_fill = false` per site, the phone's "never
  for this site", or withholding the extension's site access turns it off.
- **The agent can name the boxes and buttons it means (`fields`), but not a
  value.** Pages differ too much for rules to know them all, so its word is
  taken for *which* box, and checked for whether that box will do. It may be
  wrong, or talked into it by a page. A name has to fit exactly one thing that
  can be seen. The password only goes into a box that hides it, and not into one
  for a new password, a security question, or a form that is plainly less the
  sign-in than another on the page. A code does not go into a chat, a card
  number or a postcode. The button has to belong with the box, and must not pay, delete, post,
  show the password, or send things to another address; if a
  press does make the password readable, it is taken out at once. All this is
  checked before the phone rings and again at each thing typed. The phone shows
  what the *page* calls each part, and says where agent-auth would have used
  others. The named button counts for the page it was named on only. With
  `fill="step"` all the choices named are offered or none, a word inside a
  button counts as the whole button, and what else could be pressed on the page
  is listed. A form that sends to another
  address is refused where the agent named it, and otherwise used only if the
  page has no other; then the phone names that address, and an app too old to do
  so cannot approve it. (What a page's own script sends elsewhere is not seen.) What is left: labels are the page's words. Where strangers can
  write *forms* into a site's pages, one with a password box and no better one
  beside it looks to the phone like the sign-in.
- **The agent can change which account a site uses by default.** That is the
  one setting it can change, and it gives it no reach: it could always name
  any account it can list, and each sign-in is approved on a screen that names
  the account. What is left is that you approve for the wrong account out of
  habit. So a request never changes account once it is on the phone, a change
  is recorded with who made it and what was there before, and the agent is told
  which account was used. Picking another account on the phone approves
  nothing: it takes the request back and has a new one made.
- **Session hand-over (`sign_in_my_browser`): a session, never a secret.**
  The broker signs in inside its own browser after the phone approves and
  passes that site's cookies and localStorage to the extension, sealed to its key from a
  one-time sender key that is inside the approved request (so the extension
  can tell the session came from the request the phone saw, and nothing else
  on the computer can substitute a session for an account of its own). The
  agent driving Chrome gets the signed-in session the approval was for. It
  never gets the password, the seed or the passkey. Cookies are checked
  against the approved host again in the extension before they are set.
  What this trusts beyond a fill: the broker sees the session, as it does for
  every login in its own browser.
  A code the site wants after the password is typed into that same browser,
  after the phone was asked for it, at most three in one sign-in. The request
  says it is still open in `on-the-phone.json`, so that one left by a crash is
  taken off the phone at the next start.
  Whatever else the site asks there goes to the phone in the page's words, by
  the rules below for a page in your Chrome. Two things differ. The agent
  cannot see the page, so it cannot read an answer in it or write words into
  it. And the request (`own_browser`) names a key that the broker made for that
  one question, which no camera has scanned: the phone takes the broker's
  signature for it, as it does for a texted code, and refuses to seal anything
  stored to such a key. A broker that was taken over could so ask you for an
  answer; it could already ask you for a code.
- **The private window: a password in your Chrome that the agent's extension cannot read.**
  For sites that turn the broker's browser away, and only if you turned on
  "Allow in Incognito" for this extension
  ([how it works](CHROME_EXTENSION.md#sites-that-turn-agent-auths-own-browser-away)).
  The wall between the agent and the password is then Chrome's: an extension
  not allowed in Incognito does not see those tabs, their requests, their
  cookies or their pictures. It holds only while that switch is off for the
  agent's extension, which this one has no way to check. It does not hold
  against a DevTools connection, a program running as you, or, for what is on the
  screen, an agent with screen control. An extension that is not allowed there
  can still open an Incognito window, which shares the session; so this
  one gives up as soon as another appears, and removes what it had signed in with:
  the cookies set before, the site's own afterwards, and what its page stored.
  An extension that may switch other extensions off can stop that until this
  one is back on. And what the site stored under a further address of its own may stay
  until the last Incognito window is closed; the agent is told to say so.
  What reaches the ordinary tab is a session, readable to the agent as after any
  sign-in: this protects the password and the code, not the session. A notice that
  the site puts before its form is pressed only as the owner chose on the phone,
  and before any login is asked for. The phone is
  asked for it separately, and told where the password goes. `agent_fill = false`
  rules it out.
- **Passkeys in your Chrome (`fill="passkey"`): a signature, never the key.**
  The broker signs the page's challenge after the phone approves an ordinary
  passkey request marked as the agent's. Each is its own approval, never
  covered by an earlier timed grant. The assertion names the origin from
  Chrome's record of the tab and the site's own relying-party id, so it is
  good for that site and that challenge only. Anything that can talk to the
  daemon (the agent included) could take that one assertion instead of the
  extension; what it gets is the sign-in to the site the phone approved, which
  is what the approval was for.
- **For an agent that also drives that Chrome: the password, once you approve a fill.**
  This is the one place an approval can put a secret where the agent can read
  it. The agent can read the page it is on, so a password filled at its
  request is readable to it until the form is sent, which the extension does
  in the same step. A password the page does not take is wiped after six
  seconds. One approval covers the steps of one sign-in: where the name is
  asked for first, the password waits in the extension for up to 20 seconds,
  and is dropped if the tab leaves the site. With `fill="login"` the same
  goes for an authenticator code, so there the agent could read both.
  Sending the form at once does nothing against an agent that sees the
  network: with chrome-devtools-mcp the password was read from the body of the
  sign-in request, even with page scripts off and headers redacted. This was
  chosen knowingly, for machines where nobody is at the keyboard. Where it is
  not acceptable, and for any agent with DevTools-based tools, set
  `agent_fill = false` and use the hand-over
  ([details](CHROME_EXTENSION.md#agents-with-devtools)).
  It can also come later than that: a page may keep what was typed in its own
  memory and show it again. For 6 seconds after sending, the extension empties a
  box that shows the password; this is for the button that reveals it, and it is
  no protection from an agent that waits. After that, without the guard, any
  agent that can read the page can read what it shows, Claude's own Chrome
  extension included.
- **Linked addresses: a wider place for one login, by your word only.** A
  link lets a login stored for one address be used on one other address under
  the same registered name. It is made only by an approval signed by the
  owner's device, over a request that names both addresses, and that device
  has to repeat the stored address in what it signs, so an app that does not
  show it cannot approve. A link for codes never lets the password go there.
  What it trusts: that the other address is run by the same people. On a site
  that rents out names below its own and is missing from the Public Suffix
  List, a tenant's address could be offered for linking; the phone shows it
  in full. `links.json` is the broker's; writing it makes a link.
- **Having a code texted presses buttons on the site, but none the owner was
  not shown.** Before they answer, nothing is pressed. "Text me instead" lets
  the extension open the page's "other ways" to find the option, only on the
  address the request named. The option itself is pressed only after a second
  answer, made over the site's own words, and only while button and words
  still read the same. If the page changed meanwhile, or wants one more thing
  pressed, that is shown as a new offer, at most three in a request. Choosing
  a round button and then the button that sends it on is one offer, which
  names both. Terms and prices are collected from the whole page; words in a
  picture, a drawing or a frame are not seen.
  Those words come from the page, or from an agent that can write into the
  page, so they can lie; long ones are cut and say so.
- **A code that was not taken is asked for again**, at most twice in a request.
  The password is never sent again.
- **Whatever else a page asks for is answered on the phone, in the page's
  words.** A security question, which number to use, a number to match in an
  app, new terms: the extension reads what there is to fill in or to choose
  and the words around it, and knows nothing of what they mean. The page is
  read again before each press, and nothing goes on if terms, a price, a
  ticked box, the button's name or the address it goes to changed since; the
  owner is then shown the new state. What a form would send along with the
  answer is listed: values, ticks and preset choices. A ticked "trust this
  browser" is unticked. Buttons that pay, buy, delete or sign up are named but
  cannot be chosen. An answer goes only into the boxes that were shown, never
  into an address, and is cleared from the page if the page does not go on.
  It is asked for again once if it was turned down, and at most four are given
  in one sign-in. The agent is told how it ended, not what was asked or
  answered. What stays open: the words come from the page (or from an agent
  that can write into it) and can lie; a script on the page can send an answer
  anywhere, as with a password; words in a picture, a drawing or a frame are
  not read, and then the phone says that the page has more; hidden fields are
  not listed; and an agent that reads the page while the answer is in it can
  read the answer, unless it is behind the guard.
- **Texted codes are only as private as your messages.** agent-auth takes them
  from your phone, sealed to the extension, and never reads Messages. An
  agent with access to Messages or mail on the computer can read them there,
  and with the password already in, that is the whole second factor.
- **For any program that can reach an open debugging port of that Chrome:
  every site's session.** Such a port gives out all cookies, the ones pages
  cannot read included, and can run the extension's own code with its keys.
  Whether the private key itself can be taken out was not tested.
- **For an agent behind the guard (`agent-auth chrome guard`), at level 0: not
  the password either.** The guard owns the agent's Chrome, passes on no tool
  that runs script or reads network traffic, refuses every call during a fill,
  and loads the filled page afresh before the agent is back. This relies on
  chrome-devtools-mcp (a pinned version), on the list of tools in
  `chrome_guard.py`, and on the site not running the agent's script or showing
  the password itself. At level 1 it adds nothing: a shell as you can start
  another Chrome on the same profile. See
  [CHROME_EXTENSION.md](CHROME_EXTENSION.md#a-chrome-of-the-agents-own-with-a-guard).
- **The sign-in page: an agent with only a browser can ask too.** agent-auth
  serves a page on 127.0.0.1 whose buttons the extension draws
  ([how it works](CHROME_EXTENSION.md#asking-from-a-page-for-an-agent-with-only-a-browser)).
  A press asks for a session hand-over, a passkey, or that a choice a page offers is put to you, for a site
  that is open in a tab of that Chrome and allowed in the extension. Nothing is ever typed into a tab the agent can
  see: the daemon refuses such a step for a request from this page, also in the middle of one. What this
  adds, and what holds it:
  - *Anything that can click in that Chrome can make the phone ring.* That
    includes an agent you gave no MCP tools. The approval is still the gate,
    and the page's own limit (3 in ten minutes, 12 in an hour, ten quiet minutes
    for a site after a Deny) keeps it from spending the limit the others share.
  - *A hostile page can talk the agent into pressing.* It can only be for a
    site already open, and the phone names that site. What is left is you
    approving a sign-in you did not need: the agent then has a session there.
    Compare the site with what you asked the agent to do.
  - *A web page cannot press for itself.* The page refuses to be framed, runs no
    script, keeps no link to a window that opened it, and takes nothing from
    its address. The buttons live in the extension's own script world and the
    call needs the extension's token. Another program on this computer
    answering at the same path on another port is told nothing.
  - *An agent can point at the wrong box.* The names it writes on the page go
    through the checks of its own tool (above), in the tab and again in
    agent-auth's browser, where they must come to parts of the same names.
    Where they differ from what agent-auth would take, the reason on the phone
    begins with that.
  - *The phone cannot say who pressed.* It says where the request came from.
    A stolen extension token could make the same request (see the known gaps).
- **For a web page: nothing new to ask with.** Pages cannot message the
  extension or press the buttons on agent-auth's page. A secret is filled only into frames of the origin Chrome itself
  reports for the tab, which is the origin the phone showed and the stored
  item is bound to. What a page can do is read a field once it is filled on
  that page, as with any password manager.
- **For the broker, relay and network: nothing readable.** The phone seals the
  item keys to a key generated inside the extension and pinned by the phone's
  camera, and the extension accepts only an answer carrying the phone's MAC.
- **For an agent with a shell as your OS user (level 1): a new place to look.**
  The extension's key and the secret it shares with the phone are in your
  Chrome profile, and the native messaging launcher is a file you own. Such an
  agent can copy the one and replace the other, and then read what you next
  approve a fill for. It still cannot obtain anything without an approval.
  This is point 2 above, applied to your browser. Level 2 does not close it,
  because Chrome runs as you.

## What approval does not cover

- **Actions after login.** Once signed in, the agent can do anything the
  session can. Gating individual actions (confirm before "send", "pay",
  "delete") is not implemented.
- **Sessions that already exist.** Reusing a signed-in profile needs no
  approval, by design: no stored secret is used.
- **The site's own second factor.** If a site pushes to its own authenticator
  app (Duo, Microsoft), you approve that prompt yourself; agent-auth does not
  automate it.
- **Stored TOTP seeds.** Holding the seed is holding the factor. Seeds saved
  from the iPhone app open on phones only: a computer that is taken over gets
  the one code you approve, and can use that code where it likes for its half
  minute, but cannot make another. Seeds saved on the computer (`vault add
  --totp`, a file import, the Mac app) are released to it with an approval, and
  one that has been taken over by then can keep them. In both cases password and
  code sit behind the same phone, so whoever can unlock agent-auth there has
  both. For accounts where that is not enough, do not store the seed.
- **The QR codes and backup files you import from.** They hold the seeds in the
  clear or behind a password. The app reads them in memory, deletes its own
  copies and clears a pasted picture from the clipboard. It cannot delete your
  screenshot or the file.
- **Stored passkeys.** In the default vault mode the agent's passkey is a
  software key. It needs the same approval as a password, but it is not bound
  to hardware, and during an approved sign-in it is in the broker's memory and
  Chrome's. Enclave mode (`passkey add --enclave`) removes that: the key is
  made in an approver's Secure Enclave and only signatures leave it. See
  [Enclave-mode passkeys](#enclave-mode-passkeys).

## Enclave-mode passkeys

An opt-in per passkey. What changes, adversary by adversary:

- **A compromised broker, or a level-1 agent.** In vault mode it can keep the
  passkey private key the next time you approve its use, and sign in from
  anywhere afterwards. In enclave mode there is no key to keep. It can still
  ask your approver to sign a challenge of its choosing, but the approver
  shows the origin and refuses a clientDataJSON naming any other origin, and
  each signature answers one challenge, once. The most it gets is the sign-ins
  you approve, which is the same as what it gets from a session you approve.
- **Someone with the vault, a backup or a sync peer.** Reads public keys only.
  A planted enclave record can only point the broker at a key your approver
  does not hold, which the approver refuses.
- **The relay.** Sees the site and that a passkey is involved, and carries a
  signature over a challenge that is useless after this sign-in. It cannot
  forge or alter the request or the answer (both are signed).
- **Someone with your phone or Mac.** Needs your biometric for every
  signature: the Enclave key requires Face ID or Touch ID with the biometrics
  enrolled when the key was made, so enrolling a new face or finger makes the
  key unusable rather than usable by them.
- **The website.** Sees a normal ES256 passkey that is not backup-eligible,
  with a signature counter of 0 (as Apple's own passkeys use) and "none"
  attestation. Because the broker answers the page by script rather than
  through Chrome's authenticator, a site that inspects its own JavaScript
  environment closely could notice the difference.

What enclave mode does not change: once signed in, the agent can do whatever
that session can. And the approver must be reachable for every sign-in.

## Recommended configuration for high-value use

1. Run the agent without a shell, or in a container or VM that cannot see
   `~/.agent-auth`, the session profiles or the broker's code (level 0).
2. Host the relay on your tailnet with an admin token: `agent-auth relay install`, or the
   separate-user installer, does both.
3. Keep `approval = "always"` (the default). Use timed grants only for
   low-value sites.
4. Set `methods = ["human"]` for email, banking, identity providers and
   anything that can reset other accounts.
5. Set `approvers = ["phone"]` for sites that matter, and leave
   `same_machine` off.
6. Do not store TOTP seeds for accounts whose second factor you rely on. If you
   do store one, do it from the phone, so that the computer never holds it.
   Give the agent an enclave-mode passkey (`passkey add --enclave`) rather
   than a vault one where the site supports passkeys.
7. Pin the version you run to a commit you reviewed.
8. Check `agent-auth devices` before every `vault add`, and run
   `agent-auth audit --verify` from time to time.
9. Use full-disk encryption, and `revoke` sessions you no longer need.
10. Deny anything you did not expect. A Deny costs nothing and blocks retries
    for 10 minutes.

## Known gaps, tracked

| Gap | Effect | Plan |
|---|---|---|
| No separate-OS-user packaging | Level 1 is the realistic default | Level 2 packaging: system service plus a socket |
| Broker signing key in a plaintext file | Same-user code can sign requests | OS keystore |
| Phone keys not hardware-backed | Phone OS compromise exposes them | Secure Enclave / StrongBox |
| Relay sees request metadata | Operator learns which sites you use | Encrypt envelopes under a key agreed at pairing |
| No memory hardening on macOS or Windows | Same-user debugger can read the daemon during a login | `PT_DENY_ATTACH`, hardened runtime |
| Vault file is not signed | Same-user or linked-peer writes can delete or plant entries | Signed vault entries |
| No post-login action gating | Approval does not limit what a session is used for | Separate feature |
| Administration is typed on the agent's computer | In separate-user mode a same-user agent can capture the `sudo` or site password as you type it, and with it become the broker's account | Accepted for now (decision of 2026-12-01). Closed by a third account for the agent, or SSH-only administration. See [SEPARATE_USER.md](SEPARATE_USER.md#what-it-does-not-fix) |
| The Mac approver falls back from Touch ID to the login password | Whoever knows that password can approve on a Mac approver | Biometry-only keys, with a recovery path |
| Phone keys are software keys behind biometrics | See "Phone keys not hardware-backed" above | Secure Enclave / StrongBox |
| An approver removed while a file-writer holds its key | Dates inside devices.json are the signer's own word; a removed device's holder who can also write that file can re-admit it | Separate-user mode keeps the file out of reach |
| An approval names a site, not a page | On a site with no `login_url` set, the agent picks the page the password is typed into. The phone shows its path, for sign-ins, hand-overs and fills, and says so when it is not a page on which signing in worked before. Any website can open a page of the site in a tab; with sign-in forms on several pages, the extension takes none until the agent names one | Set `login_url` for sites that host other people's pages |
| The extension's token is readable by the user who runs Chrome | While the agent runs as that user it can make the extension's calls | A third account for the agent |
| Approver endorsements do not name the broker | A signature made for one computer would verify on another that pairs the same two devices | Add `broker_id` to the signed object, with an app release |

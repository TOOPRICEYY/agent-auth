# Filling logins into your own Chrome

The agent's browser is one place a stored login can go. Your everyday Chrome
is another. The companion extension lets you fill a login from the agent-auth
vault into the page you are looking at, after approving it on your phone. The
session that results is an ordinary one, made by your own browser: your
cookies, your profile, nothing automated.

It fills a username and password, an authenticator (TOTP) code, or a code you
type on your phone. It does not fill passkeys yet.

## Set it up

1. Tell Chrome how to reach agent-auth, and find out where the extension is:

       agent-auth chrome install

   Use `--browser chromium`, `brave` or `edge` for those browsers.

2. In Chrome, open `chrome://extensions`, switch on Developer mode, choose
   **Load unpacked** and pick the folder the command printed
   (`agent-auth chrome path` prints it again).

3. Allow filling for the sites you want. It is off everywhere until you do.
   In `~/.agent-auth/policy.toml`:

       [site."https://github.com"]
       fill_in_browser = true

   Then restart the daemon so it reads the change
   ([guide](GUIDE.md#restarting-the-daemon)).

4. Link your phone, once per browser. The first time you fill something, the
   phone says this Chrome is not linked and offers **Scan Chrome's code**.
   Open the extension's menu, choose **Link your phone**, and scan the code
   shown there.

## Use it

On a sign-in page, click the extension's toolbar button. It lists the accounts
stored for that site. Choose **Fill login**. The menu shows four digits; your
phone shows a request with the site, the account and four digits. If they
match and you did just ask, approve. The fields are filled.

If the account has an authenticator seed, the same approval covers the code.
When the code is asked for on a later page, open the menu again there and
choose **Fill the code**. The same goes for sites that ask for the username
first and the password on the next page.

## How it works

    extension  -> broker   "fill work@github.com", with the extension's public
                           key and four digits (Chrome native messaging)
    broker     -> phone    a signed request naming the site, account, key and
                           digits, with the item keys as stored: sealed to
                           the phone
    phone                  shows it. On Approve, opens each item key and seals
                           it again to the extension's key, and MACs the
                           answer with a secret it shares with the extension
    phone      -> broker   the signed answer
    broker     -> extension the answer and the stored ciphertext
    extension              checks the MAC, opens the keys with its own
                           private key, decrypts, and fills

Terms, briefly. *Sealing* means encrypting to a public key so that only the
holder of the matching private key can read it. A *MAC* is a keyed checksum:
only someone who knows the key can produce one that verifies.

The points that carry the security:

- **The computer carries boxes it cannot open.** The password leaves the
  phone sealed to the extension's key, whose private half was generated
  inside Chrome as non-extractable. The broker, the native messaging host,
  the relay and anything else on the path see ciphertext. A program that
  calls the broker's fill endpoint itself gets the same ciphertext.
- **The phone decides which key that is.** It seals only to a key it scanned
  from the extension's own page. A key the computer merely names is refused,
  so a compromised broker cannot substitute its own.
- **The extension knows its phone wrote the answer.** Anyone can seal to a
  public key. The code the phone scanned also holds a 32-byte secret, and the
  phone MACs every answer with it. Without that MAC nothing is filled.
- **The site is the one Chrome says it is.** The extension reads the tab's
  origin from Chrome, never from the page. The phone shows that origin, and
  the stored item only opens under it. A look-alike domain is a different
  origin and gets nothing.
- **It is filled only there.** Values go to frames of the tab whose origin
  equals the approved one, checked again inside the frame at the moment of
  filling. An embedded page from another site receives nothing. If the tab
  has moved to another site while you were approving, nothing is filled.
- **The four digits tie the approval to your click.** One fill can be pending
  at a time, and its digits are chosen by the extension and shown in its
  menu. A request you did not make shows other digits.
- **Off by default, per site.** `fill_in_browser` must be set for the site.
- **The agent has no tool for any of this.** No MCP tool starts a fill.
- **The extension asks for little.** No access to any site until you click
  its button (`activeTab`), no content scripts, no network access of its own,
  and no page can send it a message.

What is kept, and for how long: nothing once filled. If part of an approved
login had no field yet (the password on a username-first sign-in, or the
authenticator code), that part alone waits in the extension's memory for up to
a minute, tied to the tab and the site. It is dropped when used, when the
minute is up, or when the tab leaves the site. For an authenticator, what
waits is two computed codes, not the seed. Nothing secret is written to
storage or logged.

## What it does not protect against

- **The page, and other extensions on that page, can read a filled field.**
  That is true of every password manager. Fill only on sites you trust with
  that login, and keep `fill_in_browser` to those sites.
- **A program running as you can take what you fill.** Chrome keeps the
  extension's key and the shared secret in your profile folder, and the
  native messaging manifest and launcher are files you own. Something with a
  shell as your OS user can copy the first and replace the second, and then
  read an answer the next time you approve a fill. It cannot do so without
  an approval, and cannot make the phone approve. This is the same boundary
  the [threat model](THREAT_MODEL.md) draws for an agent with a shell as you:
  approving means trusting what runs as you with that secret. Running the
  broker as a separate OS user does not change this part, because Chrome
  itself runs as you.
- **Someone who photographs the code on the options page** can make this
  browser accept a login they chose (they still cannot read yours). Use
  **Make a new key** there if that happens.
- **Sign-in forms inside a frame from another site** are not filled.
- **Codes split across several boxes** (one digit each) are not filled yet.

## Where things are

| Piece | Where |
|---|---|
| The extension | `src/agent_auth/chrome_extension/` (ships inside the Python package) |
| Its protocol checks | `lib.js` there; tests in `tests/extension/` run under Node |
| Native messaging host | `agent-auth native-host`, `src/agent_auth/native_host.py` |
| Broker side | `src/agent_auth/approvals/fill.py`, `/browser/accounts` and `/browser/fill` in the daemon |
| Phone side | `apps/mobile/src/fill/fill.ts`, `apps/mobile/app/fill/[id].tsx` |
| Wire format | `protocol/schemas/SignedFill*.schema.json`, vectors in `protocol/testvectors/` |

`agent-auth chrome install` writes two files: a host manifest in the
browser's `NativeMessagingHosts` folder, naming the one extension allowed to
connect, and a launcher at `~/.agent-auth/chrome-native-host`.

## Testing it

`tests/test_extension_e2e.py` drives a real browser with the extension, the
native host, the daemon, a relay and a stand-in phone. It needs Chromium or
Chrome for Testing: Google's own build of Chrome (137 and later) ignores the
`--load-extension` switch, so the test skips there and says why. In Google
Chrome the extension is tested by hand: **Load unpacked**, as above.

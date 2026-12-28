# Filling logins into your own Chrome

The agent's browser is one place a stored login can go. Your everyday Chrome
is another. The companion extension lets you fill a login from the agent-auth
vault into the page you are looking at, after approving it on your phone. The
session that results is an ordinary one, made by your own browser: your
cookies, your profile, nothing automated.

It fills a username and password, an authenticator (TOTP) code, or a code you
type on your phone. For the agent, it can also sign a page in with the agent's
passkey (below); the passkey's private key stays with the broker.

## Set it up

1. Tell Chrome how to reach agent-auth, and find out where the extension is:

       agent-auth chrome install

   Use `--browser chromium`, `brave` or `edge` for those browsers.

2. In Chrome, open `chrome://extensions`, switch on Developer mode, choose
   **Load unpacked** and pick the folder the command printed
   (`agent-auth chrome path` prints it again).

   In separate-user mode that folder is `/opt/agent-auth/chrome-extension`.
   agent-auth keeps it up to date, and the extension reloads itself after an
   update ([UPDATES.md](UPDATES.md#the-chrome-extension)); the next paragraph
   is for any other folder.

   **After every install or update of agent-auth**, press the extension's
   reload button on that page yourself. Until then Chrome may not start the
   extension at all, and the agent is told it is "not connected". Do not have
   an agent do this with chrome-devtools-mcp's `reload_extension`: on a Mac,
   the extension was no longer registered after Chrome next closed.

3. Turn on **Allow in Incognito** for agent-auth. Chrome has it off for every
   extension and lets only you change it, so the extension takes you to the
   switch once, when it is first loaded; its menu and its options page show it
   until it is on. Some sites can only be signed in to that way ([why](#sites-that-turn-agent-auths-own-browser-away)).
   Leave the same switch **off** for the extension your agent uses, such as
   Claude: with it on, the agent could read the password in that window, and
   agent-auth cannot check that for you.

4. Nothing else to allow: any stored login may be used in this Chrome, each time
   after an approval on your phone. To keep a site out of it, turn off **Use
   in Chrome** for that site in the phone app, or in
   `~/.agent-auth/policy.toml`:

       [site."https://mybank.example"]
       fill_in_browser = false

   The same line under `[default]` keeps out every site that does not say
   `true`.

5. Link your phone, once per browser. The first time you fill something, the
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

## Signing your Chrome in for the agent, without the password going there

For a machine nobody sits at, where an agent drives your everyday Chrome (a
browsing extension of its own, for example) and reaches a sign-in page. The
agent calls the MCP tool `sign_in_my_browser(url, account, reason)`. Your
phone shows **Sign in your Chrome** with the site, the account, the agent's
reason marked unverified, and four digits that are also on the extension's
toolbar button. Approving is all you do. Then:

1. agent-auth signs in to the site **inside its own browser**, in a profile
   made for this and deleted after, using the password, authenticator code or
   passkey your approval released. This is the same sign-in it does for any
   login, and it never shows the agent that page.
2. It takes the cookies that browser would send to that one site, and what the
   site stored in that browser's localStorage (some sites keep the session
   there), and seals them to the extension's key from a one-time key named in
   the request you approved.
3. The extension checks your phone's MAC and that the session came from that
   request, sets the cookies and stored values in Chrome, and sends the tab to
   where the sign-in ended up. Older cookies of the same names that the site
   would also be sent are removed first, since a signed-out one left behind can
   win over the new one. One that the site shares with its other subdomains is
   gone there too.
   **If the site wants a second step**, that is finished there too, from your
   phone. Where the site asks how to send a code, the phone shows its text
   option in the site's own words, and only your "text me" has it sent. Then the
   phone asks for the code, whatever kind it is, and agent-auth types it into its
   own browser. A code the site turns down is asked for again, up to three in
   all. **Anything else it asks** (a security question, which of two numbers to
   use, a number to match in an app, a link to open, new terms) your phone
   shows in the page's own words, and you answer there: pick, type, or do it
   elsewhere and let the page go on. What you type is sealed for agent-auth on
   the computer and typed into its own browser, where the agent cannot see it.
   This needs an iPhone app that knows these questions. What still cannot be
   finished: a captcha, a security key, a locked account, a new password the
   site insists on, and a link that only works on the device it is opened on.
4. The agent hears "signed in" only if the page that loads shows it: a way to
   sign out, an account menu, a greeting. If the site took the password and now
   still wants a second step that could not be finished, the answer is
   `second_step_needed`, and the half-finished sign-in is left in your tab. If
   the page asks for nothing but does not clearly show that it is signed in, it
   is `unconfirmed`, and the agent is told to look. "Signed in" needs a way to
   sign out, or an account menu, on a page with things to do on it and nothing
   unfinished about it. The agent sees the page and judges better than any list
   of words, so where there is doubt it is asked to.
   If you allowed the private window (next section), a site that refused is
   remembered and goes straight there the next time, so that you are not asked
   to approve something that will not work: for a week, or for an hour if it was
   out of reach or busy. It is forgotten as soon as a sign-in in that window
   does not work. Without the private window nothing is skipped.
5. If the page still asks to sign in, the site did not take the session.
   Some sites tie a session to the browser that made it. If you allowed the
   private window (next section), it goes on there. Otherwise the agent is told
   so, and is told to use `fill_in_my_browser` instead.

**A tab that is signed in already does not ring your phone.** All tabs of a
Chrome profile share a site's cookies, so a new tab is usually signed in from the
start. If the tab clearly shows that, the agent is told so (`unconfirmed`) and
nothing is asked. In doubt you are asked. It is only a look at the page: a site
can make it say "signed in", and all that does is leave the tab as it is. To
switch accounts, the agent signs out on the site first. A few sites keep the
session in one tab only (`sessionStorage`): there a new tab really is signed out,
and needs a new approval.

No password, code or passkey enters the Chrome the agent can read. The agent
gets what it would after any login it is allowed to do: a signed-in session on
that site, and nothing for any other.

It is on by default, uses the same "Let the
agent ask" grant on the options page (which now includes Chrome's cookie
permission for those sites), and is turned off per site with
`agent_session = false`. The phone's "never for this site" covers it too.

### Sites that turn agent-auth's own browser away

Some sites answer agent-auth's own browser with an error (eBay), or break the
connection off (Edfinancial, `ERR_HTTP2_PROTOCOL_ERROR`), though they let your
Chrome in. agent-auth does not disguise its browser. Instead the
extension can open an **Incognito window** of its own, sign in there, bring the
session to your tab and close the window. Chrome shows an extension the
Incognito windows only if you allow that for that very extension, so with the
setting on for agent-auth and off for the agent's extension, the agent cannot
list, read, picture or script the page your password is typed into.

This is step 3 of setting up. If it was left out:

1. Open `chrome://extensions`, choose **Details** under **agent-auth**, and turn
   on **Allow in Incognito**.
2. Look at the same switch under the extension your agent uses (**Claude**) and
   leave it **off**. If it is on, the agent can read the password in that
   window. agent-auth cannot check this for you: Chrome does not tell one
   extension how another is set.

3. On agent-auth's options page, under **Let the agent ask**, press **Allow all
   cookies** if it is shown. Chrome keeps cookies that are not marked `Secure`
   from an extension that was granted `https://` alone, and some sites need them
   for a session to hold. This grants the `http://` address of the same sites;
   pages are still looked at and filled on `https://` only. If every site is
   allowed, that takes in this computer's own `http://localhost` and
   `http://127.0.0.1`, where pages are filled as well.

What happens then, when a site turns the hand-over away and your own tab does
show its sign-in form:

- Your phone asks, by itself, for the password, and the request says "in a private
  window". An earlier yes to the hand-over does not cover this one, because now
  the password enters your Chrome. Codes are asked for on the phone as well.
- If the site first wants a yes to something before it shows its form (terms, a
  warning), your phone shows that in the site's words with its buttons, and the
  one you choose is pressed. Only then are you asked for the login. This works
  too while the notice still covers the form in your own tab.
- If the address shows a new visitor no form, the page of the same address that
  led your tab there is opened instead, once. The phone names it. Not where you
  set `login_url`.
- However it ends (signed in, Deny, no answer, an error), the window's cookies
  are removed and it is closed. If it worked, the session is in your tab first.
- It is not used while another Incognito window is open, and it is given up as
  soon as one opens: all Incognito windows of a Chrome share their sign-ins.
- Your password is never typed into the ordinary tab instead.
- `agent_fill = false` for a site keeps this off too. It is never used in a
  Chrome that belongs to the guard.

What it does not hide: a picture of the whole screen shows the window, so an
agent with screen control ("computer use") can see it, with dots for the
password and digits for a code. A program with a DevTools connection to that
Chrome sees Incognito windows like any other. The extension never uses the clipboard.

## Asking from a page, for an agent with only a browser

`sign_in_my_browser` is an MCP tool, so it takes an agent that can call MCP
tools. Claude's own Chrome extension, used by itself, has none: it can open
pages, read them and click. It cannot click agent-auth's toolbar menu either,
because Chrome keeps extensions out of each other's pages. For such an agent
there is a page:

    http://127.0.0.1:19876/agent-auth/sign-in

(another port if you set `AGENT_AUTH_PORT`). It works in a Chrome that has the
extension, on the computer agent-auth runs on. Tell the agent, for example:
"When a site asks you to sign in, leave it open, open
http://127.0.0.1:19876/agent-auth/sign-in in another tab, and press the button
for that site." What happens then:

1. The page lists the sites that are open in this Chrome's tabs, that you
   allowed under **Let the agent ask**, and that have a login that works
   without typing a password into the page. It never lists what else is
   stored.
2. The agent may write a reason, and presses **Sign in to ... as ...** or
   **Use the passkey for ...**. If the site's form is unusual, it can first
   write down which boxes and which button it means, by visible name or CSS
   selector, never a value. They are checked on the page in the tab as those of
   the agent's own tool are; one that will not do is named on the page, and your
   phone does not ring. agent-auth's own browser and the private window then
   use the same ones. If they are not the ones agent-auth would have taken,
   your phone says so and what the page calls them.
3. The page shows four digits. Your phone shows the same ones, with the site,
   the account and "Asked from the agent-auth page in this Chrome". It does not say who
   pressed, because agent-auth cannot know: an agent and a person at that
   Chrome look the same.
4. On Approve, the site's tab is signed in by the hand-over described above
   (through the private window, if the site needs it and you allowed that), or
   by the passkey, and the page says how it ended. Closing the page takes the
   request off your phone.

**Pass on what ... asks now** is for a tab that already shows a choice or waits
for something, such as new terms to accept. Your phone shows the page's words
and what it offers, and what you pick is pressed in the tab.

Passwords, codes and answers are never put into a tab the agent can see this
way: a page that wants something typed is not passed on, not even after a
choice you made. Signing in from the start asks you for it out of sight. A site
that turns agent-auth's own browser away needs
[the private window](#sites-that-turn-agent-auths-own-browser-away), a stored
passkey, `fill_in_my_browser`, or
[the guard](#a-chrome-of-the-agents-own-with-a-guard).

The page has a limit of its own, on top of the one all requests share: 3
requests in ten minutes and 12 in an hour. After a Deny, that site cannot be
asked for from the page for ten minutes. `agent_session = false` and
`agent_fill = false` turn off the two kinds of button for a site. A Chrome that
belongs to the guard has no such page.

## Letting the agent ask for a fill

An agent that drives your Chrome (through a browsing extension of its own, for
example) can reach a sign-in page with nobody at the keyboard. It can then ask
for the fill itself, with the MCP tool `fill_in_my_browser(url, fill, account,
reason)`. You still approve each one on your phone, and that is all you do.

It is **on by default**, and needs one thing
from you first: on the extension's options page, under **Let the agent ask**,
choose the sites (or every site). Chrome lets an extension touch a page nobody
clicked on only with that grant. Without it no page is looked at and your
phone does not ring; the agent is told at once to ask you for it.

What happens when it asks:

1. The agent names a site, what to fill (`login` for the whole sign-in,
   `password`, `code` for an authenticator code, or `phone_code` for one you
   type on the phone) and a reason. With several accounts stored it also names
   the account, unless one is the site's default. It does not name a tab or a frame, and nothing is opened for it.
2. The extension picks **a tab on the site named**, by Chrome's own record of
   each tab's address: a tab on the very page the agent named, otherwise the
   one with the sign-in form. If several different pages of the site have one,
   it takes none and the agent must name one, because any website can open a
   page of another site in a new tab. The phone shows the page's path. The tab
   need not be in front, so the agent can work in a background tab. If no tab is open on the site, it stops: your phone is not
   asked and the agent is told "wrong tab". The same if the page has no
   sign-in field after five seconds, is for signing up, or has a password
   field with neither a form nor a sign-in button. After you approve, the tab
   is checked again and filled only if it is still on that site.
   The agent can also say which boxes and buttons it means, with `fields`: a
   selector or the visible name of each (`username`, `password`, `code`,
   `button`; for a `step`, `boxes` or `choices`). It has looked at the page, and
   agent-auth cannot know every page by rules. agent-auth checks them, tells the
   agent what is wrong with one that will not do, without ringing your phone, and
   shows you what the page calls them. In a trial with 40 made-up pages that
   neither had seen, 29 worked without this and 37 with it.
3. Your phone shows **Requested by the agent, not by you**, the site and
   account, the agent's reason marked as unverified, the page's title, and four
   digits. The same digits are on the extension's toolbar button.
4. On Approve, the extension fills the fields and **sends them on in the same
   step**, by pressing the page's own sign-in button or, where there is none,
   submitting the form. A sign-in that asks for the name first and the
   password next gets both from the one approval, if the second step shows
   within 20 seconds on the same site; if the tab leaves the site meanwhile,
   even for a moment, what is waiting is dropped. A password the page did not
   take is wiped from the field after six seconds, and at once if the page
   stopped it being sent. Each value goes into a page once.
5. The agent is told how it ended, in words, and what the page did next: it
   moved on, it asks for a code, or it still asks or shows an error page
   (`not_accepted`). Never a value, nor the page's title or words.

### More than one Chrome

Each linked Chrome has a name, such as `Chrome Ab3d`, shown and changed on the
extension's options page. A request is for one of them. With several linked in
the last week the agent has to say which (`browser="Agent's Chrome"`; the start
of the name will do); if it does not, it is told the names and nothing happens.
To settle it once, set `AGENT_AUTH_BROWSER` to that name in the environment of
the agent's `agent-auth mcp`. The answer to the agent names the Chrome that was
signed in or filled.

If the agent does not say, and a second Chrome is heard from for the first time
while its request is under way, the request is stopped and taken off the phone,
and the agent has to say which it meant. A second Chrome that has never run
since it was installed is not known about, so set `AGENT_AUTH_BROWSER` where
you use two.

`agent-auth chrome list` shows the names. One you no longer use drops out after
a week, or at once with `agent-auth chrome forget "Chrome Ab3d"`.

The broker also checks that the key a login is sealed to belongs to the Chrome
the request is for.

If Chrome closes or restarts before that, the request is taken off the phone,
a sign-in under way in the broker's own browser is stopped, and the agent is
told at once. It asks again when Chrome is back.

With `fill="login"` one approval covers the whole sign-in: the password and,
if its seed is stored on the computer and the site asks for it straight after,
the authenticator code. The phone names both. A code whose seed stays on the
phone has an approval of its own, and Chrome gets that one code, never the seed. The code goes only where the page asks for one,
and only once the password field is gone. With `fill="password"` a code on the next page has
an approval of its own.

### Codes the site sends to you

When the page asks for a code right after the password and the approval did
not cover one, the extension asks your phone for it at once. The agent hears
nothing in between and has nothing to do. If an authenticator key is stored
you approve; otherwise you type the code you were sent, or paste the message.
It is sealed on the phone to that Chrome, put into the page and sent on. This
happens once per request. Codes asked for in one-digit boxes are typed into
them one by one.

Where the page wants an authenticator code you have not stored, answer **Text
me instead** on the phone. The extension opens the site's text option and
stops before anything is sent. Your phone then shows the masked number and what
the site says you agree to, in the site's own words, and only your **Text me**
there has it sent. The phone is then asked for the texted code, all within the
agent's one request. If the option is not plain (it is not found, or there are
two numbers), nothing is sent: the agent is told to choose it, and may ask for
the code again at once.

Some sites ask how to send a code straight after the password. Where a text is
among the ways, your phone shows it the same way: the number and the site's
terms first, nothing sent until you tap. For another way (mail, a call), deny
it and tell the agent.

A code page that has already ticked "Trust this device" for you gets that tick
taken out before the code is sent. If you want a site to trust the browser,
tell it so yourself.

agent-auth does not read your messages. An agent that can read Messages or
mail on your computer can read a texted code there by itself, whatever
agent-auth does: do not give it that access if codes are to be kept from it.

### Sites that sign in on more than one address

A login belongs to the exact address it was saved for. Some sites take the
password on one address and the code on another (eBay: `signin.ebay.com`, then
`accounts.ebay.com`), or were saved under `www.` while the form is elsewhere.
agent-auth never decides by itself that two addresses belong together. The
first time, your phone shows both and asks you to link them, for codes only or
for the password too. After that the login is used there with the usual
approval, and one approval can cover the password on one address and the code
on the other.

`sign_in_my_browser` and agent-auth's own page do this too, through
[the private window](#sites-that-turn-agent-auths-own-browser-away): the form is
opened there, your phone asks to link the two addresses, and the sign-in goes on.
That is also so when the agent names the address the login is saved for and the
site has its form on another one that is open in a tab. agent-auth's own browser
is not used for it: a hand-over request cannot show two addresses.

Only addresses under the same registered name can be linked, such as two under
`ebay.com`, going by the [Public Suffix List](https://publicsuffix.org), and
only by the phone that owns the settings. If you turned the agent or the fill
off for either address, that stands. A phone app from before this cannot show
both addresses, and its approval is refused. `agent-auth chrome links` lists
the links and `agent-auth chrome unlink LOGIN ADDRESS` takes one back.

Ways to say no:

| Where | What it does |
|---|---|
| **Deny** on the phone | Nothing is filled. The agent cannot ask again on that site for a minute. |
| **Deny, and never let the agent ask on this site** on the phone | As Deny, and the broker refuses the agent on that site from then on. You can still fill there yourself. `agent-auth chrome agent` lists such sites; `agent-auth chrome agent --allow https://example.com` reopens one. |
| `agent_fill = false` under the site in the policy file | The agent cannot ask on that site; the phone never rings. |
| Remove the site under **Let the agent ask** | The extension stops acting for the agent there. |

Prefer the hand-over above; this is the fallback for sites that refuse it,
and for a code asked for on a later page.

**What you are trusting when you approve one.** The agent that asked is
driving that browser. It can read the page it is on, so it can read a password
that was just put into that page, in the moment before the form is sent, and
it is signed in afterwards either way. Submitting at once makes that moment
short; it does not remove it. With `fill="login"` that goes for the
authenticator code too: an agent set on it could read both, and use the code
elsewhere within its half minute. Where that matters, approve password and
code separately, or use the hand-over, which puts neither in the page. A fill you start yourself has the same property
for any agent that is watching the tab. If the agent must never be able to
read a site's password, do not allow agent fills there: let agent-auth sign in
inside its own browser instead, where the agent never sees the page while the
secret is in it.

### Passkeys, at the agent's request

`fill_in_my_browser(url, fill="passkey", account, reason)` signs a page in your
Chrome in with a passkey stored for the agent (`agent-auth passkey add`).

1. As for a fill, the extension picks a tab on the site named, in front or not.
2. It wraps the page's `navigator.credentials.get` for that one question,
   then presses the page's passkey button (the same button rule as
   `passkey_button` in policy) unless the page asks by itself. Many pages ask
   only while loading, before anything could listen (passkeys offered in the
   name field's autofill). So if there is no button, the tab is loaded once
   more with the wrapper in place from the page's first moment. The wrapper is
   registered for that load only and does nothing in other tabs or windows. While it is
   there the page is told a passkey can be used, also on a computer without
   Touch ID: the passkey is the broker's, and your phone does the asking.
3. The page's question (its challenge, its relying-party id and the passkeys it
   will take) goes to the broker. A relying-party id that is not the tab's own
   host or one of its parent domains is refused before your phone is asked.
4. Your phone shows an ordinary passkey sign-in for that site and account,
   marked as asked by the agent for a page in your Chrome. Each one is its
   own Approve: an earlier "for an hour" approval does not cover it, and it
   cannot be approved for longer than once.
5. On Approve the broker signs a WebAuthn assertion, the same bytes a
   hardware authenticator would sign, naming the tab's origin and the site's
   relying-party id. The extension hands it to the page's waiting promise and
   puts `navigator.credentials.get` back.

The private key never leaves the broker. What crosses is the signature, which
is good for that site and that one challenge.

An older phone app, from before this existed, would show an agent's request as
"You asked Chrome to fill" (a fill from the menu now reads "Started from the
extension menu in Chrome", because the broker cannot know who clicked; see
`manual_fill` in [CONFIGURATION.md](CONFIGURATION.md)). The broker therefore accepts an approval of an
agent's request only if the phone's signed answer says its screen named the
agent; an old app's approval is refused with a message to update it.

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
- **On by default, gated by the phone.** No secret or session leaves without
  an approval for that one use. `fill_in_browser = false` closes a site. The
  phone is asked to type a code only for sites with a stored login or rules of
  their own.
- **The agent can ask, never answer.** `fill_in_my_browser` and
  `sign_in_my_browser` let the agent leave a request (on by default; turn it
  off per site with `agent_fill = false`). The phone still decides, and
  nothing in Chrome can approve.
- **The extension asks for little.** No access to any site until you click
  its button (`activeTab`), no script on any site's pages (one is registered for
  a single page load when a passkey page needs it), and no network access of its
  own. One script stands ready, on agent-auth's own page at
  `127.0.0.1/agent-auth/sign-in` and nowhere else, to draw the buttons there.
  Chrome matches that address on every port, so the extension first checks the
  full address with the native host and tells any other page nothing. No page
  can send the extension a message.

What is kept, and for how long: nothing once filled. If part of an approved
login had no field yet (the password on a username-first sign-in, or the
authenticator code), that part alone waits in the extension's memory for up to
a minute, tied to the tab and the site. It is dropped when used, when the
minute is up, or when the tab leaves the site. For an authenticator, what
waits is two computed codes, not the seed. Nothing secret is written to
storage or logged.

## Agents with DevTools

If your agent drives Chrome through DevTools (chrome-devtools-mcp, or anything
else that uses a remote debugging port), either put
[the guard](#a-chrome-of-the-agents-own-with-a-guard) in front of it, or use
the session hand-over and passkeys only and turn fills off:

    [default]
    agent_fill = false

Tested with chrome-devtools-mcp 1.17.0, a test Chrome and a stand-in site:

| | Default settings | No page scripts, headers redacted |
|---|---|---|
| Hand-over: is the password anywhere it can read? | no | no |
| Fill: can it read the password? | yes, with a script in the page | yes, in the body of the sign-in request |
| The signed-in site's session cookie | readable in the request headers | hidden |

`agent_fill = false` also turns off the passkey request, which goes through the
same tool. Set `agent_fill = true` again for a site where you want it.

An open debugging port is wider than the agent: any program on the computer
that can reach it can read every site's cookies in that Chrome, and use the
extension as it is linked to your phone.

### A Chrome of the agent's own, with a guard

`agent-auth chrome guard` is an MCP server that takes the place of
chrome-devtools-mcp in your agent's settings. It starts chrome-devtools-mcp
and a separate Chrome itself, and cuts the agent off while a login is filled:

    claude mcp add chrome -- agent-auth chrome guard

Once, before the first use: ask the agent to list its tabs, which opens this
Chrome, then in that window open `chrome://extensions`, load the extension (`agent-auth chrome path`
prints the folder), link your phone, and switch on **Let the agent ask**. Its
data is in `~/.agent-auth-chrome` (`--profile` to change), never in your own
Chrome's folder. `--allow https://example.com` limits it to the sites named.

The agent signs in with `sign_in_here(url, fill, account, reason)`. The
hand-over is the default; `fill="password"`, `"login"`, `"code"` and
`"phone_code"` fill the page. What the guard does:

1. **Only listed tools reach the agent**: tabs, navigation, snapshots,
   screenshots, clicks and typing. Nothing that runs script, or reads network
   requests, the console, memory, traces or files, and only `http` and
   `https` addresses.
2. **Every call is refused from before the phone is asked until the fill is
   over.** Calls already running are waited for first.
3. **The filled page is cleared before the agent is back.** A tab still
   showing the document that was filled is loaded afresh. If that fails it is
   closed, and if that fails too the agent stays cut off. If the site asks for
   a code within the same document, the agent stays cut off until the code is
   filled or it gives up with `resume_browser`.
4. **No other way to ask.** A request made through the guard is for the Chrome
   it started; you give no name. Any other request is for a Chrome by name, and
   a guarded Chrome is not among those: agent-auth's own `fill_in_my_browser`
   can never reach it, named or not, and fills from the
   extension's menu are refused in it. Chrome is reached through a pipe, so
   there is no debugging port.

A pause alone would not do. With chrome-devtools-mcp 1.17.0 the password was
readable *after* the fill in four ways: in the log of network requests, by a
script put in the page beforehand, on a page that keeps what was typed and
shows it again on its Back button, and by Chrome's own Back, which restores a
page as it was. `tests/test_chrome_guard_e2e.py` tries them.

What it does not cover:

- **An agent with a shell as your user goes round it.** It can start its own
  Chrome on the same profile, or read the guard's memory of which browser is
  its own. The guard is for an agent that has tools and no shell.
- **The site itself.** A page that shows the password later, or an address on
  that site that runs the agent's script (cross-site scripting), is beyond it.
- **What a sign-in is used for.** The agent is signed in afterwards.
- A page whose sign-in lives only in the open document asks again once it has
  been loaded afresh. Use the hand-over there.

## What it does not protect against

- **The page, and other extensions on that page, can read a filled field.**
  That is true of every password manager. Fill only on sites you trust with
  that login, and set `fill_in_browser = false` for the others.
- **An agent that can watch the network sees a filled password, whatever the
  extension does.** Tools built on Chrome's DevTools (chrome-devtools-mcp, for
  example) can list the page's requests, and the request that signs in has the
  password in its body. See [below](#agents-with-devtools).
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
- **An agent you let ask can read what it had filled.** See "Letting the
  agent ask" above. The phone approval decides whether; it cannot make the
  page unreadable to what drives the browser.
- **Sign-in forms inside a frame from another site** are not filled. The agent
  is told the frame's address, to open in a tab of its own. A frame from the
  same site is filled, but the hand-over does not look inside frames.
- **A login works only on the exact address it was saved for, and on ones you
  link to it.** See [above](#sites-that-sign-in-on-more-than-one-address).

## Where things are

| Piece | Where |
|---|---|
| The extension | `src/agent_auth/chrome_extension/` (ships inside the Python package) |
| Its protocol checks | `lib.js` there; tests in `tests/extension/` run under Node |
| Native messaging host | `agent-auth native-host`, `src/agent_auth/native_host.py` |
| Broker side | `src/agent_auth/approvals/fill.py`, `/browser/accounts` and `/browser/fill` in the daemon |
| The private window | `private_window.js` and `signInPrivately` in `background.js`, `/browser/agent-fill/window` in the daemon |
| The page to ask from | `src/agent_auth/approvals/ask_page.py`, `ask.js` in the extension, `/browser/page/*` in the daemon |
| Phone side | `apps/mobile/src/fill/fill.ts`, `apps/mobile/app/fill/[id].tsx` |
| Wire format | `protocol/schemas/SignedFill*.schema.json`, vectors in `protocol/testvectors/` |

`agent-auth chrome install` writes two files: a host manifest in the
browser's `NativeMessagingHosts` folder, naming the one extension allowed to
connect, and a launcher at `~/.agent-auth/chrome-native-host`.

## Testing it

`tests/test_extension_e2e.py` and `tests/test_extension_real_pages.py` (pages
shaped like real sites: single-page apps, sign-ins over several steps, web
components, frames, codes split over boxes, passkeys on load) drive a real browser with the extension, the
native host, the daemon, a relay and a stand-in phone.
`tests/test_extension_ask_page.py` does the same for the page to ask from, and
has a hostile page try to press its buttons. They need Chromium or
Chrome for Testing: Google's own build of Chrome (137 and later) ignores the
`--load-extension` switch, so the test skips there and says why. In Google
Chrome the extension is tested by hand: **Load unpacked**, as above.

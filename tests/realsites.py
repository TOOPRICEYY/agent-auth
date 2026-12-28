"""Sign-in pages in the shapes real sites use, for the Chrome extension and the broker's own browser.

tests/fakesite.py is one plain form after another. Real sites are not: they
draw the form with JavaScript, put no <form> around it, ask for the name and
the password on different steps, hide fields inside web components or frames,
split a code over six boxes and send it by themselves, keep the session in
localStorage, or ask for a passkey the moment the page loads. Each path below
is one such shape. All check what they are sent on the server and record it,
so a test can tell a real sign-in from a page that merely looks changed, and
can count: a password or a code sent twice is a bug.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from agent_auth.auth.totp import totp
from fakesite import PASSKEY, PASSWORD, SEED, USERNAME
from quick import s

# What the scripted pages share: talking to the server, and drawing "signed in".
COMMON = """<style>.row{margin:8px} .box{width:2em}</style><script>
const api = (path, body) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(r => r.json());
const home = (el) => { (el || document.getElementById("app")).innerHTML = "<h1>Welcome back</h1><p>Your invoices</p><nav><a href='#a'>Overview</a> <a href='#b'>Orders</a> <a href='#c'>Messages</a> <a href='#d'>Payments</a> <a href='#e'>Reports</a></nav><a href='/logout'>Sign out</a>"; };
</script>"""

SIX_BOXES = """<h2>Two-step verification</h2><p>Enter the 6-digit code from your authenticator app.</p><div id="code">""" + "".join(
    f'<input class="box" type="text" inputmode="numeric" maxlength="1" aria-label="Digit {i} of 6"{" autocomplete=one-time-code" if i == 1 else ""}>'
    for i in range(1, 7)
) + "</div>"

# The ways sites draw one box per digit. None says what it is for except in the text around it.
_BOX = {
    "tel": '<input type="tel" class="pin" id="pin-{i}" maxlength="1">',
    "number": '<input type="number" class="pin" style="width:80px;height:80px">',  # no maxlength: the script cuts it
    "hidden": '<input type="password" class="pin" maxlength="1">',
    "waking": '<input type="text" class="pin" maxlength="1"{off}>',  # each wakes up once the one before it is filled
    "keys": '<input type="tel" class="pin" maxlength="1" name="d{i}">',  # listens to keys, as older pages do
    "paste": '<input type="tel" class="pin"{first}>',  # the first takes a pasted code
}
_ROW_SCRIPT = """<script>
const pins = [...document.querySelectorAll(".pin")], ok = document.getElementById("ok"), whole = document.querySelector("[name=code]");
const kind = "%s";
pins.forEach((b, i) => b.addEventListener(kind === "keys" ? "keyup" : "input", (e) => {
  if (kind === "number" && e.data == null) { b.value = ""; return; }
  if (pins[i + 1]) { pins[i + 1].disabled = false; pins[i + 1].focus(); }
  whole.value = pins.map((p) => p.value).join("");
  ok.disabled = whole.value.length !== 6;
}));
</script>"""


# As accounts.ebay.com asks (seen in a real sign-in, by its accessible names): no form and no button that sends it.
EBAY = """<title>Account Access - Hub Page</title><div id="app"><h1>Enter security code</h1><p>Use the code from your authenticator app.</p>
<p>Enter single digit in each field. Focus will be automatically shifted to the next field.</p><div>""" + "".join(
    f'<span><input type="text" aria-label="Security code digit {i}." style="width:72px;height:72px"></span>' for i in range(1, 7)
) + """</div><button>Other instant verification options</button><button>I need help</button></div>""" + COMMON + """<script>
const boxes = [...document.querySelectorAll("input")];
boxes[0].focus();
boxes.forEach((b, i) => b.addEventListener("input", async () => {
  b.value = b.value.slice(-1);
  if (b.value && boxes[i + 1]) boxes[i + 1].focus();
  const code = boxes.map((x) => x.value).join("");
  if (code.length === 6) { const r = await api("/api/code", { code }); if (r.ok) home(); else document.title = "bad code"; }
}));</script>"""


# The ways from "enter your authenticator code" to a texted one. TEXTED is what the site then takes.
TEXTED = "493817"
_BOXES = "".join(f'<input type="text" aria-label="Security code digit {i}." style="width:60px">' for i in range(1, 7))
_SIX = f"<h1>Enter security code</h1><p>We sent the code to (•••) •••-••12.</p><div>{_BOXES}</div><button>I need help</button><button>Resend code</button>"
_SIX_SCRIPT = """
function six() { const b = [...document.querySelectorAll("#app input")]; b.forEach((x, i) => x.addEventListener("input", async () => {
  if (x.value && b[i + 1]) b[i + 1].focus(); const code = b.map((y) => y.value).join("");
  if (code.length === 6) { const r = await api("/api/texted", { code }); if (r.ok) home(); } })); }"""
_AUTH = f"<h1>Enter security code</h1><p>Enter the security code generated by your authenticator app.</p>{_BOXES}"
CONSENT = "By requesting a text or a call you confirm that this is your number and consent to receive an automated text or recorded message. Message or data rates may apply."
MARKETING = "By choosing text you agree to receive security codes and marketing messages from Shop. " + "".join(f"Under rule {i} consent is not a condition of purchase. " for i in range(14))
STOP = "Text messages related to your care, including appointments, billing and health and marketing information will be sent to number above. Message and data rates may apply. Text STOP to opt out."
_SHOW = "<script>" + _SIX_SCRIPT + """
const app = document.getElementById("app"), show = (h) => setTimeout(() => { app.innerHTML = h; }, 300);
async function send() { await api("/api/send-text", {}); show(`""" + _SIX + """`); setTimeout(six, 350); }"""
_TELL = """
const told = (what) => api("/api/told", { what }), later = (h) => setTimeout(() => { app.innerHTML = h; }, 400);
const question = `<h1>One last thing</h1><form onsubmit="told(this.p.value);later('<h1>Welcome back</h1><p>Your invoices</p>');return false"><label>What was your first pet's name?<input type="password" name="p"></label><button>Submit</button></form>`;"""
_NUMBER = '<h1>Check your phone</h1><p>Open the Acme app, and tap this number to sign in:</p><div style="font-size:48px">47</div>'
TEXT_ME = {
    # accounts.ebay.com, as seen on 2026-12-22: one document throughout, a list where only the words beside the round
    # button work, and one button whose name follows the choice.
    "ebay": '<title>Account Access - Hub Page</title><div id="app">' + _AUTH + '<button onclick="ways()">Other instant verification options</button></div>' + COMMON + _SHOW + """
function ways() { show(`<h1>Let’s verify it’s you</h1><h3>Choose a verification method:</h3>
  <div><input type="radio" name="how" aria-labelledby="a" checked><h2 id="a">Authenticator app</h2></div>
  <div><input type="radio" name="how" aria-labelledby="t" aria-describedby="td" onclick="return false"><h2 id="t" onclick="pick()">Text</h2><p id="td">We’ll text (•••) •••-••12.</p></div>
  <div><input type="radio" name="how" aria-labelledby="k" aria-describedby="kd"><h2 id="k">Call</h2><p id="kd">Call (•••) •••-••12.</p></div>
  <p id="c">""" + CONSENT + """</p><button id="go" aria-describedby="c">Verify code</button>`); }
function pick() { const go = document.getElementById("go"); document.querySelector("[aria-labelledby=t]").checked = true; go.textContent = "Text me"; go.onclick = send; }
</script>""",
    # The same page by what a screen reader is told of it, noted on 2026-12-23. How it is built is a guess: the round
    # button lies under a drawn one, in a label that also holds the number, with no space between the two.
    "ebay-2": '<title>Account Access - Hub Page</title><div id="app">' + _AUTH + '<button onclick="ways()">Other instant verification options</button></div>' + COMMON + _SHOW + """
const row = (id, name, more, terms, on) => `<label style="position:relative;display:block"><input type="radio" name="how" id="${id}" style="position:absolute;opacity:0" aria-labelledby="${id}n" aria-describedby="${id}d ${terms}" ${on}><span style="position:absolute;inset:0"></span><h2 id="${id}n">${name}</h2><p id="${id}d">${more}</p></label>`;
function ways() { show(`<h1>Let’s verify it’s you</h1><h3>Choose a verification method:</h3>` + row("a", "Authenticator app", "Use an authenticator app to generate a temporary 6-digit code", "", "checked") +
  row("t", "Text", "6xx-xxx-xx63", "c", "") + row("e", "Email", "g•••@example.com", "", "") + `<p id="c">""" + CONSENT + """</p><button id="go" aria-describedby="c">Verify code</button>`);
  setTimeout(() => { document.getElementById("t").onchange = () => setTimeout(() => { const go = document.getElementById("go"); go.textContent = "Text me"; go.onclick = send; }, 1500); }, 350); }
</script>""",
    # The terms inside the label, and a choice made as the mouse goes down, not by the click.
    "card": '<div id="app">' + _AUTH + '<button onclick="ways()">Try another way</button></div>' + COMMON + _SHOW + """
function ways() { show(`<h1>Let’s verify it’s you</h1><div><input type="radio" name="how" id="a" checked><label for="a">Authenticator app</label></div>
  <div onmousedown="pick()"><input type="radio" name="how" id="r" onclick="return false"><label for="r"><b style="display:block">Text</b><p>We’ll text you at 6xx-xxx-xx63.</p><p>""" + CONSENT + """</p></label></div>
  <button id="go">Verify code</button>`); }
function pick() { const go = document.getElementById("go"); document.getElementById("r").checked = true; go.textContent = "Text me"; go.onclick = send; }
</script>""",
    # A list of buttons, and one more question before it is sent.
    "menu": '<div id="app">' + _AUTH + '<button onclick="ways()">Try another way</button><button>I need help</button></div>' + COMMON + _SHOW + """
function ways() { show(`<h1>Choose how to verify</h1><button>Email me at g•••@example.com</button><button onclick="agree()">Text me at (•••) •••-••12</button><button>Call me at (•••) •••-••12</button><a href="/blank">Back</a>`); }
function agree() { show(`<h1>Get a text</h1><p>Message rates may apply.</p><button>Cancel</button><button onclick="send()">Continue</button>`); }
</script>""",
    # From page to page, with a plain form.
    "radios": '<h1>Two-step verification</h1><p>Enter the 6-digit code from your authenticator app.</p><form method="post" action="/r/code"><input name="code" autocomplete="one-time-code"><button>Verify</button></form><a href="/text/radios-2">Try another way</a>',
    "radios-2": """<h1>How should we reach you?</h1><form method="post" action="/api/send-text"><label><input type="radio" name="how" value="email"> Email a code</label>
<label><input type="radio" name="how" value="sms"> Send a text message to •••• 12</label><button name="next" value="/text/boxes">Send code</button></form>""",
    "boxes": f'<div id="app">{_SIX}</div>' + COMMON + "<script>" + _SIX_SCRIPT + "six();</script>",
    "boxes-kept": '<h1>Enter the code</h1><form method="post" action="/text/check"><input name="code" autocomplete="one-time-code" aria-label="Security code"><button>Verify</button></form>',
    # A shop seen on 2026-12-22: straight after the password it asks how to send a code, with more in the terms than codes.
    "ways": """<h1>Verify your identity</h1><p>Choose how to get your code.</p><form method="post" action="/api/send-text">
<div><input type="radio" name="how" id="s" value="sms"><label for="s">Text me at (•••) •••-••12</label></div><div><input type="radio" name="how" id="e" value="email" checked><label for="e">Email me at g•••@example.com</label></div>
<p>""" + MARKETING + """</p><button name="next" value="/text/boxes">Continue</button></form>""",
    # MyChart, as described on 2026-12-23: plain buttons that say neither "code" nor a number, below a heading that asks.
    "mychart": '<div id="app"><h1>Verify your identity</h1><button id="learnMore">Learn more</button><h2>How would you like to receive the code?</h2>'
    '<button type="button" onclick="send()">Text to my phone</button><button type="button">Send to my email</button><p>' + STOP + "</p><p>Terms and Conditions</p></div>" + COMMON + _SHOW + "</script>",
    # Look-alikes on pages that are not about signing in.
    "sale": "<h1>Verify your email for 10% off</h1><h2>How would you like to hear from us?</h2><button>Text to my phone</button><button>Send to my email</button><p>" + STOP + "</p>",
    "receipt": "<h1>Order placed</h1><h2>Where should we send your receipt? Use code SAVE at checkout.</h2><button>Text me</button><button>Email me</button>",
    "swap": '<div id="app">' + _AUTH + '<button id="it" onclick="send()">Text me at •••-12</button></div>' + COMMON + _SHOW + "</script>",
    "eager": '<div id="app"><h1>How would you like to receive the code?</h1><p>You agree to pay $4.99 per message.</p><div role="radio" onclick="send()">Text message to •••12</div></div>' + COMMON + _SHOW + "</script>",
    "eager-2": '<div id="app"><h1>How would you like to receive the code?</h1><label><input type="radio" onchange="send()"> Text me</label><p>You agree to pay $4.99 per message.</p><button onclick="send()"><span>Text me</span></button></div>' + COMMON + _SHOW + "</script>",
    # One step after another, each of another kind, in one document. What was given is kept on the server.
    "steps": """<div id="app"><h1>Wie sollen wir Ihnen den Code senden?</h1><form onsubmit="told(this.m.value);later(`<h1>Code eingeben</h1><form onsubmit='told(this.c.value);later(question);return false'><label>Sicherheitscode<input name=c inputmode=numeric></label><button>Weiter</button></form>`);return false">
      <label><input type="radio" name="m" value="a"> SMS an •••12</label><label><input type="radio" name="m" value="b"> SMS an •••77</label><button>Weiter</button></form></div>""" + COMMON + _SHOW + _TELL + "</script>",
    # Goes on when the test says so (home()), as when the owner taps the number in the site's own app.
    "app": '<div id="app"><h1>Check your phone</h1><p>Open the Acme app, and tap this number to sign in:</p><div style="font-size:48px">47</div><p>Expires in <span id=t>60</span> seconds</p></div>' + COMMON + _SHOW + _TELL
    + "setInterval(() => { if (window.t) t.textContent -= 1; }, 1000);</script>",
    # Between a yes given elsewhere and the box for the texted code, a page that asks for nothing. go() is the yes.
    **{f"between-{name}": f'<div id="app">{first}</div>' + COMMON + _SHOW + _TELL + """
      const code = `<h1>Enter your code</h1><p>We sent a text message to •••12.</p><form><label>Code<input name=c inputmode=numeric autocomplete=one-time-code></label><button>Verify</button></form>`;
      const go = () => { app.innerHTML = between; setTimeout(() => { app.innerHTML = code; app.querySelector("form").onsubmit = (e) => { e.preventDefault(); told(e.target.c.value); home(); }; }, 6000); };
      const between = """ + repr(between) + ";" + ("go();" if not first else "") + "</script>"
      for name, first, between in (
        ("words", _NUMBER, "<h1>Thanks</h1><p>You approved the request.</p>"),
        ("spinner", _NUMBER, "<p>Loading...</p>"),
        ("nothing", _NUMBER, ""),
        ("no-number", "<h1>Check your phone</h1><p>Open the Acme app and approve the request.</p>", "<h1>One moment please</h1>"),
        ("login", "", "<h1>One moment please</h1>"),  # right after the password
      )},
    # A link in a mail, with a clock and a button that wakes up; opened after a while.
    "link": '<div id="app"><h1>Check your inbox</h1><p>We sent a sign-in link to g•••@x.example.</p><p>Resend in <span id=t>4</span> seconds</p><button id=again disabled>Resend (4s)</button></div>' + COMMON + _SHOW + _TELL
    + """let n = 4; const tick = setInterval(() => { n -= 1; t.textContent = n; again.textContent = n > 0 ? `Resend (${n}s)` : "Resend"; again.disabled = n > 0; if (n <= 0) clearInterval(tick); }, 1000); setTimeout(() => home(), 22000);</script>""",
    # Turns every answer down but one, and shows the same again.
    "quiz": '<div id="app"></div>' + COMMON + _SHOW + _TELL + """const quiz = () => { app.innerHTML = question.replace(/onsubmit="[^"]*"/, ""); app.querySelector("form").onsubmit = (e) => { e.preventDefault(); const v = e.target.p.value; told(v); setTimeout(() => v === "Rex" ? home() : quiz(), 400); }; }; quiz();</script>""",
    # What it costs shows only once it is chosen.
    "late-terms": """<div id="app"><h1>How should we send your code?</h1><form onsubmit="told(this.m.value);later('<h1>Welcome back</h1>');return false"><label><input type="radio" name="m" value="a" onchange="late.textContent='Your account will be charged 49 dollars every month.'"> Text •••12</label>
      <label><input type="radio" name="m" value="b"> Text •••77</label><p id="late"></p><button>Continue</button></form></div>""" + COMMON + _SHOW + _TELL + "</script>",
    "dead": '<div id="app"><h1>Trust this device?</h1><button>Yes, trust it</button><button>Not now</button></div>' + COMMON,
    # The answer would end up in the address.
    "in-address": '<h1>Verify your identity</h1><form action="/blank"><label>First pet?<input name="a"></label><button>Continue</button></form>',
    # The next page is there, but takes its time to finish loading.
    "then-slow": '<h1>Verify your identity</h1><form method="post" action="/text/still-loading"><label>First pet?<input name="a"></label><button>Continue</button></form>',
    "still-loading": '<h1>Welcome back</h1><p>Your orders are below.</p><img src="/slow" alt="">',
    # Two numbers: which one is for the person to say.
    "two": _AUTH + "<button>Text me at •••-12</button><button>Text me at •••-34</button>",
    "none": _AUTH + '<button>I need help</button><a href="https://example.com/text">Get a text message</a><button>Text size</button>',
}


def digits(kind: str) -> str:
    if kind == "ebay":
        return EBAY
    row = "".join(
        _BOX[kind].format(i=i, off=" disabled" if i else "", first=' maxlength="1"' if i else ' maxlength="6" autocomplete="one-time-code"')
        for i in range(6)
    )
    return (
        '<h1>Verify it is you</h1><p>Enter the code from your authenticator app.</p>'
        f'<form method="post" action="/r/code"><div>{row}</div><input type="hidden" name="code"><button id="ok" disabled>Continue</button></form>'
        + _ROW_SCRIPT % kind
    )


# A single-page app: no <form>, the page keeps its own copy of what was typed (as React does), the
# button wakes up a moment after both are there, and the code goes off by itself on the sixth digit.
SPA = COMMON + """<header><button>Menu</button> <input type="search" placeholder="Search"></header><div id="app"></div><script>
const app = document.getElementById("app"), state = { user: "", pass: "" };
setTimeout(() => {
  app.innerHTML = `<h1>Log in</h1><div class="row"><label>Email or username <input id="u" type="text"></label></div>
    <div class="row"><label>Password <input id="p" type="password"></label><button id="eye" aria-label="Show password">show</button></div>
    <div class="row"><button id="google">Continue with Google</button></div><div class="row"><button id="go" disabled>Log in</button></div>
    <a href="#">Forgot password?</a>`;
  const go = document.getElementById("go"), wake = () => setTimeout(() => { go.disabled = !(state.user && state.pass); }, 60);
  document.getElementById("u").addEventListener("input", (e) => { state.user = e.target.value; wake(); });
  document.getElementById("p").addEventListener("input", (e) => { state.pass = e.target.value; wake(); });
  document.getElementById("eye").onclick = () => { document.getElementById("p").type = "text"; };
  document.getElementById("google").onclick = () => { document.title = "went to google"; };
  go.onclick = async () => {
    go.disabled = true;
    const r = await api("/api/login", { username: state.user, password: state.pass });
    if (!r.ok) { app.insertAdjacentHTML("beforeend", "<p role=alert>Wrong username or password</p>"); return; }
    app.innerHTML = `%s`;
    const boxes = [...document.querySelectorAll("#code input")];
    boxes.forEach((b, i) => b.addEventListener("input", async () => {
      if (b.value && boxes[i + 1]) boxes[i + 1].focus();
      const code = boxes.map((x) => x.value).join("");
      if (code.length === 6) { const r = await api("/api/code", { code }); if (r.ok) home(); else document.title = "bad code"; }
    }));
  };
}, 300);</script>""" % SIX_BOXES

# Name first, then the password in the same page: the first step stays in the document, hidden.
STEPS = COMMON + """<div id="app"><form id="one"><h1>Sign in</h1><input type="text" name="identifier" autocomplete="username"><button>Next</button></form>
<form id="two" style="display:none"><h1>Welcome</h1><input type="password" name="credential" autocomplete="current-password">
<label><input type="checkbox"> Keep me signed in</label><button type="submit">Sign in</button></form></div><script>
document.getElementById("one").onsubmit = (e) => { e.preventDefault(); setTimeout(() => {
  document.getElementById("one").style.display = "none"; document.getElementById("two").style.display = ""; }, 900); };
document.getElementById("two").onsubmit = async (e) => { e.preventDefault();
  const r = await api("/api/login?whole", { username: document.querySelector("[name=identifier]").value, password: document.querySelector("[name=credential]").value });
  if (r.ok) home(); else document.title = "refused"; };</script>"""

# The same over separate pages and redirects.
R_NAME = """<h1>Sign in</h1><form method="post" action="/r/name"><input name="login" type="text" autocomplete="username"><button>Continue</button></form>"""
R_PASS = """<h1>Enter your password</h1><form method="post" action="/r/pass"><input type="hidden" name="login" value="%s">
<input name="password" type="password"><button>Sign in</button></form>"""

# A form with things in the way: a submit-type "Show" button first, single sign-on buttons, a trap
# field no person sees, a sign-up box beside it, and a server that wants to know which button was pressed.
BUSY = """<form action="/subscribe"><input type="email" name="newsletter" placeholder="Your email"><button>Subscribe</button></form>
<form method="post" action="/busy"><h1>Sign in</h1>
<input name="user_url" style="position:absolute;left:-9999px" tabindex="-1"><input name="login" type="text">
<input name="password" type="password"><button onclick="event.preventDefault(); this.form.password.type = 'text'">Show</button>
<button name="with" value="sso">Sign in with SSO</button><button name="action" value="login">Sign in</button>
<button name="action" value="reset">Forgot password</button></form>"""

# Field names no list has, and nothing else to go by but the placeholder (saucedemo.com's shape).
SAUCE = """<form method="post" action="/plain"><input class="input_error form_input" placeholder="Username" type="text" data-test="username" id="user-name" name="user-name">
<input placeholder="Password" type="password" name="password" id="password"><input type="submit" id="login-button" value="Login"></form>"""

FRAMED = """<h1>Shop</h1><p>Please sign in to continue</p><iframe src="/framed/form" width="400" height="200"></iframe>"""
# The name box belongs to the form without being inside it.
OUTSIDE = """<h1>Sign in</h1><div><input name="username" form="login"></div><form id="login" method="post" action="/plain">
<input name="password" type="password"><button>Sign in</button></form>"""
# Everything on one form: the person has typed the name and password, and wants the code.
TOGETHER = """<h1>Sign in</h1><form method="post" action="/together"><input name="username"><input name="password" type="password">
<label>Authenticator code <input name="code" autocomplete="one-time-code" inputmode="numeric"></label><button>Sign in</button></form>"""

# The password here, the code on another address of the same site (site.code_at), as eBay does it.
FAR = """<h1>Sign in</h1><form method="post" action="/far"><input name="username"><input name="password" type="password"><button>Sign in</button></form>"""

FRAMED_FORM = """<form method="post" action="/plain" target="_top"><input name="username"><input name="password" type="password"><button>Sign in</button></form>"""

# Web components: the fields live in shadow trees, one of them closed.
SHADOW = COMMON + """<div id="app"><login-card></login-card></div><script>
customElements.define("text-field", class extends HTMLElement { connectedCallback() {
  const r = this.attachShadow({ mode: "open" }); r.innerHTML = `<input name="${this.getAttribute("name")}" type="${this.getAttribute("type")}">`; this.box = r.firstChild; } });
customElements.define("login-card", class extends HTMLElement { connectedCallback() {
  const r = this.attachShadow({ mode: "%s" });
  r.innerHTML = `<h1>Sign in</h1><text-field name="username" type="text"></text-field><text-field name="password" type="password"></text-field><button>Sign in</button>`;
  r.querySelector("button").onclick = async () => { const [u, p] = [...r.querySelectorAll("text-field")].map((f) => f.box.value);
    const a = await api("/api/login?whole", { username: u, password: p }); if (a.ok) home(); }; } });</script>"""

# The session is a token in localStorage, not a cookie, and the signed-out page asks for the name only.
TOKEN = COMMON + """<div id="app">Loading...</div><script>
const app = document.getElementById("app");
const ask = () => { app.innerHTML = `<h1>Sign in to Tokens</h1><form><input name="email" type="text" autocomplete="username"><button>Continue</button></form>`;
  app.querySelector("form").onsubmit = (e) => { e.preventDefault(); const username = app.querySelector("input").value;
    app.innerHTML = `<h1>Sign in to Tokens</h1><form><input name="password" type="password"><button>Sign in</button></form>`;
    app.querySelector("form").onsubmit = async (e) => { e.preventDefault();
      const r = await api("/api/token", { username, password: app.querySelector("input").value });
      if (r.ok) { localStorage.setItem("access_token", r.token); show(); } else ask(); }; }; };
const show = async () => { const r = await api("/api/me", { token: localStorage.getItem("access_token") }); setTimeout(() => r.ok ? home() : ask(), 400); };
show();</script>"""

# A passkey page that asks as it loads (conditional mediation: the browser offers the passkey in the
# name box's autofill), and has no passkey button at all.
CONDITIONAL = COMMON + PASSKEY.split("</button>", 2)[2].replace("async function login()", "async function unused()") + """<div id="app"><h1>Sign in</h1>
<form onsubmit="return false"><input name="email" type="text" autocomplete="username webauthn"><button>Next</button></form></div><script>
(async () => { try {
  const a = await navigator.credentials.get({ mediation: "conditional", signal: new AbortController().signal,
    publicKey: { challenge, rpId: "localhost", userVerification: "preferred" } });
  window.assertion = { id: a.id, authData: b64(a.response.authenticatorData), signature: b64(a.response.signature), clientDataJSON: b64(a.response.clientDataJSON) };
  document.title = "asserted"; home();
} catch (e) { document.title = "error:" + e.name; } })();</script>"""

CODE_FORM = """<h1>Verify it's you</h1><p>Open your authenticator app and enter the code.</p><a href="#">Send me an SMS instead</a>
<form method="post" action="/r/code"><input name="answer" type="tel" autocomplete="off" aria-label="Security code"><button>Verify</button></form>"""
# The code page of a shop seen on 2026-12-22: it ticks "trust this device" for you.
TRUSTING = CODE_FORM.replace("<button>", '<label><input type="checkbox" name="trust" value="yes" checked> Trust this device for 30 days</label>'
                             '<label><input type="checkbox" name="terms" value="yes" checked> I agree to the terms</label><button>')
# Signed in, with a box where whatever is typed is published: a code must never end up there.
HOME = """<h1>Welcome back</h1><p>Your invoices</p><nav><a href='#a'>Overview</a> <a href='#b'>Orders</a> <a href='#c'>Messages</a> <a href='#d'>Payments</a> <a href='#e'>Reports</a></nav><a href='/logout'>Sign out</a><form method="post" action="/message"><input name="body" placeholder="Write a message"><button>Post</button></form>"""

# What a site shows after it was sent a password, with no box on it. "ebay": the title and words seen on 2026-12-22.
AFTER = {
    "ebay": ("<title>Error Page</title><p>Please go back and try again.</p>",),
    "heading": ("<title>Shop</title><h2>Something went wrong</h2><p>Try later.</p>",),
    "status": ("<title>Shop</title><p>Hmm.</p>", 503),
    "fine": ("<title>Error tracking | Shop</title><h1>Your projects</h1><p>Sorry: 3 new.</p>",),
    "frame": ('<title>Shop</title><h1>Your projects</h1><iframe src="/refused"></iframe>',),
}


class RealSite:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.sessions: set[str] = set()
        self.tokens: set[str] = set()
        self.code_at = ""  # another address of this site, where /far sends a good password for the code
        self.code_page = "/digits/ebay"
        self.texts: list[str] = []  # each time the site was told to text a code, and how
        self.clock = ""  # put before every page: Rig has the pages' own timers keep step with the rest (quick.py)
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, body: str, status: int = 200, headers: dict | None = None, kind: str = "text/html; charset=utf-8"):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Cache-Control", "no-store")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body.encode())

            def _page(self, body: str):
                self._reply(f"<!doctype html>{site.clock}<title>t</title>{body}")

            def _go(self, where: str, cookie: str | None = None):
                self._reply("", 303, {"Location": where, **({"Set-Cookie": cookie} if cookie else {})})

            def _json(self, value: dict, cookie: str | None = None):
                self._reply(json.dumps(value), 200, {"Set-Cookie": cookie} if cookie else None, "application/json")

            def _signed_in(self) -> bool:
                jar = SimpleCookie(self.headers.get("Cookie", ""))
                return "sid" in jar and jar["sid"].value in site.sessions

            def _new_session(self) -> str:
                sid = secrets.token_urlsafe(12)
                site.sessions.add(sid)
                return f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"

            def do_GET(self):
                path = urlsplit(self.path).path
                if path == "/stall":  # an embedded script that never arrives
                    return time.sleep(s(30) if site.clock else 30)
                if path == "/slow":
                    time.sleep(s(5) if site.clock else 5)
                    return self._reply("", 404)
                if path == "/stalled":
                    return self._page(FRAMED_FORM + f'<iframe src="http://127.0.0.1:{site.port}/stalling"></iframe>')
                if path == "/stalling":
                    return self._page('<script src="/stall"></script>')
                pages = {
                    "/spa": SPA, "/steps": STEPS, "/framed": FRAMED, "/busy": BUSY, "/sauce": SAUCE, "/outside": OUTSIDE, "/together": TOGETHER, "/far": FAR, "/plain-form": FAR.replace("/far", "/plain"), "/nameless": '<form method="post" action="/plain"><p>Hello</p><input name="password" type="password"><button>Sign in</button></form>', "/shadow": SHADOW % "open", "/shadow-closed": SHADOW % "closed",
                    "/trusting": TRUSTING, "/r/name": R_NAME, "/r/code": CODE_FORM,
                }
                if path == "/refused":
                    return self._reply("<title>Error Page | Shop</title><h1>SORRY</h1><p>Something went wrong on our end</p>", 403)
                if path.startswith("/after/"):  # where a good password led, and not where one wanted to be
                    return self._reply(*AFTER[path.rsplit("/", 1)[1]]) if self._signed_in() else self._page(FAR.replace("/far", path))
                if path.startswith("/digits/") and not self._signed_in():
                    return self._page(digits(path.rsplit("/", 1)[1]))
                if path.startswith("/text/") and not self._signed_in():
                    return self._page(TEXT_ME[path.rsplit("/", 1)[1]])
                if path in ("/framed/form", "/token", "/conditional", "/blank"):
                    return self._page({"/framed/form": FRAMED_FORM, "/token": TOKEN, "/conditional": CONDITIONAL, "/blank": ""}[path])
                if path == "/api/told":
                    return self._json({})
                if path == "/r/invoices" and not self._signed_in():
                    return self._go("/r/name")
                if path.startswith("/r/pass"):
                    return self._page(R_PASS % path.rsplit("/", 1)[1])
                if self._signed_in() or path not in pages:
                    return self._page(HOME if self._signed_in() else "<p>Nothing here</p>")
                self._page(pages[path])

            def do_POST(self):
                url = urlsplit(self.path)
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                form = json.loads(raw) if "json" in self.headers.get("Content-Type", "") else {k: v[0] for k, v in parse_qs(raw).items()}
                site.posts.append((url.path, form))
                name = form.get("username", form.get("login", form.get("user-name")))
                known = name == USERNAME and form.get("password") == PASSWORD
                code_ok = totp(SEED) in (form.get("code"), form.get("answer"))
                if url.path.startswith("/after/"):
                    return self._go(url.path, self._new_session() if known else None)
                match url.path:
                    case "/api/login":
                        return self._json({"ok": known}, self._new_session() if known and url.query == "whole" else None)
                    case "/api/code":
                        return self._json({"ok": code_ok}, self._new_session() if code_ok else None)
                    case "/api/token":
                        token = secrets.token_urlsafe(12)
                        if known:
                            site.tokens.add(token)
                        return self._json({"ok": known, "token": token})
                    case "/api/me":
                        site.posts.pop()  # not a sign-in attempt
                        return self._json({"ok": form.get("token") in site.tokens})
                    case "/r/name":
                        return self._go(f"/r/pass/{name}")
                    case "/r/pass":
                        return self._go("/r/code" if known else "/r/name")
                    case "/r/code":
                        return self._go("/r/invoices" if code_ok else "/r/code", self._new_session() if code_ok else None)
                    case "/api/send-text":
                        site.texts.append(form.get("how", ""))
                        return self._go("/text/boxes") if form.get("next") else self._json({"ok": True}, None)
                    case "/text/still-loading":
                        return self._go("/text/still-loading")
                    case "/text/check":
                        ok = form.get("code") == TEXTED
                        return self._go("/text/boxes-kept", self._new_session() if ok else None)
                    case "/api/texted":
                        ok = bool(site.texts) and form.get("code") == TEXTED
                        return self._json({"ok": ok}, self._new_session() if ok else None)
                    case "/far":
                        return self._go(f"{site.code_at}{site.code_page}" if known else "/far")
                    case "/together":
                        return self._go("/r/invoices" if known and code_ok else "/together", self._new_session() if known and code_ok else None)
                    case "/busy" | "/plain":
                        good = known and (url.path == "/plain" or (form.get("action") == "login" and not form.get("user_url")))
                        return self._go("/r/invoices" if good else url.path, self._new_session() if good else None)
                self._page("not found")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://localhost:{self.port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def attempts(self) -> list[str]:
        """Where a password or a code was sent, in order."""
        return [path for path, form in self.posts if form.get("password") or form.get("code") or form.get("answer")]

    def close(self) -> None:
        self._server.shutdown()

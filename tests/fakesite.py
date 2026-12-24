"""A tiny fake website with a password + TOTP login and a passkey page.

Runs on localhost in a thread. It records what was posted to it so tests can
assert that nothing was typed when it should not have been.
"""

from __future__ import annotations

import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from agent_auth.auth.totp import totp
from agent_auth.vault.base import Secret, TotpSeed

USERNAME, PASSWORD = "gabriel", "correct horse battery staple"
SEED = TotpSeed(Secret("JBSWY3DPEHPK3PXP"))

LOGIN = """<h1>Sign in</h1><form method="post" action="/login">
<input name="username" autocomplete="username"><input name="password" type="password">
<button>Sign in</button></form>"""
TOTP = """<h1>Two-factor</h1><p>Enter the code from your authenticator app.</p>
<form method="post" action="/login/totp"><input name="otp" autocomplete="one-time-code" inputmode="numeric">
<button>Verify</button></form>"""
HOME = "<h1>Welcome back</h1><p>Dashboard</p><nav><a href='#a'>Overview</a> <a href='#b'>Orders</a> <a href='#c'>Messages</a> <a href='#d'>Payments</a> <a href='#e'>Reports</a></nav><a href='/logout'>Sign out</a>"
PASSKEY = """<h1>Passkeys</h1>
<button id="register" onclick="register()">Add a passkey</button>
<button id="login" onclick="login()">Sign in with a passkey</button>
<script>
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const challenge = Uint8Array.from("0123456789abcdef0123456789abcdef", c => c.charCodeAt(0));
async function register() {
  try {
    const cred = await navigator.credentials.create({publicKey: {
      challenge, rp: {name: "Test site", id: "localhost"},
      user: {id: Uint8Array.from([1, 2, 3, 4]), name: "gabriel", displayName: "Gabriel"},
      pubKeyCredParams: [{type: "public-key", alg: -7}],
      authenticatorSelection: {residentKey: "required", userVerification: "required"},
    }});
    window.registration = {
      id: cred.id, isCredential: cred instanceof PublicKeyCredential, publicKey: b64(cred.response.getPublicKey()),
      attestationObject: b64(cred.response.attestationObject), clientDataJSON: b64(cred.response.clientDataJSON),
      json: cred.toJSON(),
    };
    document.title = "registered";
  } catch (e) { document.title = "error:" + e.name; }
}
async function login() {
  try {
    const a = await navigator.credentials.get({publicKey: {challenge, rpId: "localhost", userVerification: "required"}});
    window.assertion = {
      id: a.id, authData: b64(a.response.authenticatorData), signature: b64(a.response.signature),
      clientDataJSON: b64(a.response.clientDataJSON), userHandle: b64(a.response.userHandle),
      isCredential: a instanceof PublicKeyCredential, json: a.toJSON(),
    };
    document.title = "asserted";
  } catch (e) { document.title = "error:" + e.name; }
}
</script>"""


# A passkey-first sign-in page of the kind webauthn.io shows: a name box and a
# button whose label says nothing about passkeys.
PASSKEY_LOGIN = (
    """<h1>Sign in</h1><input id="input-email" type="text" placeholder="example_username">
<button onclick="go()">Authenticate</button><button onclick="register()">Register</button>
<script>async function go() {
  if (!document.getElementById("input-email").value) { document.title = "error:no-username"; return; }
  await login();
  // ?slow: the site takes a while to check the signature, as real ones do.
  if (document.title === "asserted") setTimeout(() => { location = "/home"; }, location.search ? 2500 : 0); }</script>"""
    + PASSKEY.split("</button>", 2)[2]
)


# A page that arrives empty and draws its login form with JavaScript a moment
# later, at an address that does not look like a login page.
LATE = (
    """<div id="app"></div><script>setTimeout(() => { document.getElementById("app").innerHTML = %r; }, 1200);</script>"""
    % LOGIN
)


# Identifier-first, in place: the name box stays, and the password box is
# added beside it a few seconds after the name is submitted.
REVEAL = """<h1>Sign in</h1><form method="post" action="/login" onsubmit="return go()">
<input name="username" autocomplete="username"><button>Next</button></form>
<script>function go() {
  const form = document.forms[0];
  if (form.password) return true;
  setTimeout(() => { const p = document.createElement("input"); p.name = "password"; p.type = "password"; form.appendChild(p); }, 2500);
  return false; }</script>"""


class Site:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.sessions: set[str] = set()  # session ids this site issued
        self.require_session = False  # True: /home is behind the login too
        self.reject_sessions = False  # True: a session works for one page only, as if tied to the browser that made it
        self.clock = ""  # put before every page: Rig has the pages' own timers keep step with the rest (quick.py)
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, body: str, status: int = 200, location: str | None = None):
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f"<!doctype html>{site.clock}<title>t</title>{body}".encode())

            def _signed_in(self) -> bool:
                jar = SimpleCookie(self.headers.get("Cookie", ""))
                sid = jar["sid"].value if "sid" in jar else None
                if sid not in site.sessions:
                    return False
                if site.reject_sessions:
                    # Good for the first page after sign-in only, in the browser that signed in:
                    # a stand-in for a site that ties a session to that browser.
                    site.sessions.discard(sid)
                return True

            def do_GET(self):
                pages = {"/login": LOGIN, "/login/totp": TOTP, "/home": HOME, "/passkey": PASSKEY, "/signin": PASSKEY_LOGIN, "/app": LATE, "/reveal": REVEAL, "/blank": ""}
                path = self.path.split("?")[0]
                if path == "/account":
                    # A page behind the login: its content with a session, the sign-in form without one.
                    return self._send(HOME if self._signed_in() else LOGIN)
                if path == "/home" and site.require_session and not self._signed_in():
                    return self._send(LOGIN)
                self._send(pages.get(path, "not found"))

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                site.posts.append((self.path, form))
                if self.path == "/login":
                    ok = form.get("username") == USERNAME and form.get("password") == PASSWORD
                    self._send("", 303, "/login/totp" if ok else "/login")
                elif self.path == "/login/totp":
                    if form.get("otp") != totp(SEED):
                        return self._send("", 303, "/login/totp")
                    sid = secrets.token_urlsafe(12)
                    site.sessions.add(sid)
                    self.send_response(303)
                    self.send_header("Location", "/home")
                    self.send_header("Set-Cookie", f"sid={sid}; Path=/; HttpOnly; SameSite=Lax")
                    self.send_header("Set-Cookie", "theme=dark; Path=/")
                    self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://localhost:{self.port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()

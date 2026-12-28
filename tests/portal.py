"""A patient-portal kind of site: it takes the password, then asks how to send a code, at an address and in words of its own.

Built after what a real portal did (2026-12-23): the page after the password has nothing to fill in, only two buttons.
Which one is pressed, and the codes that come, are recorded, so a test can tell who did what.
"""

from __future__ import annotations

import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from fakesite import LOGIN, PASSWORD, USERNAME

WAYS = """<title>Portal - Extra Security Required</title><h1>Verify your identity</h1>
<p>We need to make sure it is really you. How would you like to receive your security code?</p>
<form method="post" action="/Authentication/SecondaryValidation/send">
<button name="way" value="text">Text to my phone</button><button name="way" value="email">Send to my email</button></form>
<a href="/Authentication/Logout">Log out</a><footer><a href="/contact">Email us</a></footer>"""
BY_MAIL = WAYS.replace('<button name="way" value="text">Text to my phone</button>', "")
# A way that costs money: never put to the phone as a step of a sign-in, and nobody chooses it for them.
FOR_MONEY = WAYS.replace('<button name="way" value="text">Text to my phone</button>', "").replace("Send to my email", "Send a security code for $5")
CODE = """<title>Portal - Extra Security Required</title><h1>Verify your identity</h1>
<p>We sent a code by {way}. Enter it below.</p>
<form method="post" action="/Authentication/SecondaryValidation/check"><input name="code" autocomplete="one-time-code">
<label><input type="checkbox" name="remember"> Remember this device</label><button>Verify</button></form>"""
HOME = """<title>Portal - Home</title><h1>Your health at a glance</h1><p>No new messages.</p>
<nav><a href="#v">Visits</a> <a href="#m">Messages</a> <a href="#t">Test results</a> <a href="#r">Medications</a> <a href="#b">Billing</a></nav>
<nav hidden><a href="/Authentication/Logout">Log out</a></nav>"""
QUIET = "<title>Portal</title><h1>Your health at a glance</h1><p>No new messages.</p>"


class Portal:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.half: set[str] = set()  # took the password, waits for the code
        self.full: set[str] = set()
        self.code = "482913"
        self.answer = "Rex the dog"
        self.home = HOME
        self.second_step = True
        self.ways = WAYS
        self.yes = False  # the owner's, in the site's own app, where a code is wanted after it
        self.clock = ""  # put before every page: Rig has the pages' own timers keep step with the rest (quick.py)
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, body: str = "", status: int = 200, **headers):
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                self.wfile.write(f"<!doctype html>{site.clock}{body}".encode())

            @property
            def _sid(self) -> str:
                jar = SimpleCookie(self.headers.get("Cookie", ""))
                return jar["portal"].value if "portal" in jar else ""

            def do_GET(self):
                path = self.path.split("?")[0]
                if path in ("/", "/home", "/login"):
                    if self._sid in site.full:
                        return self._send(site.home)
                    return self._send(LOGIN)
                if path == "/Authentication/SecondaryValidation" and self._sid in site.half:
                    return self._send(site.ways)
                if path == "/Authentication/SecondaryValidation/code" and self._sid in site.half:
                    return self._send(CODE.format(way="text message" if site.sent()[-1] == "text" else "e-mail"))
                if path == "/yes":
                    return self._send_text("yes" if site.yes else "no")
                if path == "/approved":
                    return self._send_text("yes" if self._sid in site.full else "no")
                self._send("", 303, Location="/login")

            def _send_text(self, text: str):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(text.encode())

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                site.posts.append((self.path, form))
                if self.path == "/login":
                    if (form.get("username"), form.get("password")) != (USERNAME, PASSWORD):
                        return self._send("", 303, Location="/login")
                    sid = secrets.token_urlsafe(12)
                    (site.half if site.second_step else site.full).add(sid)
                    to = "/Authentication/SecondaryValidation" if site.second_step else "/home"
                    return self._send("", 303, Location=to, Set_Cookie=f"portal={sid}; Path=/; HttpOnly")
                if self._sid not in site.half:
                    return self._send("", 303, Location="/login")
                if self.path.endswith("/send"):
                    return self._send("", 303, Location="/Authentication/SecondaryValidation/code")
                right = form.get("answer") == site.answer if "answer" in form else self.path.endswith("/ok") or form.get("code") == site.code
                if "answer" in form and not right:
                    return self._send(site.ways + "<p>That answer is wrong. Try again.</p>")
                if not right:
                    return self._send("", 303, Location="/Authentication/SecondaryValidation/code")
                site.half.discard(self._sid)
                sid = secrets.token_urlsafe(12)
                site.full.add(sid)
                self._send("", 303, Location="/home", Set_Cookie=f"portal={sid}; Path=/; HttpOnly")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://localhost:{self.port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def approve_all(self) -> None:
        """The owner said yes in the site's own app."""
        self.full |= self.half
        self.half.clear()

    def sent(self) -> list[str]:
        """The ways a code was asked to be sent, in order."""
        return [form.get("way", "") for path, form in self.posts if path.endswith("/send")]

    def close(self) -> None:
        self._server.shutdown()

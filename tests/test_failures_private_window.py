"""The sign-in in the extension's Incognito window, where the site or the surroundings do not play along.

A site on several hosts is in test_failures_private_window_hosts.py. Two halves: sites in other shapes than the plain one of test_private_window.py, and something going away at each stage.
Every case ends in `ending`, which holds what was said against what is true: the ordinary tab, the phone, the windows
that are open, and how often a password or a code reached the site. With $FAILURE_LOG set, each ending is written there.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import threading
import time

import pytest

from agent_auth.approvals.models import SignedFillRequest, Verdict
from agent_auth.auth.totp import totp
from failure_rig import titled, until
from fakesite import LOGIN, PASSWORD, SEED, USERNAME
from portal import HOME
from quick import s
from test_extension_e2e import _SKIP
from test_private_window import THEIRS, PrivateRig, turned_away
from test_site_kinds import DIGITS

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]
WAITING = ("Asking for", "Waiting for")
IN = "Your health"
HOLDS_S = max(2.5, s(6))  # how long the site sits on the password at the stage "site": time to break something meanwhile


# What is wrong today, by the test that shows it. Strict: once one is put right, its test says so.
class Rig(PrivateRig):
    def fresh(self):
        if not self.alive():
            self.reopen()
        self.answers_down()
        super().fresh()
        self.page.evaluate("localStorage.clear()")
        self.passwords: list[tuple[str, str]] = []  # (path, password) as the site got them from the person's Chrome
        self.typed: list[str] = []  # the codes, the same
        self.pressed_at = 0.0
        self.home_url = ""  # where to see whether the tab is signed in, if that is not /home
        self.serve({})
        return self

    def answers_down(self):
        """Nothing of the last test is still being worked on: no window, no request."""
        until(lambda: not self.private(), 30, "the last test's window to be gone")

    def alive(self) -> bool:
        try:
            return self.ext_page.evaluate("1") == 1
        except Exception:
            return False

    def reopen(self):
        self.stop_restarted_daemons()
        try:
            self.context.close()
        except Exception:
            pass
        self.open_chrome()
        if not self.ext_page.evaluate("chrome.extension.isAllowedIncognitoAccess()"):
            self.allow(True)

    # -- the site

    def serve(self, routes: dict, first=None):
        """`routes`: "GET /path" to a function of the handler (and the posted form), or to the page itself. The rest is Portal's."""
        site = self.site
        passwords, typed = self.passwords, self.typed  # of this test, should an answer be so late that the next has begun

        def note(path, form):
            if form.get("password"):
                passwords.append((path, form["password"]))
            if form.get("code"):
                typed.append(form["code"])

        self.note = note

        def hook(method, path, h):
            if turned_away(method, path, h):
                return True
            if first and first(method, path, h):
                return True
            route = routes.get(f"{method} {path.split('?')[0]}")
            form = {}
            if method == "POST" and route is not None:
                form = self.read(h)
                note(path, form)
            if route is None:
                if method == "POST":
                    note(path, self.peek(h))
                return False
            if isinstance(route, str):
                h._send(route)
            else:
                route(h, form) if method == "POST" else route(h)
            return True

        site.hook = hook

    def read(self, h) -> dict:
        from urllib.parse import parse_qs

        raw = h.rfile.read(int(h.headers["Content-Length"])).decode()
        return json.loads(raw) if "json" in h.headers.get("Content-Type", "") else {k: v[0] for k, v in parse_qs(raw).items()}

    def peek(self, h) -> dict:
        """What Portal is about to read, read and put back."""
        import io

        raw = h.rfile.read(int(h.headers["Content-Length"]))
        from urllib.parse import parse_qs

        h.rfile = io.BytesIO(raw)
        return {k: v[0] for k, v in parse_qs(raw.decode()).items()}

    def grant(self, h, to="/home", **more):
        sid = secrets.token_urlsafe(12)
        self.site.full.add(sid)
        h._send("", 303, Location=to, Set_Cookie=f"portal={sid}; Path=/; HttpOnly", **more)

    def is_in(self, h) -> bool:
        return h._sid in self.site.full

    # -- the phone

    def answer(self, account="work", codes=None, page=None, within=110, before=None, on_ask=None):
        """Press, answer whatever the phone is asked, and return how it ended."""
        self.pressed_at = time.time()
        page = page or self.press(account=account)
        return self.answer_all(page, codes, within, before)

    def answer_all(self, page, codes=None, within=110, before=None, seen=()):
        self.asked_for: list[list[str]] = []
        seen, ends, codes = set(seen), time.time() + within, iter(codes or [self.site.code] * 9)
        while time.time() < ends:
            said = self.said(page)
            if said and not said.startswith(WAITING):
                return said
            for waiting in self.waiting():
                if waiting["request"].get("kind") != "browser_fill":  # agent-auth's own browser is still trying: the ordinary hand-over comes first
                    if waiting["request"]["id"] not in seen:
                        seen.add(self.phone_answers_session().request.id)
                    continue
                signed = SignedFillRequest.model_validate(waiting)
                if signed.request.id in seen:
                    continue
                seen.add(signed.request.id)
                kinds = [m.value for m in signed.request.methods]
                self.asked_for.append(kinds)
                assert "in a private window" in signed.request.reason
                if before:
                    before(signed)
                if kinds != ["otp"]:
                    self.fills(signed, verdict=Verdict.APPROVE)
                elif signed.request.text_offer:
                    self.fills(signed, text_instead=True)
                else:
                    self.fills(signed, otp=next(codes))
            time.sleep(0.2)
        self.write("NEVER ENDED: " + self.said(page))
        raise AssertionError(f"never ended in {within} s: {self.said(page)}")

    def waiting(self) -> list[dict]:
        return [w["envelope"] for w in self.relay.get(f"/v1/mailboxes/{self.mailbox}/requests").json()["requests"]]

    # -- what is true

    def write(self, said, **more):
        if out := os.environ.get("FAILURE_LOG"):
            with open(out, "a") as f:
                f.write(json.dumps({"case": os.environ.get("PYTEST_CURRENT_TEST", "").split("::")[-1].split(" ")[0], "s": round(time.time() - self.pressed_at, 1), "said": said.replace(self.site.origin, "SITE"),
                                    "asked": getattr(self, "asked_for", None), "passwords": len(self.passwords), "codes": self.typed, **more}, ensure_ascii=False) + "\n")

    def really_in(self) -> bool:
        """Whether the ordinary tab is signed in: as it stands, and after going to the site afresh."""
        if self.page.is_closed():
            self.page = self.context.new_page()
        elif IN in self.page.inner_text("body"):
            return True
        self.page.goto(self.home_url or f"{self.site.origin}/home")
        self.page.wait_for_timeout(700)
        return IN in self.page.inner_text("body")

    def ending(self, said, *words, signed_in=None, passwords=1):
        took = time.time() - self.pressed_at
        self.pressed_at_end = took
        if any(end in said for end in (": rejected.", ": denied.")):
            # The broker says these itself, the moment the phone's answer is in. The extension hears it too, and only then closes the window.
            until(lambda: not self.private(), 10, "the window to be closed after the phone's answer")
        left, windows = self.pending_ids(), self.private()
        shown = "closed" if self.page.is_closed() else self.page.inner_text("body")[:60]
        true = self.really_in()
        self.pressed_at = time.time() - took
        self.write(said, truly="in" if true else "out", tab=shown, phone=len(left), windows=windows)
        assert left == [], f"left on the phone; said: {said}"
        assert windows == [], f"left open; said: {said}"
        claims = ": signed in." in said
        assert not (claims and not true), f"said to be signed in, and is not: {said}"
        assert not (any(w in said for w in ("Nothing is signed in", "It is not signed in", "Not signed in")) and true), f"said not to be signed in, and is: {said}"
        assert len(self.passwords) <= passwords, f"the password was sent {len(self.passwords)} times"
        assert len(self.typed) == len(set(self.typed)), f"a code was sent twice: {self.typed}"
        assert PASSWORD not in "".join(self.sent_in_the_tab)
        for word in words:
            assert word in said, said
        if signed_in is not None:
            assert (claims, true) == (signed_in, signed_in), f"signed in: {true}; said: {said}"
        assert self.in_the_jar() == 0

    def in_the_jar(self) -> int:
        """Cookies that a new Incognito window begins with."""
        return self.ext_page.evaluate("""() => chrome.windows.create({ incognito: true, url: "about:blank" }).then(async (w) => {
            const store = (await chrome.cookies.getAllCookieStores()).find((s) => s.tabIds.includes(w.tabs[0].id));
            const left = store ? await chrome.cookies.getAll({ storeId: store.id }) : [];
            await chrome.windows.remove(w.id);
            return left.length; })""")

    def next_press_works(self, page=None):
        """The plain site again, from a fresh look, right away. What the first further press said, if that was no sign-in."""
        self.site.reset()
        self.passwords, self.typed = [], []
        self.serve({})
        self.site.second_step = False
        if self.page.is_closed():
            self.page = self.context.new_page()
        self.context.clear_cookies()
        self.page.goto(f"{self.site.origin}/login")
        said = self.answer(within=100)
        self.write("NEXT PRESS: " + said)
        assert ": signed in." in said and self.really_in(), f"the next press: {said}"
        until(lambda: not self.private() and not self.pending_ids(), 10, "nothing to be left of the next press")


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("failures-private"))
        r.allow(True)
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared, request):
    yield shared.fresh()
    shared.done()


# -- sites in other shapes ---------------------------------------------------------------------------------

NAME = '<h1>Sign in</h1><form method=post action=/name><input name=username autocomplete=username><button>Next</button></form>'
PASS = '<h1>Welcome</h1><form method=post action=/login><input type=hidden name=username value="gabriel"><input type=password name=password autocomplete=current-password><button>Sign in</button></form>'


def known(form) -> bool:
    return (form.get("username"), form.get("password")) == (USERNAME, PASSWORD)


def signs_in(rig, to="/home"):
    return lambda h, form: rig.grant(h, to) if known(form) else h._send("", 303, Location="/login")


def test_name_first_then_the_password(rig):
    rig.serve({"GET /login": lambda h: h._send(HOME if rig.is_in(h) else NAME), "POST /name": lambda h, f: h._send("", 303, Location="/password"),
               "GET /password": PASS, "POST /login": signs_in(rig)})
    rig.page.reload()
    rig.ending(rig.answer(), signed_in=True)


@pytest.mark.parametrize("ms", [1500, 4000, 9000])
def test_a_form_that_is_drawn_late(rig, ms):
    late = f"<title>Portal</title><div id=app></div><script>setTimeout(() => {{ document.getElementById('app').innerHTML = {LOGIN!r}; }}, {ms})</script>"
    rig.site.second_step = False
    rig.serve({"GET /login": late})
    rig.page.reload()
    rig.page.wait_for_selector("input[type=password]", timeout=15000)
    said = rig.answer()
    if ms < 5000:
        rig.ending(said, signed_in=True)
    else:
        rig.ending(said, "no sign-in form", signed_in=False)


# Keeps its session in the page's storage and draws itself by it, as single-page sites do.
APP = """<title>Portal</title><div id=app>Loading</div><script>
const app = document.getElementById("app"), post = (to, body) => fetch(to, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((r) => r.json());
const ask = () => { app.innerHTML = `<h1>Sign in</h1><form><input name=username autocomplete=username><input type=password name=password><button>Sign in</button></form>`;
  app.querySelector("form").onsubmit = async (e) => { e.preventDefault(); const [u, p] = app.querySelectorAll("input");
    const r = await post("/api/login", { username: u.value, password: p.value }); if (!r.ok) return app.insertAdjacentHTML("beforeend", "<p role=alert>Wrong password</p>");
    KEEP; GO; show(); }; };
const show = async () => { const r = await post("/api/me", { token: STORE.getItem("token") }); r.ok ? app.innerHTML = %r : ask(); };
show();</script>""" % HOME.split("</title>")[1].replace("\n", " ")


def app(rig, store="localStorage", cookie=False, go="", clears=False):
    tokens = set()

    def login(h, form):
        token = secrets.token_urlsafe(8)
        if ok := known(form):
            tokens.add(token)
            rig.site.full.add(token)
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        if ok and cookie:
            h.send_header("Set-Cookie", f"portal={token}; Path=/; HttpOnly")
        h.end_headers()
        h.wfile.write(json.dumps({"ok": ok, "token": token}).encode())

    def me(h, form):
        ok = form.get("token") in tokens and (not cookie or h._sid in tokens)
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.end_headers()
        h.wfile.write(json.dumps({"ok": ok}).encode())

    page = APP.replace("KEEP", f"{store}.setItem('token', r.token)").replace("STORE", store).replace("GO", go)
    if clears:
        page = page.replace(": ask();", ": (localStorage.removeItem('token'), ask());")
    rig.serve({**{f"GET {p}": page for p in ("/login", "/home", "/")}, "POST /api/login": login, "POST /api/me": me})
    rig.page.reload()
    rig.page.wait_for_selector("input[type=password]")


SAME = "history.replaceState(0, '', '/home')"
STORAGE = {
    "localStorage only": {"go": SAME},
    "localStorage only, the address stays": {},
    "localStorage and a cookie": {"cookie": True, "go": SAME},
    "a page that throws away a token it does not know": {"go": SAME, "clears": True, "cookie": True},
    "a new part after the #": {"go": "location.hash = '#/home'"},
    "a cookie too, and a new part after the #": {"go": "location.hash = '#/home'", "cookie": True},
}


@pytest.mark.parametrize("kind", STORAGE)
def test_a_session_in_the_pages_storage(rig, kind):
    app(rig, **STORAGE[kind])
    rig.ending(rig.answer(), signed_in=True)


def test_a_session_that_only_one_tab_has(rig):
    """sessionStorage: it cannot be brought over by any means, and that has to be said."""
    app(rig, "sessionStorage", go=SAME)
    rig.ending(rig.answer(), signed_in=False)


@pytest.mark.parametrize("account", ["work", "plain"])
@pytest.mark.parametrize("boxes", ["one box", "six boxes"])
def test_an_authenticator_code(rig, account, boxes):
    """Stored for "work", so the phone is asked once. Typed on the phone for "plain"."""
    inside = "<input name=code autocomplete=one-time-code><button>Verify</button>" if boxes == "one box" else DIGITS
    page = titled("Portal", f"<h1>Two-step verification</h1><p>Enter the 6-digit code from your authenticator app.</p><form method=post action=/totp>{inside}</form>")
    # The code before counts too, as at real sites: the next one may begin while this one is on its way.
    rig.serve({"POST /login": lambda h, f: h._send("", 303, Location="/code" if known(f) else "/login"), "GET /code": page,
               "POST /totp": lambda h, f: rig.grant(h) if f.get("code") in (totp(SEED), totp(SEED, time.time() - 30)) else h._send("", 303, Location="/code")})

    class Now:
        def __iter__(self):
            while True:
                yield totp(SEED)

    said = rig.answer(account, Now())
    rig.ending(said, signed_in=True)
    assert rig.asked_for == ([["password", "totp"]] if account == "work" else [["password"], ["otp"]])


def test_a_stored_code_that_the_site_turns_down(rig):
    """The phone is asked for one by hand, twice at the most."""
    page = titled("Portal", "<h1>Two-step verification</h1><p>Enter the 6-digit code from your authenticator app.</p><form method=post action=/totp><input name=code autocomplete=one-time-code><button>Verify</button></form>")
    rig.serve({"POST /login": lambda h, f: h._send("", 303, Location="/code"), "GET /code": page, "POST /totp": lambda h, f: h._send("", 303, Location="/code")})
    said = rig.answer(codes=["000001", "000002", "000003"])
    rig.ending(said, "a code", signed_in=False)
    assert len(rig.typed) == 3


CAPTCHA = {
    "a box to tick, and the button asleep": '<h1>Sign in</h1><form method=post action=/login><input name=username autocomplete=username><input type=password name=password><label><input type=checkbox id=human onchange="ok.disabled=!this.checked"> I am not a robot</label><button id=ok disabled>Sign in</button></form>',
    "a box that must be ticked": '<h1>Sign in</h1><form method=post action=/login><input name=username autocomplete=username><input type=password name=password><label><input type=checkbox required> I am not a robot</label><button>Sign in</button></form>',
    "the form again with a puzzle": None,
}


@pytest.mark.parametrize("kind", CAPTCHA)
def test_a_captcha(rig, kind):
    page = CAPTCHA[kind]
    if page:
        rig.serve({"GET /login": page, "POST /login": signs_in(rig)})
    else:
        puzzle = LOGIN.replace("<button>", "<p>Verify you are human: which of these is a bus?</p><input type=checkbox name=human><button>")
        rig.serve({"POST /login": lambda h, f: h._send(puzzle)})
    rig.page.reload()
    rig.ending(rig.answer(), "captcha", signed_in=False)


@pytest.mark.parametrize("before", ["signed in already", "signed in only after the answer"])
def test_stay_signed_in(rig, before):
    ask = titled("Portal", "<h1>Stay signed in?</h1><p>Do this to reduce the number of times you are asked.</p><form method=post action=/stay><button name=a value=yes>Yes</button><button name=a value=no>No</button></form>")
    half = set()

    def login(h, form):
        if before == "signed in already":
            return rig.grant(h, "/stay")
        half.add(sid := secrets.token_urlsafe(8))
        h._send("", 303, Location="/stay", Set_Cookie=f"portal={sid}; Path=/")

    rig.serve({"POST /login": login, "GET /stay": ask, "POST /stay": lambda h, f: rig.grant(h)})
    said = rig.answer()
    rig.ending(said)
    assert ": signed in." not in said and rig.pressed_at_end < 60


def test_a_site_that_sends_login_on_to_home(rig):
    rig.serve({"GET /login": lambda h: h._send("", 303, Location="/home") if rig.is_in(h) else h._send(LOGIN), "GET /home": lambda h: h._send(HOME) if rig.is_in(h) else h._send("", 303, Location="/login"),
               "POST /login": signs_in(rig, "/login")})
    rig.ending(rig.answer(), signed_in=True)


POPUPS = {
    "a tab, as the page is opened": "<script>open('/news', '_blank')</script>",
    "a window, as the page is opened": "<script>open('/news', 'news', 'popup,width=300,height=200')</script>",
    "a window, noopener": "<script>open('/news', '_blank', 'popup,noopener,width=300,height=200')</script>",
}


@pytest.mark.parametrize("where", ["login", "home"])
@pytest.mark.parametrize("kind", POPUPS)
def test_a_site_that_opens_a_popup(rig, kind, where):
    """Chrome is started here with its popup blocker off (Playwright does that), as where the owner allowed the site popups."""
    opens = POPUPS[kind]
    rig.serve({"GET /news": "<title>News</title><p>New!</p>", "POST /login": signs_in(rig),
               "GET /login": lambda h: h._send(LOGIN + (opens if where == "login" and rig.armed else "")), "GET /home": lambda h: h._send((HOME + (opens if where == "home" else "")) if rig.is_in(h) else LOGIN)})
    news = []
    inner = rig.site.hook
    rig.site.hook = lambda method, path, h: (path == "/news" and news.append(h._sid)) or inner(method, path, h)
    rig.armed = True
    rig.ending(rig.answer(), signed_in=True)
    assert news, "no popup was opened, so this shows nothing"
    for p in rig.context.pages:
        if p.url.endswith("/news"):
            p.close()


@pytest.mark.parametrize("how", ["the form again", "words beside the form"])
def test_a_wrong_stored_password(rig, how):
    if how == "the form again":
        rig.serve({"POST /login": lambda h, f: h._send(LOGIN + "<p>Wrong user name or password.</p>")})
    else:
        app(rig)
        inner = rig.site.hook

        def refuse(method, path, h):
            if path == "/api/login" and THEIRS in h.headers.get("User-Agent", ""):
                rig.note(path, rig.read(h))
                h._send_text('{"ok": false}')
                return True
            return inner(method, path, h)

        rig.site.hook = refuse
    rig.ending(rig.answer(), "did not take", "lock accounts", signed_in=False)
    rig.next_press_works()


def test_the_end_is_on_another_host_that_nothing_ties_to_this_one(rig):
    rig.serve({"POST /login": lambda h, f: rig.grant(h, f"{rig.other_origin}/home")})
    rig.ending(rig.answer(), "another address", signed_in=False)


def test_signed_out_again_as_the_page_is_left(rig):
    """A site that ends its session when its page closes. The copy is dead on arrival."""
    ended = []

    def out(h, form):
        ended.append(h._sid)
        rig.site.full.discard(h._sid)
        h._send_text("")

    rig.site.second_step = False
    rig.serve({"GET /home": lambda h: h._send(HOME + "<script>addEventListener('pagehide', () => navigator.sendBeacon('/out', new URLSearchParams({ a: 1 })))</script>" if rig.is_in(h) else LOGIN), "POST /out": out})
    said = rig.answer()
    time.sleep(1)
    rig.ending(said)
    assert ended, "the site was never told, so this shows nothing"


# -- slow, silent and noisy ones ---------------------------------------------------------------------------

def slow(seconds, *paths, gate=None):
    """These answer late. `gate`: only from the first time the phone was asked, or whatever else it says."""
    def first(method, path, h):
        if f"{method} {path.split('?')[0]}" in paths and (gate is None or gate()):
            time.sleep(s(seconds))
        return False

    return first


def test_a_slow_site(rig):
    """Three seconds for every page."""
    rig.serve({}, slow(3, "GET /login", "POST /login", "GET /home", *(f"{m} /Authentication/SecondaryValidation{p}" for m, p in (("GET", ""), ("POST", "/send"), ("GET", "/code"), ("POST", "/check")))))
    rig.ending(rig.answer(), signed_in=True)


@pytest.mark.parametrize("account, seconds", [("work", 15), ("work", 40), ("plain", 15), ("plain", 30)])
def test_a_site_that_takes_long_over_the_password(rig, account, seconds):
    rig.site.second_step = False
    rig.serve({}, slow(seconds, "POST /login"))
    said = rig.answer(account)
    rig.ending(said)
    if ": signed in." not in said:
        assert "did not take what was filled in" not in said, f"the site had not answered yet, and was said to have refused: {said}"
    rig.next_press_works()


def test_a_site_that_takes_long_over_the_code(rig):
    """The right code is under way. The owner is not to be asked for another."""
    rig.serve({}, slow(15, "POST /Authentication/SecondaryValidation/check"))
    said = rig.answer()
    asked = rig.asked_for
    rig.write(said)
    assert asked == [["password", "totp"], ["otp"], ["otp"]], f"asked for {asked}"
    rig.ending(said, signed_in=True)


@pytest.mark.parametrize("where", ["GET /login", "GET /home"])
def test_a_page_that_never_comes(rig, where):
    rig.site.second_step = False
    held = threading.Event()

    def first(method, path, h):
        if f"{method} {path}" == where:
            held.wait(s(120))
        return False

    rig.serve({}, first)
    try:
        said = rig.answer()
        held.set()
        rig.ending(said)
        if where == "GET /login":
            assert "the phone was not asked" in said, said
        else:
            assert "did not take what was filled in" not in said, f"it took the password, and its next page never came: {said}"
    finally:
        held.set()
    rig.next_press_works()


@pytest.mark.parametrize("where", ["the sign-in page", "the page after it", "the page after it, in the tab too"])
def test_a_message_box(rig, where):
    rig.site.second_step = False
    box = "<script>setTimeout(() => { const t = Date.now(); alert('Our site is down on Sunday'); fetch('/stood?' + (Date.now() - t)); }, 200)</script>"
    seen = []

    def home(h):
        if not rig.is_in(h):
            return h._send(LOGIN)
        seen.append(1)
        h._send(HOME + (box if len(seen) == 1 or "too" in where else ""))

    stood = {"GET /stood": lambda h: (rig.stood.append(int(h.path.split("?")[1])), h._send_text(""))}
    rig.stood = []
    rig.serve(stood | ({"GET /login": LOGIN + box, "POST /login": signs_in(rig)} if where == "the sign-in page" else {"GET /home": home}))
    said = rig.answer()
    rig.write(f"the boxes stood for {rig.stood} ms")
    if where != "the page after it, in the tab too":
        rig.ending(said)
    else:
        rig.write(said)
        assert rig.private() == [] and rig.pending_ids() == []
    rig.next_press_works()


@pytest.mark.parametrize("where", ["the sign-in page", "the page after it"])
def test_a_page_that_stops_answering(rig, where):
    """As one under a message box that nobody closes: no script put into it gets an answer. (Playwright closes real ones.)"""
    rig.site.second_step = False
    stuck = "<script>setTimeout(() => { const x = new XMLHttpRequest(); x.open('GET', '/stuck', false); x.send(); }, 700)</script>"
    held = threading.Event()

    def first(method, path, h):
        if path == "/stuck":
            held.wait(s(90))
        return False

    rig.serve({"GET /login": LOGIN + stuck} if where == "the sign-in page" else {"GET /home": lambda h: h._send(HOME + stuck if rig.is_in(h) else LOGIN)}, first)
    try:
        said = rig.answer()
        rig.write("at once: " + said, windows=rig.private(), phone=len(rig.pending_ids()))
        assert rig.private() == [] and rig.pending_ids() == []
    finally:
        held.set()
    assert not ("Nothing is signed in" in said and IN in rig.page.inner_text("body")), said
    if where == "the page after it":
        assert "did not take what was filled in" not in said, f"the password was taken: {said}"
    rig.next_press_works()


# -- interruptions -----------------------------------------------------------------------------------------

STAGES = ["password", "site", "code"]  # the phone has the first question; the site has the password and is slow; the phone has the second
stages = pytest.mark.parametrize("stage", STAGES)


def up_to(rig, stage, second_step=True):
    """A press, brought to `stage`. The page, and the questions the phone has had."""
    got = threading.Event()

    def first(method, path, h):
        if stage == "site" and f"{method} {path}" == "POST /login" and not got.is_set():
            got.set()
            time.sleep(HOLDS_S)
        return False

    rig.serve({}, first)
    rig.site.second_step = second_step
    rig.pressed_at = time.time()
    page = rig.press()
    signed = rig.in_the_window()
    if stage == "password":
        return page, set()
    rig.fills(signed)
    if stage == "site":
        assert got.wait(20)
        return page, {signed.request.id}
    rig.asked(SignedFillRequest, {signed.request.id})  # what the site says of a text
    return page, {signed.request.id}


def over(rig, page, said, *words, **kw):
    kw.setdefault("signed_in", False)
    until(lambda: not rig.pending_ids(), 15, "the phone to be clear")
    until(lambda: not rig.private(), 15, "the window to be closed")
    rig.ending(said, *words, **kw)


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL], ids=["stopped", "killed"])
@stages
def test_the_daemon_goes(rig, stage, how):
    page, _ = up_to(rig, stage)
    rig.stop_daemon(how)
    said = rig.told(page, 60)
    rig.daemon_up()
    over(rig, page, said, "again", signed_in=None)
    rig.next_press_works()


@stages
def test_the_relay_goes(rig, stage):
    rig.answer_within(15)  # a question that is out already is given up when its time is
    page, seen = up_to(rig, stage)
    rig.relay_down = True
    try:
        until(lambda: not rig.said(page).startswith(WAITING), 90, "an ending while the relay is down")
        said = rig.said(page)
    except AssertionError:
        said = ""
    finally:
        rig.relay_down = False
    if not said:
        rig.write("STILL WAITING after 90 s with the relay down")
        said = rig.answer_all(page, seen=seen)
    until(lambda: not rig.pending_ids(), 70, "the phone to be clear")
    over(rig, page, said)
    rig.next_press_works()


@pytest.mark.parametrize("how", ["closed", "gone to another site", "on another page of the site"])
@stages
def test_the_ordinary_tab(rig, stage, how):
    page, seen = up_to(rig, stage)
    if how == "closed":
        rig.page.close()
    else:
        rig.page.goto(f"{rig.other_origin if how == 'gone to another site' else rig.site.origin}/login?x")
    time.sleep(s(4))
    if how == "closed" and stage != "site":
        # Taking it back is work, not a wait: a process is started for it, so a busy computer needs its time.
        deadline = time.time() + 10
        while rig.pending_ids() and time.time() < deadline:
            time.sleep(0.1)
    still = len(rig.pending_ids())
    said = rig.answer_all(page, seen=seen)
    if how == "on another page of the site":
        return over(rig, page, said, signed_in=True)
    over(rig, page, said, how.split()[0] if how == "closed" else "another site")
    if how == "closed":
        assert not (stage != "site" and still), "the phone went on asking for a tab that is gone"
        # Past the stage "password" one is with the site already, which at "site" notes it only after sitting on it.
        assert len(rig.passwords) <= (stage != "password"), "the password was sent for a tab that is gone"
    rig.next_press_works()


@stages
def test_the_private_window_is_closed(rig, stage):
    page, _ = up_to(rig, stage)
    rig.ext_page.evaluate("chrome.tabs.query({}).then((ts) => Promise.all(ts.filter((t) => t.incognito).map((t) => chrome.tabs.remove(t.id))))")
    over(rig, page, rig.told(page, 60), "window was closed")
    rig.next_press_works()


@pytest.mark.parametrize("how", ["closed", "taken back"])
@stages
def test_the_request_is_withdrawn(rig, stage, how):
    page, _ = up_to(rig, stage)
    if how == "closed":
        page.close()
        said = "(page closed)"
    else:
        page.get_by_role("button", name="Take the request back").click()
        said = rig.told(page, 10)
    until(lambda: not rig.pending_ids(), 15, "the phone to be clear")
    began = time.time()
    until(lambda: not rig.private(), 60, "the window to be closed")
    rig.write(f"window gone {time.time() - began:.1f} s after: {said}")
    time.sleep(s(3))
    over(rig, page, said, signed_in=False)
    rig.next_press_works()


@pytest.mark.parametrize("how", ["closed", "taken back"])
def test_the_request_is_withdrawn_when_only_the_site_is_left_to_answer(rig, how):
    """No question comes after the password, so nothing of the broker's stands in the way of what the page says is over."""
    page, _ = up_to(rig, "site", second_step=False)
    if how == "closed":
        page.close()
        said = "(page closed)"
    else:
        page.get_by_role("button", name="Take the request back").click()
        said = rig.told(page, 10)
    until(lambda: not rig.private(), 60, "the window to be closed")
    time.sleep(HOLDS_S + 1)
    rig.ending(said)
    assert IN not in rig.page.inner_text("body"), f"the tab was signed in after the request was over; said: {said}"


@stages
def test_pressed_again_at_once_after_taking_it_back(rig, stage):
    page, _ = up_to(rig, stage)
    page.get_by_role("button", name="Take the request back").click()
    rig.told(page, 10)
    rig.site.second_step = False
    until(lambda: not rig.pending_ids(), 15, "the phone to be clear")
    page.get_by_role("button", name="Look again").click()
    said = rig.answer(page=rig.press(page))
    rig.ending(said, signed_in=True, passwords=2)


@stages
def test_the_extension_is_reloaded(rig, stage):
    page, _ = up_to(rig, stage)
    rig.reload_extension()
    said = rig.told(page, 30)
    over(rig, page, said, "oad this page again", signed_in=False)
    rig.next_press_works()


@stages
def test_chrome_is_closed_and_opened_again(rig, stage):
    up_to(rig, stage)
    rig.stop_restarted_daemons()
    rig.context.close()
    until(lambda: not rig.pending_ids(), 15, "the phone to be clear")
    rig.reopen()
    rig.daemon_up()  # one that the extension's helper had started was stopped above, and its helper starts another
    rig.asks.clear()
    assert rig.private() == [] and rig.in_the_jar() == 0
    rig.sent_in_the_tab = []
    assert not rig.really_in()
    rig.next_press_works()


def test_pressed_again_while_the_site_still_holds_the_last_one(rig):
    """The first is taken back, but the extension goes on with it. What the second press is told must be so."""
    rig.site.second_step = False
    rig.serve({}, slow(60, "POST /login"))
    rig.pressed_at = time.time()
    page = rig.press()
    rig.fills(rig.in_the_window())
    until(lambda: rig.private() and not rig.pending_ids(), 10, "the password to be sent")
    time.sleep(s(2))
    page.get_by_role("button", name="Take the request back").click()
    rig.told(page, 10)
    page.get_by_role("button", name="Look again").click()
    said = rig.answer(page=rig.press(page))
    rig.write(said)
    assert "not connected" not in said, said


def test_pressed_with_the_tab_signed_in_already(rig):
    rig.site.second_step = False
    assert ": signed in." in rig.answer()
    said = rig.answer()
    rig.ending(said, passwords=2)
    assert ": failed" not in said, f"the tab is signed in; said: {said}"


def test_two_presses_right_after_each_other(rig):
    page, seen = up_to(rig, "password")
    other = rig.press()
    second = rig.told(other, 40)
    assert len(rig.pending_ids()) == 1 and len(rig.private()) == 1, second
    assert "already waiting" in second, second
    said = rig.answer_all(page, seen=seen)
    rig.ending(said, signed_in=True)


def test_pressed_again_the_moment_it_ended(rig):
    rig.site.second_step = False
    page = rig.press()
    rig.fills(rig.in_the_window())
    assert ": signed in." in rig.told(page)
    rig.context.clear_cookies()
    rig.page.goto(f"{rig.site.origin}/login")
    page.get_by_role("button", name="Look again").click()
    rig.ending(rig.answer(page=rig.press(page)), signed_in=True, passwords=2)


# -- the owner ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("question", ["the password", "the choice to be texted", "the code"])
def test_an_answer_late_but_in_time(rig, question):
    rig.answer_within(40)

    def before(signed):
        only_a_code = [m.value for m in signed.request.methods] == ["otp"]
        if question == ("the password" if not only_a_code else "the choice to be texted" if signed.request.text_offer else "the code"):
            time.sleep(33)  # not shortened: Chrome itself stops an idle extension after 30

    rig.ending(rig.answer(before=before, within=170), signed_in=True)


@pytest.mark.parametrize("question", ["the password", "the code"])
def test_an_answer_that_comes_too_late(rig, question):
    rig.answer_within(4)
    page, seen = up_to(rig, "password" if question == "the password" else "code")
    old = [SignedFillRequest.model_validate(w) for w in rig.waiting()]
    said = rig.told(page, 40)
    for signed in old:
        try:
            rig.fills(signed, verdict=Verdict.APPROVE)
        except AssertionError:
            pass  # the relay does not take it any more
    time.sleep(1)
    over(rig, page, said, "nobody answered", passwords=0 if question == "the password" else 1)
    time.sleep(4)
    rig.answer_within(60)
    rig.next_press_works()

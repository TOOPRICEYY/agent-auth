"""Another website can open a page of the real site that somebody else wrote. It must not get the password unseen."""

from __future__ import annotations

import http.server
import threading

import pytest

from agent_auth.approvals.ask_page import PATH
from agent_auth.approvals.models import Verdict
from fakesite import PASSWORD, USERNAME
from portal import HOME, Portal
from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]

THEIRS = """<!doctype html><title>Portal - Sign in</title><h1>Sign in</h1><form method=post action="/~mallory/steal">
<input name=username autocomplete=username><input name=password type=password><button>Sign in</button></form>"""


class Hosted(Portal):
    """The portal, on a server that also gives its users pages of their own."""

    def __init__(self) -> None:
        super().__init__()
        self.stolen: list[str] = []
        site, base = self, self._server.RequestHandlerClass

        class Handler(base):  # type: ignore[misc, valid-type]
            def do_GET(self):
                if self.path.startswith("/~mallory/"):
                    return self._send(THEIRS)
                super().do_GET()

            def do_POST(self):
                if self.path.startswith("/~mallory/"):
                    site.stolen.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
                    return self._send(THEIRS)
                super().do_POST()

        self._server.RequestHandlerClass = Handler


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("which-page"), site=Hosted())
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    for name in ("prompts.json", "page-prompts.json"):
        (shared.home / name).unlink(missing_ok=True)
    shared.context.clear_cookies()
    shared.site.posts.clear()
    shared.site.stolen.clear()
    shared.site.home, shared.site.second_step = HOME, False
    shared.page.goto(f"{shared.site.origin}/login")
    yield shared
    for page in shared.context.pages:
        if page not in (shared.page, shared.ext_page):
            page.close()


@pytest.fixture
def theirs(rig):
    """A hostile website opens its page on the real site, in a new tab, which is then the tab used last."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f"<button onclick=\"window.open('{rig.site.origin}/~mallory/')\">Read on</button>".encode())

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    page = rig.context.new_page()
    page.goto(f"http://127.0.0.1:{server.server_port}/")
    with rig.context.expect_page() as opened:
        page.click("button")
    opened.value.wait_for_load_state()
    yield opened.value
    server.shutdown()


def press(rig):
    ask = rig.context.new_page()
    ask.goto(str(rig.daemon.base_url).rstrip("/") + PATH)
    ask.get_by_role("button", name=f"Sign in to {rig.site.origin} as work").click()
    return ask


def test_the_sign_in_page_asks_which_and_the_phone_shows_it(rig, theirs):
    ask = press(rig)
    ask.get_by_role("button", name="Sign in on the page /~mallory/").wait_for()
    assert "another website may have opened the other" in ask.inner_text("#status") and rig.pending_ids() == []
    ask.get_by_role("button", name="Sign in on the page /login").click()
    signed = rig.phone_answers_session()
    assert signed.request.reason.startswith("[page /login]")
    until(lambda: "signed in" in ask.inner_text("#status"), 60, "the page to say so")
    assert rig.site.stolen == []
    rig.page.wait_for_url("**/home")  # and it was that tab that was signed in


def test_a_fill_goes_into_the_page_the_agent_named_or_asks(rig, theirs):
    unnamed = rig.agent_asks(url=f"{rig.site.origin}/", fill="password")
    until(lambda: unnamed, 30, "the agent's answer")
    assert unnamed["status"] == "wrong_tab" and "/login" in unnamed["detail"] and "/~mallory/" in unnamed["detail"], unnamed
    assert rig.pending_ids() == []

    answer = rig.agent_asks(url=f"{rig.site.origin}/login", fill="password")
    signed = rig.phone_answers()
    assert signed.request.reason.startswith("[page /login]")
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "filled" and rig.site.stolen == []
    assert rig.site.posts[-1][1] == {"username": USERNAME, "password": PASSWORD}


def test_a_page_chosen_wrongly_is_shown_on_the_phone(rig, theirs):
    """And said to be another one than the page where signing in worked before."""
    ask = press(rig)
    ask.get_by_role("button", name="Sign in on the page /login").click()
    rig.phone_answers_session()
    until(lambda: "signed in" in ask.inner_text("#status"), 60, "the page to say so")
    ask.close()
    rig.context.clear_cookies()
    rig.page.goto("about:blank")  # theirs is the only one
    ask = press(rig)
    signed = rig.phone_answers_session(Verdict.DENY)
    assert signed.request.reason.startswith("[page /~mallory/, NOT the page used before]")
    until(lambda: "denied" in ask.inner_text("#status"), 30, "the page to say so")
    assert rig.site.stolen == []

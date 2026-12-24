"""What can stand between a private window and the sign-in form: a notice to accept, and an address that opens only from another.

The site here is shaped like a student-loan one: it breaks the connection off for agent-auth's own browser, covers its form
with terms to accept, and shows a visitor who has not been on the page before nothing but an error.
"""

from __future__ import annotations

import json

import pytest

from agent_auth.approvals.models import SignedFillRequest, Verdict
from failure_rig import titled
from fakesite import PASSWORD
from quick import s
from test_extension_e2e import _SKIP
from test_private_window import THEIRS, PrivateRig

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]

NOTICE = titled("Log in", """<form method="post" action="/login">
<div id="notice"><h2>Please read before continuing</h2><p>This is a government computer system. Anyone using it consents to monitoring.</p>
<button type="button" onclick="document.getElementById('form').style.display='block';document.getElementById('notice').style.display='none'">Accept</button>
<button type="button" onclick="location.href='/declined'">Decline</button></div>
<div id="form" style="display:none"><h1>Log in</h1><label>User ID <input name="username"></label>
<label>Password <input name="password" type="password"></label><button>LOG IN</button></div></form>""")
START = titled("One moment", "<script>document.cookie = 'been=here; path=/'; setTimeout(() => { location.href = '/login'; }, 100);</script>")


def loans(notice=True, first_page=True):
    def hook(method, path, h) -> bool:
        if THEIRS not in h.headers.get("User-Agent", ""):
            h.close_connection = True
            h.connection.close()
            return True
        if method != "GET" or path not in ("/login", "/start", "/declined", "/front"):
            return False
        if path == "/start":
            h._send(START)
        elif path in ("/declined", "/front"):
            h._send(titled("Loans", "<h1>Student loans</h1><p>News about your loans.</p><a href='/about'>About us</a>"))
        elif first_page and "been=here" not in (h.headers.get("Cookie") or ""):
            h._send(titled("Error", "<h1>Error</h1><p>We're sorry, an error occurred.</p>"))
        elif notice:
            h._send(NOTICE)
        else:
            return False
        return True

    return hook


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = PrivateRig.__new__(PrivateRig)
    try:
        r.__init__(tmp_path_factory.mktemp("notice"))
        r.allow(True)
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    r = shared.fresh()
    r.site.second_step = False
    yield r
    shared.done()


def visit(rig, **kw):
    """The person's tab, on the login page by way of the page before it."""
    rig.site.hook = loans(**kw)
    rig.page.goto(f"{rig.site.origin}/start")
    rig.page.wait_for_url("**/login")
    return rig.press()


def notice(rig):
    asked = rig.in_the_window().request
    assert [c.label for c in asked.ask.choices] == ["Accept", "Decline"] and not asked.ask.inputs
    assert "consents to monitoring" in asked.ask.says and "password" not in [m.value for m in asked.methods]
    return rig.asked(SignedFillRequest)


def pick(rig, asked, label):
    rig.text_me(asked, pick=next(c.id for c in asked.request.ask.choices if c.label == label))


@pytest.mark.parametrize("pressed_in_the_tab", [False, True])
def test_the_notice_is_answered_on_the_phone_and_the_sign_in_goes_on(rig, pressed_in_the_tab):
    page = visit(rig)
    if pressed_in_the_tab:
        rig.page.get_by_role("button", name="Accept").click()
    first = notice(rig)
    assert "page /start" in first.request.reason and "now at /login" in first.request.reason, first.request.reason
    pick(rig, first, "Accept")
    login = rig.asked(SignedFillRequest, {first.request.id})
    assert "password" in [m.value for m in login.request.methods] and login.request.ask is None and not login.request.follows
    rig.fills(login)
    said = rig.told(page, 90)
    assert ": signed in." in said and "private window" in said, said
    rig.nothing_left()


def test_declined_nothing_is_asked_for(rig):
    page = visit(rig)
    pick(rig, notice(rig), "Decline")
    said = rig.told(page, 60)
    assert "no sign-in form after the user answered its notice" in said and ": signed in." not in said, said
    rig.nothing_left()
    assert rig.site.sent() == []


def test_denied_at_the_notice_ends_it(rig):
    page = visit(rig)
    rig.fills(notice(rig), verdict=Verdict.DENY)
    said = rig.told(page, 60)
    assert ": signed in." not in said and "took the password" not in said, said
    rig.nothing_left()
    assert rig.site.sent() == []


def test_an_address_that_opens_only_from_the_page_before(rig):
    page = visit(rig, notice=False)
    asked = rig.in_the_window()
    assert asked.request.ask is None and "page /start" in asked.request.reason
    rig.fills(asked)
    said = rig.told(page, 90)
    assert ": signed in." in said, said
    rig.nothing_left()


def test_an_error_page_with_a_button_is_no_notice(rig):
    """What it offers is not put to the owner; the page that led to the form is opened."""
    first = loans(notice=False)

    def hook(method, path, h):
        if method == "GET" and path == "/login" and THEIRS in h.headers.get("User-Agent", "") and "been=here" not in (h.headers.get("Cookie") or ""):
            h._send(titled("Loans", "<h1>Come back later</h1><p>This page cannot be shown now.</p><button>Return to home page</button>"))
            return True
        return first(method, path, h)

    rig.site.hook = hook
    rig.page.goto(f"{rig.site.origin}/start")
    rig.page.wait_for_url("**/login")
    page = rig.press()
    asked = rig.in_the_window()
    assert asked.request.ask is None and "page /start" in asked.request.reason
    rig.fills(asked)
    assert ": signed in." in rig.told(page, 90)
    pages = json.loads((rig.home / "sign-in-pages.json").read_text())[rig.site.origin]
    assert {"/start", "/login"} <= set(pages)  # both are known now: neither is called new next time


def test_a_form_that_is_drawn_late_is_waited_for(rig):
    """The one button that is there before it is not the owner's business."""
    late = f"""<title>Log in</title><h1>Welcome</h1><button>Language</button><div id="app"></div>
<script>setTimeout(() => {{ document.getElementById("app").innerHTML = '<form method="post" action="/login"><input name="username"><input name="password" type="password"><button>Log in</button></form>'; }}, {s(2000):.0f});</script>"""
    before = loans(notice=False, first_page=False)
    rig.site.hook = lambda method, path, h: before(method, path, h) or (method == "GET" and path == "/login" and (h._send(late), True)[1])
    rig.page.goto(f"{rig.site.origin}/login")
    rig.page.locator("[name=password]").wait_for()
    page = rig.press()
    asked = rig.in_the_window()
    assert asked.request.ask is None and "password" in [m.value for m in asked.request.methods]
    rig.fills(asked)
    assert ": signed in." in rig.told(page, 90)


def test_a_tab_that_is_signed_in_is_left_alone(rig):
    """The hidden password box there is the one for a new password."""
    inside = titled("Loans", "<h1>Your loans</h1><p>Balance and payments</p><button>Make a payment</button> <a href='/logout'>Log out</a>"
                    "<div style='display:none'><form><input type='password' name='new'><button>Change password</button></form></div>")
    before = loans()
    rig.site.hook = lambda method, path, h: before(method, path, h) or (path == "/inside" and (h._send(inside), True)[1])
    rig.page.goto(f"{rig.site.origin}/inside")
    said = rig.told(rig.press())
    assert ": signed in." not in said and rig.pending_ids() == [] and rig.private() == [], said


def test_a_tab_without_a_form_is_said_to_be_the_reason(rig):
    rig.site.hook = loans()
    rig.page.goto(f"{rig.site.origin}/front")
    said = rig.told(rig.press())
    assert "broke the connection off" in said and "shows no sign-in form either" in said, said
    assert rig.pending_ids() == [] and rig.private() == [] and PASSWORD not in "".join(rig.sent_in_the_tab)


def test_the_broker_takes_no_notice_outside_the_private_window_or_after_the_login():
    from types import SimpleNamespace

    from agent_auth.approvals.agent_fill import AgentFillRefused, AgentFills

    fills = AgentFills.__new__(AgentFills)
    fills._clock, fills._answer_within_s, fills._audit = (lambda: 0), (lambda: 60), SimpleNamespace(append=lambda *a, **k: None)
    ask = {"kind": "ways", "inputs": [], "choices": [{"id": "c0", "label": "Accept"}]}

    def wish(**kw):
        fills._wish = SimpleNamespace(**{"id": "w", "outcome": SimpleNamespace(done=lambda: False), "expires_at": 9, "privately": True, "follows": False,
                                         "after_notice": None, "claimed": False, "answered": False, "asks": 0, "methods": ["password"], "origin": "https://a.example", "ask": None, **kw})
        return fills._wish

    for wrong in ({"privately": False}, {"follows": True}, {"claimed": True}):
        wish(**wrong)
        with pytest.raises(AgentFillRefused):
            fills.notice("w", ask)
    w = wish()
    with pytest.raises(AgentFillRefused):
        fills.notice("w", {**ask, "inputs": [{"id": "i0"}]})
    with pytest.raises(AgentFillRefused):
        fills.notice("w", None)  # there was none
    assert fills.notice("w", ask).methods == ["otp"]
    with pytest.raises(AgentFillRefused):
        fills.notice("w", None)  # not answered yet
    w.claimed = w.answered = True
    assert fills.notice("w", None).methods == ["password"] and w.ask is None

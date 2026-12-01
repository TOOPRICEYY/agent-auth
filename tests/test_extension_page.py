"""The function the extension runs inside a page: which fields it fills, and which it leaves alone."""

from __future__ import annotations

import pytest
from conftest import chromium_path

from agent_auth import native_host

CHROMIUM = chromium_path()
pytestmark = [pytest.mark.browser, pytest.mark.skipif(CHROMIUM is None, reason="no Chromium to run")]
ORIGIN = "https://login.example"
SOURCE = (native_host.extension_dir() / "page.js").read_text().replace("export function", "function")


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=CHROMIUM, args=["--no-sandbox"])
        yield b
        b.close()


def fill(browser, html: str, what: dict, origin: str = ORIGIN, at: str = ORIGIN, focus: str | None = None):
    """Serve `html` at `at`, run fillFrame there for `origin`, and return (what it filled, field values, events)."""
    page = browser.new_page()
    page.route("**/*", lambda route: route.fulfill(body=f"<!doctype html><body>{html}", content_type="text/html"))
    page.goto(f"{at}/signin")
    page.evaluate(
        """() => { window.seen = []; for (const el of document.querySelectorAll("input"))
             for (const type of ["input", "change"]) el.addEventListener(type, () => window.seen.push(`${el.name}:${type}`)); }"""
    )
    if focus:
        page.focus(focus)
    filled = page.evaluate(f"([origin, what]) => {{ {SOURCE}; return fillFrame(origin, what).filled; }}", [origin, what])
    values = page.evaluate("Object.fromEntries([...document.querySelectorAll('input')].map(el => [el.name, el.value]))")
    seen = page.evaluate("window.seen")
    page.close()
    return sorted(filled), values, seen


LOGIN = {"username": "gabriel", "password": "pw-123"}


def test_fills_the_username_and_password_of_a_plain_form(browser):
    html = '<input name="q" placeholder="Search"><form><input name="user"><input name="pass" type="password"><input type="submit" name="go" value="Go"></form>'
    filled, values, seen = fill(browser, html, LOGIN)
    assert filled == ["password", "username"]
    assert values == {"q": "", "user": "gabriel", "pass": "pw-123", "go": "Go"}
    # As typing would: pages that track the value themselves see the change.
    assert {"user:input", "user:change", "pass:input", "pass:change"} <= set(seen)


def test_does_nothing_in_a_frame_that_is_not_the_approved_origin(browser):
    html = '<form><input name="user"><input name="pass" type="password"></form>'
    for elsewhere in ("https://login.example.evil.test", "http://login.example", "https://login.example:8443"):
        filled, values, seen = fill(browser, html, LOGIN, at=elsewhere)
        assert filled == [] and values == {"user": "", "pass": ""} and seen == []


def test_leaves_hidden_disabled_and_read_only_fields_alone(browser):
    html = """<form><input name="trap" type="password" style="display:none"><input name="off" type="password" disabled>
      <input name="ro" readonly><input name="hid" type="hidden"><input name="ghost" style="visibility:hidden">
      <input name="user"><input name="pass" type="password"></form>"""
    filled, values, _ = fill(browser, html, LOGIN)
    assert filled == ["password", "username"]
    assert values == {"trap": "", "off": "", "ro": "", "hid": "", "ghost": "", "user": "gabriel", "pass": "pw-123"}


def test_picks_the_name_field_of_the_password_form_not_another_forms(browser):
    html = """<form><input name="newsletter" type="email"></form>
      <form><input name="first"><input name="login_email" type="email"><input name="pass" type="password"></form>"""
    filled, values, _ = fill(browser, html, LOGIN)
    assert values == {"newsletter": "", "first": "", "login_email": "gabriel", "pass": "pw-123"}
    # A field that declares itself wins over position.
    html = '<form><input name="a" autocomplete="username"><input name="b"><input name="pass" type="password"></form>'
    assert fill(browser, html, LOGIN)[1] == {"a": "gabriel", "b": "", "pass": "pw-123"}


def test_a_code_goes_only_where_a_code_belongs(browser):
    code = {"code": "482913"}
    marked = '<form><input name="email" type="email"><input name="otp" autocomplete="one-time-code"></form>'
    assert fill(browser, marked, code)[1] == {"email": "", "otp": "482913"}
    named = '<input name="search"><input name="verification_code" inputmode="numeric">'
    assert fill(browser, named, code)[1] == {"search": "", "verification_code": "482913"}
    # The sign-in form itself: no code field, so nothing is typed. In particular not into the name box.
    signin = '<form><input name="user"><input name="pass" type="password"></form>'
    filled, values, _ = fill(browser, signin, code, focus="input[name=user]")
    assert filled == [] and values == {"user": "", "pass": ""}
    # An unlabelled page with one box, or the box the cursor is in.
    assert fill(browser, '<input name="x">', code)[1] == {"x": "482913"}
    two = '<input name="a"><input name="b">'
    assert fill(browser, two, code)[0] == []
    assert fill(browser, two, code, focus="input[name=b]")[1] == {"a": "", "b": "482913"}
    # Never a box that reads as a name or address, even alone and focused.
    assert fill(browser, '<input name="email" type="email">', code, focus="input[name=email]")[0] == []


def test_password_and_code_together_on_one_page(browser):
    html = '<form><input name="user"><input name="pass" type="password"><input name="totp" autocomplete="one-time-code"></form>'
    filled, values, _ = fill(browser, html, {**LOGIN, "code": "482913"})
    assert filled == ["code", "password", "username"]
    assert values == {"user": "gabriel", "pass": "pw-123", "totp": "482913"}


def test_a_page_with_only_a_name_box_gets_only_the_name(browser):
    filled, values, _ = fill(browser, '<form><input name="identifier" type="email"></form>', LOGIN)
    assert filled == ["username"] and values == {"identifier": "gabriel"}


# -- a fill the agent asked for: submitted at once, and only from a form ----------------------


def agent_fill(browser, html: str, what: dict):
    """Run fillFrame as an agent's fill does. Returns (its answer, what the page saw submitted, the field values)."""
    page = browser.new_page()
    page.route("**/*", lambda route: route.fulfill(body=f"<!doctype html><body>{html}", content_type="text/html"))
    page.goto(f"{ORIGIN}/signin")
    page.evaluate(
        """() => { window.sent = []; document.addEventListener("submit", (e) => {
             e.preventDefault(); window.sent.push(Object.fromEntries(new FormData(e.target))); }); }"""
    )
    probe = page.evaluate(f"(origin) => {{ {SOURCE}; return probeFrame(origin); }}", ORIGIN)
    answer = page.evaluate(f"([origin, what]) => {{ {SOURCE}; return fillFrame(origin, what, {{ submit: true }}); }}", [ORIGIN, what])
    page.wait_for_timeout(100)  # the submit is queued behind the answer
    sent = page.evaluate("window.sent")
    values = page.evaluate("Object.fromEntries([...document.querySelectorAll('input')].map(el => [el.name, el.value]))")
    page.close()
    return probe, answer, sent, values


def test_an_agents_fill_submits_the_form_in_the_same_step(browser):
    html = '<form id="search"><input name="q"></form><form><input name="user"><input name="pass" type="password"></form>'
    probe, answer, sent, _ = agent_fill(browser, html, LOGIN)
    assert probe == {"inputs": 3, "password": True, "passwordInForm": True}
    assert sorted(answer["filled"]) == ["password", "username"] and answer["submitted"] is True
    # The sign-in form, once, with what was filled; not the other form on the page.
    assert sent == [{"user": "gabriel", "pass": "pw-123"}]


def test_an_agents_fill_leaves_a_password_field_outside_a_form_empty(browser):
    html = '<input name="user"><input name="pass" type="password"><button>Go</button>'
    probe, answer, sent, values = agent_fill(browser, html, LOGIN)
    assert probe["password"] is True and probe["passwordInForm"] is False
    # Nothing to submit means the password would sit in the page for the agent to read: so nothing, not even the name.
    assert answer == {"filled": [], "refused": "no_form"}
    assert sent == [] and values == {"user": "", "pass": ""}
    # A person's own fill of the same page is unchanged.
    filled, values, _ = fill(browser, html, LOGIN)
    assert filled == ["password", "username"] and values["pass"] == "pw-123"


def test_an_agents_code_is_submitted_when_it_has_a_form_and_only_then(browser):
    _, answer, sent, _ = agent_fill(browser, '<form><input name="otp" autocomplete="one-time-code"></form>', {"code": "123456"})
    assert answer["filled"] == ["code"] and answer["submitted"] is True and sent == [{"otp": "123456"}]
    _, answer, sent, values = agent_fill(browser, '<input name="otp" autocomplete="one-time-code">', {"code": "123456"})
    assert answer["filled"] == ["code"] and answer["submitted"] is False and sent == [] and values == {"otp": "123456"}


def test_the_look_before_asking_reads_no_values_and_nothing_elsewhere(browser):
    page = browser.new_page()
    page.route("**/*", lambda route: route.fulfill(body='<!doctype html><body><input name="user" value="typed by someone">', content_type="text/html"))
    page.goto(f"{ORIGIN}/signin")
    assert page.evaluate(f"(origin) => {{ {SOURCE}; return probeFrame(origin); }}", ORIGIN) == {"inputs": 1, "password": False, "passwordInForm": False}
    assert page.evaluate(f"(origin) => {{ {SOURCE}; return probeFrame(origin); }}", "https://other.example") is None
    page.close()


def test_an_agents_fill_on_a_username_first_page_sends_that_form_on(browser):
    html = '<form id="search"><input name="q"></form><form><input name="email" type="email"><button>Next</button></form>'
    login = {**LOGIN, "username": "gabriel@example.com"}  # an e-mail box only submits an e-mail address
    _, answer, sent, _ = agent_fill(browser, html, login)
    assert answer["filled"] == ["username"] and answer["submitted"] is True
    assert sent == [{"email": "gabriel@example.com"}]

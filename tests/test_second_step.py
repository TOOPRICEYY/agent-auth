"""A site that takes the password and then wants something more is not signed in to, and nobody is told that it is."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor

import pytest
from playwright.async_api import async_playwright

from agent_auth.auth.base import Challenge
from agent_auth.auth.detect import _standing, detect
from conftest import chromium_path
from portal import HOME, QUIET, WAYS, Portal
from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


def page_of(title: str, body: str) -> str:
    return f"<!doctype html><title>{title}</title>{body}"


NAV = "<nav><a href=#a>Overview</a> <a href=#b>Orders</a> <a href=#c>Messages</a> <a href=#d>Payments</a> <a href=#e>Reports</a></nav>"
ASKS = {
    "portal": WAYS,
    "one button": page_of("Shop", "<h2>Two-step verification</h2><p>For your safety.</p><button>Send code</button>"),
    "radios": page_of("Bank", "<h1>Confirm it's you</h1><label><input type=radio name=w> •••• 1234</label><label><input type=radio name=w> g•••@mail.com</label><button>Next</button>"),
    "title only": page_of("Security check", "<p>Choose one</p><a href='#'>Email me a code</a><a href='#'>Call my phone</a>"),
    "shadow tree": page_of("x", "<div id=h></div><script>h.attachShadow({mode:'open'}).innerHTML='<h1>Verify your identity</h1><button>Text me a code</button>'</script>"),
}
IN = {
    "portal": HOME,
    "menu by its label": page_of("Mail", NAV + "<button aria-label='Account menu'><svg></svg></button><p>Hello</p>"),
    "sign-out by its address": page_of("App", NAV + "<a href='https://app.example/users/sign_out'><img alt=''></a><p>x</p>"),
    "a field named children": page_of("App", NAV + "<form><input name=children type=hidden><input name=matches type=hidden></form><a href='#'>Log out</a>"),
    "search and newsletter": page_of("Shop", NAV + "<h1>Hello, Gabriel</h1><input name=q placeholder=Search><a href='#'>Sign out</a><footer><input type=email></footer>"),
    "words about it": page_of("Shop", NAV + "<h1>Your orders</h1><p>We may verify your identity.</p><a href='#'>Email us</a><a href='#'>Sign out</a>"),
}
NEITHER = {
    "quiet": QUIET,
    "offer": page_of("Shop", "<h1>Welcome, Gabriel</h1><h2>Set up two-step verification</h2><button>Text me a code</button><a href='/logout'>Log out</a>"),
    "footer": page_of("News", "<h1>Today</h1><a href='#'>Email us</a><a href='#'>Text messages</a>"),
    # Reached with the password, a way to sign out on it, and still not in.
    **{f"shut {t}": page_of("Portal", f"<h1>{t}</h1><p>x</p>{b}<a href='#'>Log out</a>") for t, b in {
        "Your account is locked": "<a href='#'>Unlock your account</a>",
        "Your password has expired": "<input type=password>",
        "Two-factor authentication": "<button>Continue</button>",
        "Verify your identity": "<button>Continue</button>",
        "Set up two-factor authentication": "<button>Text me a code</button>",
        "Verify your email": "",
        "Tell us about you": "<input type=date>",
        "Insert your security key": "",
        "Approve sign in": "<p>Tap 42 in the app</p>",
        # In words nobody listed, or in another language: there is little else on them.
        "Stay signed in?": "<button>Yes</button><button>No</button>",
        "Choose an organization": "<button>Acme</button><button>Beta</button>",
        "Ihr Konto wurde gesperrt": "<a href='#'>Hilfe</a>",
        "本人確認": "<button>続ける</button>",
    }.items()},
    "a question over the page": page_of("App", NAV + "<a href='#'>Log out</a><div role=dialog>One thing first<button>Go on</button></div>"),
    "locked, with the site's menu": page_of("Portal", NAV + "<h1>Your account is locked</h1><a href='#'>Log out</a>"),
    "large text for a heading": page_of("Portal", "<div style='font-size:26px'>Verify your identity</div><a href='#'>Log out</a>"),
    "greeting": page_of("t", "<h1>Welcome back, Gabe</h1><button>Text me</button>"),
    "signed-out shop": page_of("Shop", "<h1>Deals</h1><a href='#'>My account</a><a href='#'>Sign in</a>"),
    "asks to sign in": page_of("Shop", "<h1>Welcome back! Please log in</h1><button>Continue</button>"),
}


@pytest.mark.parametrize("html, second, signed_in", [
    *(pytest.param(h, True, False, id=f"asks-{n}") for n, h in ASKS.items()),
    *(pytest.param(h, False, True, id=f"in-{n}") for n, h in IN.items()),
    *(pytest.param(h, False, False, id=f"neither-{n}") for n, h in NEITHER.items()),
])
def test_what_a_page_says_of_its_visitor(shared, html, second, signed_in):
    page = shared.context.new_page()
    page.set_content(html)
    said = page.evaluate(_standing())
    assert (said["second"], said["signedIn"]) == (second, signed_in)
    page.close()


SETTINGS = {
    "settings": page_of("Settings", "<h1>Two-factor authentication</h1><button>Text message</button><button>Authenticator app</button><a href='#'>Sign out</a>"),
    "mail": page_of("Mail", "<h1>Your security code</h1><button>Send email</button><a href='#'>Sign out</a>"),
}


@pytest.mark.parametrize("html", SETTINGS.values(), ids=SETTINGS)
def test_a_page_about_codes_is_a_question_only_right_after_a_login(html):
    async def look():
        async with async_playwright() as p:
            browser = await p.chromium.launch(executable_path=chromium_path(), headless=True)
            page = await browser.new_page()
            await page.set_content(html)
            got = await detect(page), await detect(page, entered=True)
            await browser.close()
            return got

    with ThreadPoolExecutor(1) as other:  # this thread has a browser of its own running
        assert other.submit(asyncio.run, look()).result() == (Challenge.NONE, Challenge.SECOND_STEP)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("second-step"), site=Portal())
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    (shared.home / "prompts.json").unlink(missing_ok=True)
    shared.context.clear_cookies()
    shared.site.posts.clear()
    shared.site.home, shared.site.second_step = HOME, True
    shared.page.goto(f"{shared.site.origin}/login")
    return shared


def hand_over(rig) -> dict:
    answer = rig.agent_signs_in(url=f"{rig.site.origin}/login")
    rig.phone_answers_session()
    until(lambda: answer, 90, "the agent's answer")
    return answer


def test_a_site_that_asks_how_to_send_a_code_is_not_called_signed_in(rig):
    answer = hand_over(rig)
    assert answer["status"] == "second_step_needed" and "Not signed in yet" in answer["detail"], answer
    # The half-finished sign-in is in the person's tab, and nobody chose for them.
    rig.page.wait_for_url("**/Authentication/SecondaryValidation", timeout=5000)
    assert rig.site.sent() == []


def test_a_page_that_shows_it_is_signed_in(rig):
    rig.site.second_step = False
    assert hand_over(rig)["status"] == "signed_in"


def test_a_page_that_shows_nothing_either_way_is_not_called_signed_in(rig):
    rig.site.second_step, rig.site.home = False, QUIET
    answer = hand_over(rig)
    assert answer["status"] == "unconfirmed" and "does not clearly show" in answer["detail"], answer


def test_the_sign_in_page_says_the_same(rig):
    from agent_auth.approvals.ask_page import PATH

    ask = rig.context.new_page()
    try:
        ask.goto(str(rig.daemon.base_url).rstrip("/") + PATH)
        ask.get_by_role("button", name=f"Sign in to {rig.site.origin} as work").click()
        rig.phone_answers_session()
        until(lambda: "second step needed" in ask.inner_text("#status"), 60, "the page to say so")
        said = ask.inner_text("#status")
        assert "Not signed in yet" in said and "fill_in_my_browser" not in said
    finally:
        ask.close()

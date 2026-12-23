"""The site misbehaves after the password or at the code. The chat is told what happened, and never that it is signed in."""

from __future__ import annotations

import threading
import time

import pytest

from agent_auth.approvals.models import SignedFillRequest, SignedRequest, Verdict
from failure_rig import FailureRig, read_post, titled, until
from test_extension_e2e import _SKIP

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = FailureRig.__new__(FailureRig)
    try:
        r.__init__(tmp_path_factory.mktemp("failures-site"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


def second_page(rig, body, path="/step", status=200):
    """After the password the site goes to `path` and shows this, to whoever has the half session."""
    def hook(method, at, h):
        if method == "GET" and (at == path or (at == "/Authentication/SecondaryValidation" and path == "/step")):
            if at != path:
                h._send("", 303, Location=path)
            elif h._sid in rig.site.half:
                h._send(body, status)
            else:
                h._send("", 303, Location="/login")
            return True
    rig.site.hook = hook


def after_password(rig, account="work"):
    page = rig.press(account=account)
    rig.phone_answers_session()
    return page


LOCKED = titled("Portal", "<h1>Your account is locked</h1><p>Too many attempts. Try again in 30 minutes.</p><a href='/unlock'>Unlock your account</a>")
UNKNOWN = {
    "birth-date": titled("Portal", "<h1>One more step</h1><p>Enter your date of birth.</p><form><input name=dob placeholder='MM/DD/YYYY'><button>Continue</button></form><a href='/logout'>Log out</a>"),
    "birth-date-plain": titled("Portal", "<h1>One more step</h1><p>Enter your date of birth.</p><form><input name=dob placeholder='MM/DD/YYYY'><button>Continue</button></form>"),
    "security-key": titled("Portal", "<h1>Insert your security key</h1><p>Touch it when it blinks.</p><button>Cancel and sign out</button>"),
    "number-match": titled("Portal", "<h1>Check your phone</h1><p>Open the Portal app and tap 42.</p><a href='#'>Log out</a>"),
    "new-password": titled("Portal", "<h1>Your password has expired</h1><p>Contact the help desk.</p><a href='/logout'>Log out</a>"),
    "verify-account": titled("Portal", "<h1>We noticed something unusual</h1><button>Verify your account</button>"),
}


ASKED = {"birth-date", "birth-date-plain", "security-key", "number-match"}  # there is something to do on the phone


def turned_down(rig) -> str:
    """The phone shows what the page wants, and the owner says no to that."""
    page = rig.press(account="work")
    first = rig.phone_answers_session()
    return said_no(rig, page, rig.asked(SignedFillRequest, {first.request.id}))


def said_no(rig, page, asked) -> str:
    rig.text_me(asked, verdict=Verdict.DENY)
    said = rig.told(page)
    time.sleep(7)  # a no keeps the site quiet for a while
    return said


def test_a_lockout_notice_is_not_signed_in(rig):
    second_page(rig, LOCKED)
    said = rig.told(after_password(rig))
    rig.clean()
    assert ": signed in." not in said, said
    assert "took the session" not in said, said


@pytest.mark.parametrize("kind", UNKNOWN)
def test_a_second_step_we_do_not_know_is_not_signed_in(rig, kind):
    second_page(rig, UNKNOWN[kind])
    said = turned_down(rig) if kind in ASKED else rig.told(after_password(rig))
    rig.clean()
    assert ": signed in." not in said, said


def test_an_error_page_after_the_password_is_told_as_one(rig):
    def hook(method, at, h):
        if method == "POST":
            read_post(h)
            h._send(titled("Error", "<h1>Something went wrong</h1><p>Internal server error</p>"), 500)
            return True
    rig.site.hook = hook
    said = rig.told(after_password(rig))
    rig.clean()
    assert "error" in said.lower() and "tie a session" not in said, said


def test_a_maintenance_page_is_told_as_one(rig):
    second_page(rig, titled("Down", "<h1>Service unavailable</h1><p>Back soon.</p>"), status=503)
    said = rig.told(after_password(rig))
    rig.clean()
    assert ": signed in." not in said and "error page" in said, said


def test_a_wrong_stored_password(rig):
    def hook(method, at, h):
        if method == "POST":
            read_post(h)
            h._send("", 303, Location="/login")
            return True
    rig.site.hook = hook
    said = rig.told(after_password(rig))
    rig.clean()
    assert "rejected the stored one" in said, said
    assert rig.site.hits.count("/login") == 1


def test_a_captcha_after_the_password_does_not_name_tools_or_windows_that_are_not_there(rig):
    rig.site.hook = lambda m, at, h: m == "GET" and at == "/hcaptcha" and (h._send("tick"), True)[1]
    rig.site.ways = titled("Portal", "<h1>Are you human?</h1><iframe src='/hcaptcha' width=300 height=80></iframe>")
    said = rig.told(after_password(rig))
    rig.clean()
    assert "captcha" in said.lower(), said
    assert "complete_sign_in" not in said and "open window" not in said, said


@pytest.mark.parametrize("wait", [8, 45])
def test_a_slow_page_after_the_password(rig, wait):
    gate = threading.Event()

    def hook(method, at, h):
        if method == "GET" and at == "/home":
            gate.wait(wait)
    rig.site.hook, rig.site.second_step = hook, False
    page = after_password(rig)
    said = rig.told(page, 150)
    gate.set()
    rig.clean()
    if wait == 8:
        assert ": signed in." in said, said
    else:
        assert ": signed in." not in said and "second step" not in said, said


def test_a_prompt_in_the_sites_app_that_nobody_answers(rig):
    second_page(rig, titled("Portal", "<h1>Approve the sign-in</h1><p>Approve the request on your phone.</p>"))
    rig.answer_within(8)
    said = rig.told(after_password(rig))
    rig.clean()
    assert ": signed in." not in said and "unavailable" in said, said


def test_a_prompt_in_the_sites_app_that_is_turned_down(rig):
    no = threading.Event()

    def hook(method, at, h):
        if method == "GET" and at == "/Authentication/SecondaryValidation" and h._sid in rig.site.half:
            h._send(titled("Portal", "<h1>Sign-in denied</h1><p>You turned down the request.</p>") if no.is_set() else
                    titled("Portal", "<h1>Approve the sign-in</h1><p>Approve the request on your phone.</p><script>setTimeout(()=>location.reload(),1000)</script>"))
            return True
    rig.site.hook = hook
    page = after_password(rig)
    until(rig.site.posts.__len__, 30)
    time.sleep(2)
    no.set()
    said = rig.told(page)
    rig.clean()
    assert ": signed in." not in said and "took the session" not in said, said


# -- at the code


def test_two_wrong_codes_then_the_right_one(rig):
    page, code = rig.up_to("code")
    seen = {code.request.id}
    reasons = [code.request.reason]
    for wrong in ("000000", "111111"):
        rig.enter(code, wrong)
        code = rig.asked(SignedRequest, seen)
        seen.add(code.request.id)
        reasons.append(code.request.reason)
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)
    rig.clean()
    assert rig.site.sent() == ["text"]


def test_the_phone_is_told_that_the_last_code_was_wrong(rig):
    page, code = rig.up_to("code")
    rig.enter(code, "000000")
    again = rig.asked(SignedRequest, {code.request.id})
    first, second = (c.request.model_dump(mode="json") for c in (code, again))
    changed = {k for k in first if first[k] != second[k]}
    page.close()
    rig.clean()
    assert changed - {"id", "created_at", "expires_at", "reply_key", "nonce"}, f"the second question reads just like the first; only {sorted(changed)} differ"


def test_code_after_wrong_code_ends_and_says_why(rig):
    page, code = rig.up_to("code")
    seen, n = {code.request.id}, 0
    while n < 8:
        n += 1
        rig.enter(code, f"{n:06d}")
        until(lambda: any(i not in seen for i in rig.pending_ids()) or not rig.said(page).startswith("Waiting"), 60, "the next question or the end")
        if not rig.said(page).startswith("Waiting"):
            break
        code = rig.asked(SignedRequest, seen)
        seen.add(code.request.id)
    said = rig.told(page)
    rig.clean()
    assert len(rig.site.codes()) <= 3, f"{len(rig.site.codes())} wrong codes were sent; told: {said}"
    assert "code" in said, said


def test_an_expired_code_and_a_page_with_only_send_a_new_one(rig):
    def hook(method, at, h):
        if method == "POST" and at.endswith("/check"):
            read_post(h)
            h._send("", 303, Location="/expired")
            return True
        if method == "GET" and at == "/expired":
            h._send(titled("Portal", "<h1>Verify your identity</h1><p>Your code has expired.</p><form method=post action='/Authentication/SecondaryValidation/send'><button name=way value=text>Send a new code to my phone</button></form>"))
            return True
    rig.site.hook = hook
    page, code = rig.up_to("code")
    rig.enter(code, "482913")
    again = rig.asked(SignedFillRequest, {code.request.id})
    assert "Your code has expired" in again.request.ask.says and [c.label for c in again.request.ask.choices] == ["Send a new code to my phone"]
    said = said_no(rig, page, again)
    assert ": signed in." not in said and rig.site.sent() == ["text"], said


def test_a_lockout_after_a_wrong_code(rig):
    def hook(method, at, h):
        if method == "POST" and at.endswith("/check"):
            read_post(h)
            h._send("", 303, Location="/locked")
            return True
        if method == "GET" and at == "/locked":
            h._send(LOCKED)
            return True
    rig.site.hook = hook
    page, code = rig.up_to("code")
    rig.enter(code, "000000")
    said = rig.told(page)
    rig.clean()
    assert ": signed in." not in said and "took the session" not in said, said


def test_a_wrong_code_that_throws_back_to_the_login(rig):
    def hook(method, at, h):
        if method == "POST" and at.endswith("/check"):
            read_post(h)
            rig.site.half.clear()
            h._send("", 303, Location="/login")
            return True
    rig.site.hook = hook
    page, code = rig.up_to("code")
    rig.enter(code, "000000")
    said = rig.told(page)
    rig.clean()
    assert rig.site.hits.count("/login") == 1, "the password went in once"
    assert "rejected the stored" not in said and "stored one" not in said, said


def test_a_code_that_is_not_digits(rig):
    page, code = rig.up_to("code")
    rig.enter(code, "12 34 56")
    said = rig.told(page)
    rig.clean()
    assert ": signed in." not in said and "code" in said, said


def test_authenticator_codes_turned_down(rig):
    """The stored seed is not this account's."""
    rig.site.ways = titled("Portal", "<h1>Two-factor</h1><p>Enter the code from your authenticator app.</p><form method=post action='/Authentication/SecondaryValidation/check'><input name=code autocomplete=one-time-code><button>Verify</button></form>")
    rig.site.hook = lambda m, at, h: m == "GET" and at.endswith("/code") and (h._send("", 303, Location="/Authentication/SecondaryValidation"), True)[1]
    said = rig.told(after_password(rig), 120)
    rig.clean()
    assert "authenticator app, and it did not take the ones it was given" in said, said


def test_a_code_box_that_does_not_say_what_it_is_for_is_asked_on_the_phone(rig):
    rig.site.ways = titled("Portal", "<h1>Almost there</h1><form method=post action='/Authentication/SecondaryValidation/check'><input id=otp name=code autocomplete=one-time-code><button>Go</button></form>")
    page = rig.press(account="plain")
    first = rig.phone_answers_session()
    rig.enter(rig.asked(SignedRequest, {first.request.id}), rig.site.code)
    said = rig.told(page)
    rig.clean()
    assert ": signed in." in said, said


def test_two_numbers_to_choose_from(rig):
    rig.site.ways = titled("Portal", "<h1>Verify your identity</h1><p>How would you like to receive your code?</p><button>Text •••• 1234</button><button>Text •••• 9876</button>")
    page = after_password(rig)
    asked = rig.asked(SignedFillRequest, ())
    assert [c.label for c in asked.request.ask.choices] == ["Text •••• 1234", "Text •••• 9876"]
    rig.text_me(asked, pick=asked.request.ask.choices[1].id)  # its buttons do nothing
    said = rig.told(page)
    rig.clean()
    assert "second step needed" in said, said



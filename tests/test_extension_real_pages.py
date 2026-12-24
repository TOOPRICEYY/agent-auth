"""The agent signing Chrome in on pages shaped like real sites (tests/realsites.py), with one approval on the phone.

Same rig as test_extension_e2e.py: a real Chromium with the extension, native
messaging, the daemon, a relay and a phone that answers.
"""

from __future__ import annotations

import pytest

pytest.importorskip("agent_auth_relay.app")

from fakesite import PASSWORD, USERNAME  # noqa: E402
from realsites import RealSite  # noqa: E402
from test_extension_e2e import _SKIP, Rig, until  # noqa: E402

from agent_auth import native_host  # noqa: E402

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("real-pages"), RealSite())
    except BaseException:
        r.close()
        raise
    yield r
    r.close()


@pytest.fixture(autouse=True)
def _signed_out(rig):
    (rig.home / "prompts.json").unlink(missing_ok=True)
    rig.site.posts.clear()
    rig.context.clear_cookies()
    yield
    rig.page.goto(f"{rig.site.origin}/blank")
    rig.page.evaluate("() => { localStorage.clear(); sessionStorage.clear(); }")
    rig.page.goto("about:blank")


def leftovers(page) -> list[str]:
    """Any field anywhere on the page that still holds the password."""
    return page.evaluate(
        """(pw) => { const found = []; const look = (root) => root.querySelectorAll("*").forEach((el) => {
             if (el.value === pw) found.push(el.name || el.id); if (el.shadowRoot) look(el.shadowRoot); });
           look(document); return found; }""",
        PASSWORD,
    )


def ask(rig, path: str, then_code: bool = False, **body) -> dict:
    """Open the page, have the agent ask, approve on the phone, and return what the agent was told.

    `then_code`: the page asks for a code after the password, so the phone is asked a second time.
    """
    if path:
        rig.page.goto(f"{rig.site.origin}{path}")
    answer = rig.agent_asks(**body)
    until(lambda: answer or rig.pending(), what="the phone or an answer")
    if not answer:
        first = rig.phone_answers()
        if then_code:
            assert rig.phone_answers_code(first, answer).request.methods == ["totp"]
    until(lambda: answer, 60, "the agent's answer")
    assert rig.pending() == []
    rig.send({"type": "seen", "tabId": rig.tab()})
    return answer


@pytest.mark.parametrize("path", ["/steps", "/r/invoices", "/framed", "/busy", "/sauce", "/outside", "/shadow", "/shadow-closed", "/token"])
def test_one_approval_signs_in(rig, path):
    answer = ask(rig, path, then_code=path == "/r/invoices")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert len(rig.site.attempts()) == (2 if path == "/r/invoices" else 1), rig.site.posts
    assert PASSWORD not in str(answer) and USERNAME not in str(answer)


def test_a_code_alone_is_filled_beside_a_password_already_typed(rig):
    rig.page.goto(f"{rig.site.origin}/together")
    rig.page.fill("[name=username]", USERNAME)
    rig.page.fill("[name=password]", PASSWORD)
    answer = ask(rig, "", fill="code")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert rig.site.attempts() == ["/together"]


DIGITS = ["tel", "number", "hidden", "waking", "keys", "paste", "ebay"]


@pytest.mark.parametrize("kind", DIGITS)
def test_a_code_goes_into_one_box_per_digit(rig, kind):
    answer = ask(rig, f"/digits/{kind}", fill="code")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert len(rig.site.attempts()) == 1, rig.site.posts


def test_trusting_the_device_is_not_agreed_to_for_the_owner(rig):
    answer = ask(rig, "/trusting", fill="code")
    assert answer["status"] == "filled", answer
    (_, form), = rig.site.posts
    assert "trust" not in form and form["terms"] == "yes"  # only that tick is taken out


def test_a_single_page_app_with_no_form_and_six_code_boxes(rig):
    answer = ask(rig, "/spa", then_code=True)
    assert answer["status"] == "filled", answer
    assert leftovers(rig.page) == []
    rig.page.get_by_text("Welcome back").wait_for(timeout=5000)
    assert rig.site.attempts() == ["/api/login", "/api/code"]  # each once


def test_a_whole_sign_in_with_its_code_on_one_approval(rig):
    for path, sent in (("/spa", ["/api/login", "/api/code"]), ("/r/invoices", ["/r/pass", "/r/code"])):
        rig.site.posts.clear()
        rig.context.clear_cookies()
        answer = ask(rig, path, fill="login")
        assert answer["status"] == "filled", answer
        rig.page.get_by_text("Welcome back").wait_for(timeout=5000)
        assert rig.site.attempts() == sent  # each once


@pytest.mark.parametrize("kind", ["ebay", "heading", "status"])
def test_an_error_page_after_the_password_is_not_reported_as_filled(rig, kind):
    answer = ask(rig, f"/after/{kind}")
    assert answer["status"] == "not_accepted" and "error page" in answer["detail"], answer
    assert "go back" not in answer["detail"] and "Error Page" not in answer["detail"]  # nothing the page itself says
    assert rig.site.attempts() == [f"/after/{kind}"]  # sent once


@pytest.mark.parametrize("kind", ["fine", "frame"])
def test_a_page_that_only_mentions_errors_is_not_taken_for_one(rig, kind):
    answer = ask(rig, f"/after/{kind}")
    assert answer["status"] == "filled" and "does not show that it is signed in" in answer["detail"], answer


def test_a_hand_over_that_ends_on_an_error_page_does_not_say_signed_in(rig):
    rig.page.goto(f"{rig.site.origin}/after/ebay")
    answer = rig.agent_signs_in(url=f"{rig.site.origin}/after/ebay")
    rig.phone_answers_session()
    until(lambda: answer, 120, "the agent's answer")
    assert answer["status"] == "failed" and "error page" in answer["detail"], answer


def test_a_wrong_password_is_reported_sent_once_and_not_left_on_the_page(rig):
    from agent_auth.vault.base import PasswordLogin, Secret

    rig.vault.set_password(rig.site.origin, "stale", PasswordLogin(USERNAME, Secret(PASSWORD + "x")))
    answer = ask(rig, "/spa", account="stale")
    assert answer["status"] == "not_accepted" and "Do not send it again" in answer["detail"], answer
    assert rig.site.attempts() == ["/api/login"]
    assert rig.page.input_value("#p") == ""


def test_a_page_that_does_not_ask_to_sign_in_never_rings_the_phone(rig):
    rig.page.goto(f"{rig.site.origin}/blank")
    for html in (
        '<form><input type="email" name="newsletter"><button>Subscribe</button></form>',
        '<form><input type="search" name="q"><button>Search</button></form>',
        '<h1>Create account</h1><form><input name="email"><input type="password" autocomplete="new-password"><input type="password"><button>Sign up</button></form>',
    ):
        rig.page.evaluate("(h) => { document.body.innerHTML = h; }", html)
        answer = rig.agent_asks()
        until(lambda: answer, 20, "the agent's answer")
        assert answer["status"] == "nothing_filled" and rig.pending() == [], (html, answer)


def passkey_answer(rig, path):
    import base64
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from test_extension_passkey import make_passkey

    from agent_auth.approvals.models import SignedRequest

    credential, public = make_passkey("localhost")
    rig.vault.save_passkey(rig.site.origin, "keys", credential)
    rig.page.goto(f"{rig.site.origin}{path}")
    answer = rig.agent_asks(fill="passkey", account="keys")
    waiting = until(lambda: answer or rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"], 30, "a request on the phone")
    assert not answer, answer
    signed = SignedRequest.model_validate(waiting[0]["envelope"])
    r = rig.relay.post(f"/v1/mailboxes/{rig.mailbox}/requests/{signed.request.id}/decision",
                       json={"envelope": rig.phone.decide(signed).model_dump(mode="json")})
    assert r.status_code == 202
    until(lambda: answer, 30, "the agent's answer")
    assert answer["status"] == "filled", answer
    until(lambda: rig.page.title() == "asserted", 10, "the page to be signed in")
    got = {k: base64.b64decode(v + "==") for k, v in rig.page.evaluate("window.assertion").items() if k != "id"}
    public.verify(got["signature"], got["authData"] + hashlib.sha256(got["clientDataJSON"]).digest(), ec.ECDSA(hashes.SHA256()))


def test_a_passkey_the_page_asks_for_while_loading_is_answered(rig):
    passkey_answer(rig, "/conditional")
    # The hook is gone, from this page, the next one, and the extension's register.
    rig.page.goto(f"{rig.site.origin}/blank")
    assert "native code" in rig.page.evaluate("navigator.credentials.get.toString()")
    assert rig.page.evaluate("sessionStorage.length") == 0
    assert rig.ext_page.evaluate("chrome.scripting.getRegisteredContentScripts().then(s => s.length)") == 0


# -- the same shapes by session hand-over: the broker signs in in its own browser, Chrome gets the session


@pytest.mark.parametrize("path", ["/steps", "/r/invoices", "/busy", "/sauce", "/outside", "/shadow", "/token", "/spa"])
def test_hand_over(rig, path):
    # What a signed-out visit leaves behind: a dead cookie of the same name that would win over the new one.
    rig.context.add_cookies([{"name": "sid", "value": "dead", "domain": "localhost", "path": path}])
    rig.page.goto(f"{rig.site.origin}{path}")
    answer = rig.agent_signs_in(url=f"{rig.site.origin}{path}")
    rig.phone_answers_session()
    until(lambda: answer, 120, "the agent's answer")
    assert answer["status"] == "signed_in", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=5000)
    assert len(rig.site.attempts()) == (2 if path in ("/spa", "/r/invoices") else 1), rig.site.posts


def test_a_hand_over_with_no_form_to_sign_in_on_never_rings_the_phone(rig):
    shown = {
        "/framed": "no sign-in form",  # the broker's own browser does not look inside frames
        "/refused": "HTTP 403",  # as eBay answers it
        "/digits/ebay": None,  # asks for something it has: goes on to the phone
    }
    for path, words in shown.items():
        rig.page.goto(f"{rig.site.origin}{path}")
        answer = rig.agent_signs_in(url=f"{rig.site.origin}{path}")
        until(lambda: answer or rig.pending_ids(), 30, "an answer or the phone")
        if words is None:
            assert not answer
            rig.phone_answers_session()
            until(lambda: answer, 90, "the agent's answer")
            assert answer["status"] == "signed_in", answer
            continue
        assert answer["status"] == "failed" and words in answer["detail"], answer
        assert "phone was not asked" in answer["detail"] and "fill_in_my_browser" in answer["detail"]
        assert rig.pending_ids() == []
        assert ("turn agent-auth's own browser away" in answer["detail"]) == (path == "/refused")


def test_a_password_is_not_sent_without_its_username(rig):
    answer = ask(rig, "/nameless")
    assert answer["status"] == "nothing_filled" and "username" in answer["detail"], answer
    answer = rig.agent_signs_in(url=f"{rig.site.origin}/nameless")
    rig.phone_answers_session()
    until(lambda: answer, 90, "the agent's answer")
    assert answer["status"] == "failed" and "username" in answer["detail"], answer
    assert rig.site.attempts() == []


def test_a_login_saved_for_a_neighbouring_address_needs_the_page_allowed_in_chrome_first(rig):
    """What happens where it is allowed: test_private_window_neighbour.py. In a guarded Chrome: test_agent_fill.py."""
    from agent_auth.vault.base import PasswordLogin, Secret

    rig.vault.set_password("https://www.shop.example", "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
    r = rig.daemon.post("/browser/agent-session", json={"url": "https://signin.shop.example/", "reason": "R"}, timeout=10).json()
    assert r["status"] == "not_allowed" and "options page" in r["detail"], r
    assert rig.pending() == [] and not (rig.home / "links.json").exists()


def test_with_the_site_not_allowed_in_chrome_the_agent_is_told_at_once(rig):
    import time

    from agent_auth.vault.base import PasswordLogin, Secret

    rig.vault.set_password("https://ungranted.example", "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
    for route in ("agent-fill", "agent-session"):
        began = time.time()
        r = rig.daemon.post(f"/browser/{route}", json={"url": "https://ungranted.example/", "reason": "R"}, timeout=60).json()
        assert r["status"] == "not_allowed" and "options page" in r["detail"], r
        assert time.time() - began < 6
    assert rig.pending() == []


def test_a_form_in_another_sites_frame_is_left_alone_and_pointed_at(rig):
    rig.page.goto(f"{rig.site.origin}/blank")
    rig.page.evaluate("(src) => { document.body.innerHTML = `<h1>Shop</h1><iframe src=\"${src}\"></iframe>`; }", f"{rig.other_origin}/framed/form")
    rig.page.frame_locator("iframe").locator("[name=password]").wait_for()
    answer = rig.agent_asks()
    until(lambda: answer, 20, "the agent's answer")
    assert answer["status"] == "nothing_filled" and rig.other_origin in answer["detail"], answer
    assert rig.pending() == [] and rig.page.frame_locator("iframe").locator("[name=password]").input_value() == ""


def test_a_remembered_computer_is_not_asked_for_the_code_and_it_goes_nowhere(rig):
    answer = ask(rig, "/sauce", fill="login")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=5000)
    # The signed-in page has one text box, whose contents are published. The unused code was not put there.
    assert [path for path, _ in rig.site.posts] == ["/plain"] and rig.page.input_value("[name=body]") == ""
    # Nor when the agent asks for one outright.
    answer = rig.agent_asks(fill="code")
    until(lambda: answer, 20, "the agent's answer")
    assert answer["status"] == "nothing_filled" and rig.pending() == [], answer


def test_a_page_that_never_finishes_loading_is_still_filled(rig):
    rig.page.goto(f"{rig.site.origin}/stalled", wait_until="commit")
    rig.page.locator("[name=password]").wait_for()
    answer = ask(rig, "")
    assert answer["status"] == "filled", answer
    assert rig.site.attempts() == ["/plain"]


def test_a_page_stuck_on_a_message_box_ends_the_request_and_the_next_one_works(rig):
    rig.page.goto(f"{rig.site.origin}/sauce")
    opened = []
    rig.page.once("dialog", lambda box: opened.append(box))  # left open, as with nobody at the computer
    rig.page.evaluate("() => { setTimeout(() => alert('Session expired'), 50); }")
    until(lambda: rig.page.wait_for_timeout(100) or opened, 5, "the box")
    answer = rig.agent_asks()
    until(lambda: rig.ext_page.wait_for_timeout(100) or answer, 40, "the agent's answer")
    assert answer["status"] in ("nothing_filled", "failed") and rig.pending() == [], answer
    opened[0].dismiss()
    answer = ask(rig, "/sauce")
    assert answer["status"] == "filled", answer


def test_the_passkey_mark_does_not_follow_into_a_window_the_page_opens(rig):
    rig.page.goto(f"{rig.site.origin}/conditional")
    rig.page.evaluate("() => sessionStorage.setItem('agent-auth.passkey', '1')")
    rig.page.evaluate((native_host.extension_dir() / "passkey_hook.js").read_text())
    assert "native code" not in rig.page.evaluate("navigator.credentials.get.toString()")
    assert rig.page.evaluate("sessionStorage.length") == 0  # read once, then gone: nothing for a new window to copy

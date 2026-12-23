"""A chat with nothing but the browser names boxes and passes on choices from agent-auth's own page.

It gets what the agent's tool gets, with the same checks, and what that page
refused before it still refuses: nothing typed into an open tab, and a limit
of its own on how often the phone rings.
"""

from __future__ import annotations

import json
import time

import pytest

from agent_auth.approvals.models import SignedFillRequest, SignedSessionRequest
from failure_rig import FailureRig, titled, until
from fakesite import PASSWORD
from test_extension_e2e import _SKIP

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]

# Nothing a rule would take for a sign-in: no form, names that mean nothing here, two password-like boxes' worth of doubt.
ODD = titled("Harbour", """<h1>Harbour office</h1><div><input id=a placeholder=Vessel><input id=b placeholder='Crew sign'><input id=p type=password placeholder='Watchword'>
<button onclick="document.title='wrong'">Sign in</button><button id=x>Weigh anchor</button></div>
<form method=post action=/login id=f hidden><input name=username><input name=password></form>
<script>x.onclick = () => { f.username.value = b.value; f.password.value = p.value; f.submit(); }</script>""")
NAMES = {"username-box": "#b", "password-box": "#p", "button-name": "Weigh anchor"}


def odd(method, path, h) -> bool:
    if method == "GET" and path == "/login":
        h._send(ODD)
        return True
    return False


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = FailureRig.__new__(FailureRig)
    try:
        r.__init__(tmp_path_factory.mktemp("steps"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


def name(page, names: dict):
    for box, text in names.items():
        page.fill(f"#{box}", text)


def finish(rig, page):
    """The rest by phone: text the code, type it."""
    first = rig.asked(SignedSessionRequest)
    rig.phone_answers_session()
    asked = rig.asked(SignedFillRequest, {first.request.id})
    rig.text_me(asked, pick=next(c.id for c in asked.request.ask.choices if "Text" in c.label))
    from agent_auth.approvals.models import SignedRequest

    rig.enter(rig.asked(SignedRequest, {first.request.id, asked.request.id}), rig.site.code)
    return first.request, rig.told(page)


def test_boxes_named_on_the_page_are_used_in_agent_auths_own_browser(rig):
    rig.site.hook = odd
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.chat()
    name(page, NAMES)
    first, said = finish(rig, rig.press(page))
    assert ": signed in." in said and PASSWORD not in said, said
    # Not what the rules would have taken, so the owner is told, in the page's words.
    assert "NOT the boxes agent-auth would use" in first.reason and "password “Watchword”" in first.reason and "button “Weigh anchor”" in first.reason
    assert rig.page.input_value("#p") if rig.page.query_selector("#p") else True
    assert ("/login", {"username": "gabriel", "password": PASSWORD}) in rig.site.posts


@pytest.mark.parametrize("names, words", [
    ({"username-box": "#b", "password-box": "#a"}, "password: that is not a box for it"),
    ({"password-box": "#nowhere"}, "password: nothing that can be seen"),
    ({"password-box": "input"}, "password: more than one thing"),
    ({"username-box": "#b", "password-box": "#p", "button-name": "Vessel"}, "button: nothing"),
    ({"button-name": "Weigh anchor"}, "at least one of them"),
], ids=["wrong-box", "missing", "several", "no-button", "button-only"])
def test_names_that_will_not_do_are_said_on_the_page_and_never_ring_the_phone(rig, names, words):
    rig.site.hook = odd
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.chat()
    name(page, names)
    rig.press(page)
    said = rig.told(page)
    assert words in said and "phone was not asked" in said and "fields" not in said.replace("The fields you named", "") and rig.pending_ids() == [], said
    page.get_by_role("button", name="Look again").click()
    page.locator("#button-name").wait_for()
    assert {k: page.input_value(f"#{k}") for k in names} == names  # still there, to be put right


TERMS = titled("Portal", """<h1>We updated our terms</h1><p>Please accept them to continue to your account.</p>
<button onclick="fetch('/did?agree')">I agree</button><button onclick="document.body.innerHTML='<h1>Your health at a glance</h1>'">Not now</button>""")


def pass_on(rig, page):
    page.get_by_role("button", name=f"Pass on what {rig.site.origin} asks now, for work").click()
    return page


def show(rig, body: str):
    rig.page.unroute_all()
    rig.page.route(f"{rig.site.origin}/now", lambda r: r.fulfill(content_type="text/html", body=body))
    rig.page.goto(f"{rig.site.origin}/now")


def test_a_choice_in_the_open_tab_is_passed_on_and_pressed(rig):
    show(rig, TERMS)
    page = pass_on(rig, rig.chat())
    asked = rig.asked(SignedFillRequest)
    ask = asked.request.ask
    assert "We updated our terms" in ask.says and [c.label for c in ask.choices] == ["I agree", "Not now"] and not asked.request.own_browser
    rig.text_me(asked, pick="c1")
    said = rig.told(page)
    assert "filled" in said and "fill=" not in said and "fill_in_my_browser" not in said, said
    assert rig.page.inner_text("h1") == "Your health at a glance"


def test_choices_that_only_the_chat_can_see(rig):
    show(rig, titled("Boats", "<h1>Which boat is yours?</h1><div id=a>Gannet</div><div id=b>Puffin</div><script>b.onclick = () => document.body.innerHTML = '<h1>Aboard</h1>'</script>"))
    page = rig.chat()
    page.fill("#choices", "#a\n#b\n")
    pass_on(rig, page)
    asked = rig.asked(SignedFillRequest)
    assert [c.label for c in asked.request.ask.choices] == ["Gannet", "Puffin"] and "The agent, not agent-auth" in asked.request.ask.says
    rig.text_me(asked, pick="c1")
    rig.told(page)
    assert rig.page.inner_text("body") == "Aboard"


QUESTION = titled("Portal", "<h1>Security question</h1><form><label>First pet? <input name=w id=w></label><button>Continue</button></form>")
CODE = titled("Portal", "<h1>Enter the code we texted you</h1><form><input name=code id=w autocomplete=one-time-code><button>Verify</button></form>")
LOGIN = titled("Portal", "<h1>Sign in</h1><form method=post><input name=username autocomplete=username><input id=w name=password type=password><button>Sign in</button></form>")


@pytest.mark.parametrize("body", [QUESTION, CODE, LOGIN], ids=["question", "code", "login"])
def test_nothing_is_ever_typed_into_the_open_tab(rig, body):
    show(rig, body)
    page = pass_on(rig, rig.chat())
    said = rig.told(page)
    assert rig.pending_ids() == [] and rig.page.input_value("#w") == "" and ": filled" not in said, said
    assert "signs in" in said or "Sign in" in said, said


@pytest.mark.parametrize("after", [QUESTION, CODE], ids=["question", "code"])
def test_nor_after_a_choice(rig, after):
    show(rig, titled("Portal", f"<h1>Verify it's you</h1><p>Choose how to verify your identity.</p><button onclick='document.write({json.dumps(after)})'>Ask me a question</button><button>Call me</button>"))
    page = pass_on(rig, rig.chat())
    asked = rig.asked(SignedFillRequest)
    rig.text_me(asked, pick="c0")
    said = rig.told(page)
    time.sleep(1)
    assert rig.pending_ids() == [] and rig.page.input_value("#w") == "", said
    assert "open tab" in said and ": filled" not in said, said


def test_passing_on_counts_for_the_pages_own_limit(rig):
    limit = rig.home / "page-prompts.json"
    limit.unlink(missing_ok=True)
    show(rig, TERMS)
    page = pass_on(rig, rig.chat())
    until(rig.pending_ids, 20, "the phone")
    assert len(json.loads(limit.read_text())["sent"]) == 1
    page.get_by_role("button", name="Take the request back").click()
    rig.told(page)
    until(lambda: not rig.pending_ids(), 10, "the phone to be clear")
    limit.write_text(json.dumps({"sent": [int(time.time())] * 50, "quiet": {}}))
    page.get_by_role("button", name="Look again").click()
    pass_on(rig, page)
    said = rig.told(page)
    limit.unlink()
    assert "Do not retry" in said and rig.pending_ids() == [], said


def test_an_odd_form_with_nothing_named_is_not_told_as_a_wrong_password(rig):
    """The button that says "Sign in" does nothing there. The login was never sent, and the chat hears what to do."""
    rig.site.hook = odd
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    rig.phone_answers_session()
    said = rig.told(page)
    assert "did nothing" in said and "name its boxes and the button" in said and "rejected" not in said, said
    assert not [p for p in rig.site.posts if p[0] == "/login"]


def test_a_sign_in_cut_off_by_the_limit_on_questions_says_so(rig):
    """The shared limit is reached between the login and the next question."""
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    until(rig.pending_ids, 30, "the phone")
    limit = rig.home / "prompts.json"
    limit.write_text(json.dumps({"sent": [int(time.time())] * 50, "quiet": {}}))
    rig.phone_answers_session()
    said = rig.told(page)
    limit.unlink()
    for words in ("unavailable", "agent-auth's own limit", "it can ask again in", "cut off there and is not finished", "It is not signed in"):
        assert words in said, said
    assert ".." not in said and rig.pending_ids() == [] and rig.site.sent() == [], said

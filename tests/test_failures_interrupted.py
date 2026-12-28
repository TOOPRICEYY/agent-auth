"""Something goes away in the middle of a sign-in, at each point where the phone is asked: the tab, the sign-in page, the extension, the daemon, the relay, the owner."""

from __future__ import annotations

import signal

import pytest

from agent_auth.approvals.models import SignedRequest
from failure_rig import FailureRig, until
from test_extension_e2e import _SKIP

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]
STAGES = ["first", "choice", "code"]
stages = pytest.mark.parametrize("stage", STAGES)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = FailureRig.__new__(FailureRig)
    try:
        r.__init__(tmp_path_factory.mktemp("failures-interrupted"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


@stages
def test_the_owner_never_answers(rig, stage):
    rig.answer_within(4)
    page, _ = rig.up_to(stage)
    said = rig.told(page, 40)
    rig.clean()
    assert "nobody answered" in said, said
    # Straight after: a short pause, which is said, and then it works.
    rig.answer_within(60)
    page.get_by_role("button", name="Look again").click()
    page.get_by_role("button", name=f"Sign in to {rig.site.origin} as work").click()
    until(lambda: rig.pending_ids() or "again in" in rig.said(page), 15, "the phone, or a reason")


@stages
def test_the_tab_is_closed(rig, stage):
    page, asked = rig.up_to(stage)
    rig.page.close()
    try:
        until(lambda: not rig.said(page).startswith("Waiting"), 8, "")
    except AssertionError:
        left = len(rig.pending_ids())
        # The phone still asks. The owner answers all of it.
        if stage == "first":
            _, asked = rig.up_to("choice", page)
        if stage != "code":
            rig.text_me(asked)
            asked = rig.asked(SignedRequest, {asked.request.id})
        rig.enter(asked, rig.site.code)
        said = rig.told(page)
        rig.clean()
        assert ": signed in." not in said
        pytest.fail(f"with the tab closed, {left} request stayed on the phone, and after all answers: {said}")
    said = rig.told(page)
    rig.clean()
    assert "tab" in said


@stages
def test_the_tab_goes_to_another_site(rig, stage):
    page, asked = rig.up_to(stage)
    rig.page.goto(f"{rig.other_origin}/login")
    if stage == "first":
        _, asked = rig.up_to("choice", page)
    if stage != "code":
        rig.text_me(asked)
        asked = rig.asked(SignedRequest, {asked.request.id})
    rig.enter(asked, rig.site.code)
    said = rig.told(page)
    rig.clean()
    assert "moved to another site" in said and "Nothing was changed" in said, said
    assert rig.page.url.startswith(rig.other_origin)
    assert not [c for c in rig.context.cookies() if c["name"] == "portal"]


@stages
def test_the_tab_goes_to_another_page_of_the_site(rig, stage):
    page, asked = rig.up_to(stage)
    rig.page.goto(f"{rig.site.origin}/login?again")
    if stage == "first":
        _, asked = rig.up_to("choice", page)
    if stage != "code":
        rig.text_me(asked)
        asked = rig.asked(SignedRequest, {asked.request.id})
    rig.enter(asked, rig.site.code)
    said = rig.told(page)
    rig.clean()
    assert ": signed in." in said, said


@pytest.mark.parametrize("how", ["close", "reload"])
@stages
def test_the_sign_in_page_goes_away_and_a_new_press_works_at_once(rig, stage, how):
    page, _ = rig.up_to(stage)
    if how == "close":
        page.close()
        page = rig.chat()
    else:
        page.reload()
        page.get_by_role("button", name="Look again").wait_for()
        rig.log("", "after reload the page says: " + repr(rig.said(page)), 0)
    rig.press(page)
    seen: set = set()
    until(lambda: rig.pending_ids() or not rig.said(page).startswith(("Asking", "Waiting")), 30, "the phone or an ending")
    if not rig.said(page).startswith(("Asking", "Waiting")):
        pytest.fail("pressed again at once: " + rig.told(page))
    until(lambda: len(rig.pending_ids()) == 1, 10, "only the new request on the phone")
    _, code = rig.up_to("code", page)
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)
    rig.clean()
    assert not seen


@stages
def test_take_the_request_back(rig, stage):
    page, _ = rig.up_to(stage)
    page.get_by_role("button", name="Take the request back").click()
    said = rig.told(page, 10)
    rig.clean()
    assert "withdrawn" in said
    rig.again(page)
    until(lambda: rig.pending_ids() or not rig.said(page).startswith(("Asking", "Waiting")), 30, "the phone or an ending")
    assert rig.pending_ids(), rig.told(page)


@stages
def test_the_extension_is_reloaded(rig, stage):
    page, _ = rig.up_to(stage)
    rig.reload_extension()
    said = rig.told(page, 20)
    rig.clean()
    assert "load this page again" in said.lower(), said
    page.reload()
    page.get_by_role("button", name="Look again").wait_for()
    rig.press(page)
    _, code = rig.up_to("code", page)
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL], ids=["stopped", "killed"])
@stages
def test_the_daemon_goes_away(rig, stage, how):
    page, _ = rig.up_to(stage)
    rig.stop_daemon(how)
    said = rig.told(page, 30)
    rig.daemon_up()
    page.reload()
    page.get_by_role("button", name="Look again").wait_for()
    left = len(rig.pending_ids())
    problems = []
    if left:
        problems.append(f"{left} dead request stays on the phone")
    if not any(w in said for w in ("again", "not signed in", "taken")):
        problems.append(f"told only: {said}")
    if rig.leftovers():
        problems.append(f"left behind: {rig.leftovers()}")
    # And it works again.
    old = set(rig.pending_ids())
    rig.press(page)
    try:
        first = until(lambda: next((i for i in rig.pending_ids() if i not in old), None) or not rig.said(page).startswith(("Asking", "Waiting")), 45, "the phone")
    except AssertionError:
        first = None
    if not isinstance(first, str):
        problems.append(f"pressing again: {rig.said(page)}")
    page.close()
    assert not problems, "; ".join(problems)


@stages
def test_the_relay_cannot_be_reached(rig, stage):
    page = None
    if stage == "first":
        rig.relay_down = True
        page = rig.press()
    else:
        page, asked = rig.up_to("first" if stage == "choice" else "choice")
        if stage == "choice":
            first = rig.phone_answers_session()
        else:
            rig.text_me(asked)
        rig.relay_down = True
        assert stage != "choice" or first
    try:
        said = rig.told(page, 90)
    finally:
        rig.relay_down = False
    assert ": signed in." not in said and "nobody answered" not in said, said
    assert "denied" not in said, said


def test_two_requests_at_once(rig):
    page, _ = rig.up_to("first")
    other = rig.press()
    texts = set()
    said = until(lambda: texts.add(rig.said(other)) or (not rig.said(other).startswith(("Asking", "Waiting")) and rig.said(other)), 20, "the second to end")
    rig.log("", said + " || on the way: " + str(texts), 0)
    assert len(rig.pending_ids()) == 1
    assert "already waiting" in said, said
    assert rig.said(page).startswith("Waiting"), "the first goes on"
    _, code = rig.up_to("code", page)
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)
    assert not [t for t in texts if t.startswith("Waiting")], f"the second was said to be waiting for the phone: {texts}"


def test_the_site_is_closed_before_the_press(rig):
    page = rig.chat()
    rig.page.goto("about:blank")
    rig.press(page)
    said = rig.told(page, 20)
    assert "No tab is open on that site" in said and not rig.pending_ids(), said


def test_a_sign_in_when_already_signed_in(rig):
    page, code = rig.up_to("code")
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)
    rig.clean()
    rig.again(page)
    said = rig.told(page)
    assert "signed in already" in said and not rig.pending_ids(), said
    # A page of the site that does not show it: the owner is asked, and the request can be taken back.
    rig.page.evaluate("document.body.innerHTML = '<h1>Opening hours</h1><p>We are open every day.</p>'")
    rig.again(page)
    _, code = rig.up_to("code", page)
    page.get_by_role("button", name="Take the request back").click()
    rig.told(page)
    rig.page.reload()
    assert "Your health at a glance" in rig.page.inner_text("body"), "the session that was there is untouched"



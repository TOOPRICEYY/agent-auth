"""Boxes that a chat named, and steps in a page's own words, where the sign-in goes on in the extension's private window."""

from __future__ import annotations

import json
import time

import pytest

from agent_auth.approvals.models import SignedFillRequest
from test_ask_page_steps import NAMES, name, odd
from test_extension_e2e import _SKIP
from test_private_window import PrivateRig, turned_away

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def private(tmp_path_factory):
    r = PrivateRig.__new__(PrivateRig)
    try:
        r.__init__(tmp_path_factory.mktemp("steps-private"))
        r.allow(True)
        yield r
    finally:
        r.close()


def test_boxes_named_on_the_page_are_used_in_the_private_window(private):
    rig = private.fresh()
    rig.site.hook = lambda *a: turned_away(*a) or odd(*a)
    rig.site.second_step = False
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.chat()
    name(page, NAMES)
    rig.press(page)
    asked = rig.in_the_window()
    assert asked.request.fields.differs and {p.what: p.label for p in asked.request.fields.parts} == {"username": "Crew sign", "password": "Watchword", "button": "Weigh anchor"}
    rig.fills(asked)
    said = rig.told(page, 90)
    assert ": signed in." in said, said
    rig.nothing_left()
    rig.done()


def test_a_way_chosen_in_the_private_window_is_not_offered_again_at_the_code(private):
    rig = private.fresh()
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    first = rig.in_the_window()
    rig.fills(first)
    asked = rig.asked(SignedFillRequest, {first.request.id})
    rig.text_me(asked, pick=next(c.id for c in asked.request.ask.choices if "Text" in c.label))
    code = rig.asked(SignedFillRequest, {first.request.id, asked.request.id})
    assert not code.request.can_text and not code.request.text_offer, "it is on its way already"
    rig.text_me(code, otp=rig.site.code)
    said = rig.told(page, 90)
    assert ": signed in." in said, said
    rig.nothing_left()
    rig.done()


def test_a_question_in_the_private_window_is_answered_on_the_phone(private):
    rig = private.fresh()
    from test_site_kinds import ANSWERED

    rig.site.ways, answers, _ = ANSWERED["a security question"]
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    first = rig.in_the_window()
    rig.fills(first)
    asked = rig.asked(SignedFillRequest, {first.request.id})
    assert asked.request.ask.inputs[0].label == "What was your first pet?" and not asked.request.own_browser
    rig.text_me(asked, answers=answers)
    said = rig.told(page, 90)
    assert ": signed in." in said and "Rex" not in said, said
    rig.nothing_left()
    rig.done()


def test_a_sign_in_cut_off_by_the_limit_in_the_private_window_says_so(private):
    rig = private.fresh()
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    first = rig.in_the_window()
    limit = rig.home / "prompts.json"
    limit.write_text(json.dumps({"sent": [int(time.time())] * 50, "quiet": {}}))
    rig.fills(first)
    said = rig.told(page, 90)
    limit.unlink()
    assert "agent-auth's own limit" in said and "cut off there and is not finished" in said and ": signed in." not in said, said
    rig.nothing_left()
    rig.done()

"""Whatever a page asks for at a step of a sign-in, answered from the phone alone, in the agent's one request."""

from __future__ import annotations

import sys

import pytest

pytest.importorskip("agent_auth_relay.app")

from quick import s  # noqa: E402
from test_extension_e2e import _SKIP, until  # noqa: E402
from test_extension_text_me import _fresh, rig  # noqa: E402, F401

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


def start(rig, page):  # noqa: F811
    rig.site.code_page = page
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(account="no-seed", fill="login")
    return answer, rig.phone_answers()


def told(rig):  # noqa: F811
    return [body.get("what") for path, body in rig.codes.posts if path == "/api/told"]


def test_a_choice_a_code_and_a_question_one_after_another(rig):  # noqa: F811
    answer, first = start(rig, "/text/steps")
    ways = rig.phone_answers_code(first, answer, pick="c1").request
    assert ways.ask.kind == "ways" and [c.label for c in ways.ask.choices] == ["SMS an •••12 → Weiter", "SMS an •••77 → Weiter"]
    assert "Wie sollen wir" in ways.ask.says and ways.follows
    code = rig.phone_answers_code(type("", (), {"request": ways}), answer, otp="482913")
    assert code.request.ask is None and not code.request.codes
    question = rig.phone_answers_code(code, answer, answers={"i0": "Rex the 2nd"}).request
    assert question.ask.inputs[0].label == "What was your first pet's name?" and question.ask.inputs[0].secret
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and "Rex" not in str(answer) and told(rig) == ["b", "482913", "Rex the 2nd"], answer


def test_a_yes_in_the_sites_own_app_needs_no_answer_here(rig):  # noqa: F811
    answer, first = start(rig, "/text/app")
    shown = until(lambda: next((p for p in rig.pending() if p.request.id != first.request.id), None), 30, "the number on the phone")
    assert shown.request.ask.kind == "wait" and shown.request.ask.show == "47"
    rig.page.evaluate("home()")
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and not rig.pending_ids(), answer


@pytest.mark.parametrize("says_done", [True, False], ids=["done-on-the-phone", "seen-by-itself"])
@pytest.mark.parametrize("page", ["words", "spinner", "nothing", "no-number"])
def test_a_texted_code_wanted_some_time_after_a_yes_elsewhere_is_asked_for(rig, page, says_done):  # noqa: F811
    answer, first = start(rig, f"/text/between-{page}")
    wait = asked(rig, first.request.id)
    assert wait.ask.kind == "wait"
    if says_done:
        rig.phone_answers()
        rig.page.wait_for_timeout(s(17_000))  # said before the site had heard of it
        assert not answer
    rig.page.evaluate("go()")
    code = asked(rig, first.request.id, wait.id)
    assert code.methods == ["otp"] and code.follows and not answer
    rig.phone_answers(otp="482913")
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and told(rig) == ["482913"] and not rig.pending_ids(), answer


def test_a_code_wanted_some_time_after_the_password_is_asked_for(rig):  # noqa: F811
    answer, first = start(rig, "/text/between-login")
    code = rig.phone_answers_code(first, answer, otp="482913").request
    assert code.methods == ["otp"] and code.follows
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and told(rig) == ["482913"], answer


def test_a_page_that_goes_on_before_its_question_reached_the_broker(rig):  # noqa: F811
    launcher, asked = rig.tmp / "native-host", rig.tmp / "asked"
    as_it_was = launcher.read_text()
    slow = rig.tmp / "slow_host.py"
    slow.write_text(f"""
import sys, time
import httpx
from agent_auth.native_host import main
post = httpx.Client.post
def slowly(self, url, **kw):
    if url == "/browser/fill":
        with open({str(asked)!r}, "a") as f:
            f.write("x")
        time.sleep(2.5)
    return post(self, url, **kw)
httpx.Client.post = slowly
sys.exit(main(sys.argv[1:]))
""")
    launcher.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{slow}' \"$@\"\n")
    try:
        answer, _ = start(rig, "/text/app")
        until(lambda: asked.exists() and asked.read_text() == "xx", 30, "the question to be on its way")
        rig.page.evaluate("home()")
        until(lambda: answer, 30, "the agent's answer")
    finally:
        launcher.write_text(as_it_was)
    assert answer["status"] == "filled" and not rig.pending_ids(), answer


def asked(rig, *known):  # noqa: F811
    return until(lambda: next((p for p in rig.pending() if p.request.id not in known), None), 30, "the next question").request


def test_a_clock_on_the_page_does_not_ring_again(rig):  # noqa: F811
    answer, first = start(rig, "/text/link")
    one = asked(rig, first.request.id)
    assert one.ask.kind == "wait" and one.ask.show == "" and "g•••@x.example" in one.ask.says
    rig.page.wait_for_timeout(s(8000))
    assert rig.pending_ids() == [one.id] and not answer
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and not rig.pending_ids(), answer


@pytest.mark.parametrize("second", ["Rex", "Max"])
def test_an_answer_that_is_turned_down_is_asked_for_once_more(rig, second):  # noqa: F811
    answer, first = start(rig, "/text/quiz")
    one = rig.phone_answers_code(first, answer, answers={"i0": "Tom"})
    two = rig.phone_answers_code(one, answer, answers={"i0": second})
    assert one.request.again is None and two.request.again is True
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == ("filled" if second == "Rex" else "not_accepted") and told(rig) == ["Tom", second], answer
    assert not rig.pending_ids() and second not in str(answer)


def test_terms_that_come_with_the_choice_are_put_to_the_owner_first(rig):  # noqa: F811
    answer, first = start(rig, "/text/late-terms")
    one = rig.phone_answers_code(first, answer, pick="c0")
    assert "49 dollars" not in str(one.request.ask)
    two = asked(rig, first.request.id, one.request.id)
    assert "49 dollars" in two.ask.says and told(rig) == []
    rig.phone_answers(pick="c1")
    until(lambda: answer, 60, "the agent's answer")
    assert told(rig) in ([], ["b"]), answer


def test_a_choice_that_does_nothing_is_not_called_done(rig):  # noqa: F811
    answer, first = start(rig, "/text/dead")
    rig.phone_answers_code(first, answer, pick="c1")
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "not_accepted" and "still shows the same" in answer["detail"], answer


def test_the_next_page_may_take_its_time_to_load(rig):  # noqa: F811
    answer, first = start(rig, "/text/then-slow")
    rig.phone_answers_code(first, answer, answers={"i0": "Rex"})
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "filled" and ("/text/still-loading", {"a": "Rex"}) in rig.codes.posts, answer


def test_an_answer_never_goes_into_the_address(rig):  # noqa: F811
    answer, first = start(rig, "/text/in-address")
    rig.phone_answers_code(first, answer, answers={"i0": "Rex"})
    until(lambda: answer, 60, "the agent's answer")
    assert "Rex" not in rig.page.url and answer["status"] == "not_accepted" and "address" in answer["detail"], answer
    assert rig.page.input_value("input[name=a]") == ""

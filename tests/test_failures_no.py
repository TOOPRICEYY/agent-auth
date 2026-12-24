"""The owner says no, at each point where the phone asks. In a daemon of its own: a no quiets the site (here for seconds)."""

from __future__ import annotations

import time

import pytest

from agent_auth.approvals.models import Verdict
from failure_rig import FailureRig, until
from quick import No
from test_extension_e2e import _SKIP

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


class NoRig(FailureRig):
    no_s = 8  # long enough for a slow machine to press again within it


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = NoRig.__new__(NoRig)
    try:
        r.__init__(tmp_path_factory.mktemp("failures-no"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


@pytest.mark.parametrize("stage", ["first", "choice", "code"])
def test_no(rig, stage):
    page, asked = rig.up_to(stage)
    if stage == "first":
        rig.phone_answers_session(Verdict.DENY)
    elif stage == "choice":
        rig.text_me(asked, verdict=Verdict.DENY)
    else:
        rig.reply(asked, rig.phone.decide(asked, Verdict.DENY).model_dump(mode="json"))
    said = rig.told(page, 20)
    assert ": denied." in said and "denied" in said, said
    rig.clean()
    assert rig.site.sent() == (["text"] if stage == "code" else [])
    assert not [c for c in rig.context.cookies() if c["name"] == "portal"] and rig.page.url.endswith("/login")
    # Straight after: refused in words, without the phone. Once the pause is over it works.
    rig.again(page)
    again = rig.told(page, 20)
    assert not rig.pending_ids() and "again in" in again, again
    No.wait_out()
    rig.again(page)
    until(lambda: rig.pending_ids() or not rig.said(page).startswith(("Asking", "Waiting")), 30, "the phone")
    assert rig.pending_ids(), rig.told(page)
    _, code = rig.up_to("code", page)
    rig.enter(code, rig.site.code)
    assert ": signed in." in rig.told(page)


def test_an_approval_without_a_code(rig):
    page, asked = rig.up_to("code")
    rig.reply(asked, rig.phone.decide(asked).model_dump(mode="json"))
    said = rig.told(page)
    rig.clean()
    assert ": signed in." not in said and "code" in said, said


def test_the_owner_answers_after_the_time_is_over(rig):
    """The tap comes in the moment the request runs out."""
    rig.answer_within(4)
    page, asked = rig.up_to("code")
    said = rig.told(page, 40)
    r = rig.relay.post(f"/v1/mailboxes/{rig.mailbox}/requests/{asked.request.id}/decision", json={"envelope": rig.phone.decide(asked, otp=rig.site.code).model_dump(mode="json")})
    assert r.status_code in (404, 410), r.status_code
    assert "nobody answered" in said


def test_the_ring_limit_reached_halfway(rig):
    """A sign-in with a texted code rings three times; the limit can be met after the password was used."""
    import json

    page = rig.chat()
    f = rig.home / "prompts.json"
    f.write_text(json.dumps({"sent": [int(time.time())] * 7, "quiet": {}}))
    rig.press(page)
    first = rig.phone_answers_session()
    assert first
    said = rig.told(page)
    rig.clean()
    assert "asked" in said and "not signed in" in said, said

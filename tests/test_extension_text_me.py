"""The page wants an authenticator code that is not stored, and the person would rather have one texted.

They say so on the phone. The extension then chooses that on the page and the
phone is asked for the texted code, all within the agent's one request.
"""

from __future__ import annotations

import pytest

pytest.importorskip("agent_auth_relay.app")

from fakesite import PASSWORD, USERNAME  # noqa: E402
from realsites import CONSENT, STOP, TEXTED, RealSite  # noqa: E402
from test_extension_e2e import _SKIP, Rig, until  # noqa: E402

from agent_auth.vault.base import PasswordLogin, Secret  # noqa: E402

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = Rig.__new__(Rig)
    r.codes = RealSite()
    try:
        r.__init__(tmp_path_factory.mktemp("text-me"), RealSite())
        r.site.code_at = r.codes.origin
        r.vault.set_password(r.site.origin, "no-seed", PasswordLogin(USERNAME, Secret(PASSWORD)))
        yield r
    finally:
        r.close()
        r.codes.close()


@pytest.fixture(autouse=True)
def _fresh(rig):
    for name in ("prompts.json", "links.json"):
        (rig.home / name).unlink(missing_ok=True)
    rig.site.posts.clear()
    rig.codes.posts.clear()
    rig.codes.texts.clear()
    rig.context.clear_cookies()
    yield
    rig.page.goto("about:blank")


def up_to_the_code(rig, page):
    """The password is approved and in; the phone is asked for a code, and may answer that it should be texted."""
    rig.site.code_page = page
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(account="no-seed", fill="login")
    first = rig.phone_answers()
    assert first.request.can_text is None  # nothing to text about a password
    second = rig.phone_answers_code(first, answer, text_instead=True)
    assert second.request.can_text and second.request.texted is None and second.request.methods == ["otp"]
    return answer, second


@pytest.mark.parametrize("page, how, button, says", [
    ("/text/ebay", "", "Text me", ["(•••) •••-••12", CONSENT]),
    ("/text/ebay-2", "", "Text me", ["6xx-xxx-xx63", CONSENT]),
    ("/text/card", "", "Text me", ["6xx-xxx-xx63", CONSENT]),
    ("/text/menu", "", "Text me at (•••) •••-••12", []),
    ("/text/radios", "sms", "Send code", ["•••• 12"]),
])
def test_the_site_texts_the_code_after_the_owner_saw_its_words_for_that(rig, page, how, button, says):
    answer, second = up_to_the_code(rig, page)
    nothing_yet = lambda: rig.codes.texts == [] or pytest.fail("texted before the owner said so")  # noqa: E731
    third = rig.phone_answers_code(second, answer, before=nothing_yet, text_instead=True)
    offer = third.request.text_offer
    assert offer.button == button and all(s in offer.says for s in says) and not any(w in offer.says for w in ("Email", "Call")), offer
    assert third.request.can_text and third.request.texted is None
    fourth = rig.phone_answers_code(third, answer, otp=TEXTED)
    assert fourth.request.texted and fourth.request.follows and fourth.request.can_text is None and fourth.request.text_offer is None
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and TEXTED not in str(answer), answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert rig.codes.texts == [how]  # once, and not by mail
    assert [p for p, _ in rig.codes.posts].count("/api/texted") == 1


def test_a_page_that_first_asks_how_to_send_a_code_is_put_to_the_owner_with_its_terms(rig):
    rig.site.code_page = "/text/ways"
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(account="no-seed", fill="login")
    second = rig.phone_answers_code(rig.phone_answers(), answer, text_instead=True)
    offer = second.request.text_offer
    assert offer.button == "Continue" and "••12" in offer.says and "marketing messages" in offer.says and "cut short" in offer.says and "Email" not in offer.says, offer
    assert second.request.methods == ["otp"] and second.request.follows
    third = rig.phone_answers_code(second, answer, before=lambda: None, otp=TEXTED)
    assert third.request.texted
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert rig.codes.texts == ["sms"]


@pytest.mark.parametrize("asked", ["login", "phone_code"])
def test_plain_buttons_under_a_question_about_the_code_are_put_to_the_owner(rig, asked):
    """MyChart. Whether the page comes after the password or the agent asks for the code by itself."""
    if asked == "login":
        rig.site.code_page = "/text/mychart"
        rig.page.goto(f"{rig.site.origin}/far")
        answer = rig.agent_asks(account="no-seed", fill="login")
        second = rig.phone_answers_code(rig.phone_answers(), answer, text_instead=True)
    else:
        rig.page.goto(f"{rig.codes.origin}/text/mychart")
        answer = rig.agent_asks(origin=rig.codes.origin, account="no-seed", fill="phone_code")
        second = rig.phone_answers(text_instead=True)
    offer = second.request.text_offer
    assert offer.button == "Text to my phone" and STOP in offer.says and "email" not in offer.says, offer
    third = rig.phone_answers_code(second, answer, otp=TEXTED)
    assert third.request.texted
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert len(rig.codes.texts) == 1


@pytest.mark.parametrize("page", ["/text/sale", "/text/receipt"])
def test_texts_that_are_not_about_signing_in_are_left_alone(rig, page):
    rig.page.goto(f"{rig.codes.origin}{page}")
    answer = rig.agent_asks(origin=rig.codes.origin, account="no-seed", fill="phone_code")
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "nothing_filled" and rig.pending_ids() == [], answer


@pytest.mark.parametrize("page, why", [("/text/two", "more than one phone number"), ("/text/none", "no such option was found")])
def test_where_that_is_not_plain_the_agent_is_asked_to_do_it_and_may_ask_again_at_once(rig, page, why):
    answer, _ = up_to_the_code(rig, page)
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "text_me" and "fill=phone_code" in answer["detail"] and why in answer["detail"], answer
    assert rig.codes.texts == [] and rig.pending_ids() == []
    # The agent has chosen it, and asks for the texted code. No pause as after a Deny.
    rig.codes.texts.append("by the agent")
    rig.page.goto(f"{rig.codes.origin}/text/boxes")
    answer = rig.agent_asks(origin=rig.codes.origin, account="no-seed", fill="phone_code")
    rig.phone_answers(otp=TEXTED)
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled", answer


# Last: a no makes agent-auth hold off that login for a minute.
def test_a_no_after_the_sites_words_has_nothing_texted(rig):
    from agent_auth.approvals.models import Verdict

    answer, second = up_to_the_code(rig, "/text/ebay")
    rig.phone_answers_code(second, answer, verdict=Verdict.DENY)
    until(lambda: answer, 20, "the agent's answer")
    assert answer["status"] == "denied" and rig.codes.texts == [], answer

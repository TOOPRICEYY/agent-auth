"""A sign-in that goes on at another address of the same site, and codes that only the person has.

As on eBay: the password on one address, the code on another, in six boxes.
Two ports of localhost stand in for the two addresses. A real Chromium with the
extension, the daemon, a relay and a phone that answers.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("agent_auth_relay.app")

from fakesite import PASSWORD, SEED, USERNAME  # noqa: E402
from quick import PAGE_CLOCK  # noqa: E402
from realsites import RealSite  # noqa: E402
from test_extension_e2e import _SKIP, Rig, until  # noqa: E402

from agent_auth.auth.totp import totp  # noqa: E402
from agent_auth.vault.base import PasswordLogin, Secret  # noqa: E402

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = Rig.__new__(Rig)
    r.codes = RealSite()
    r.codes.clock = PAGE_CLOCK
    try:
        r.__init__(tmp_path_factory.mktemp("linked"), RealSite())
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
    rig.context.clear_cookies()
    yield
    rig.page.goto("about:blank")


def links(rig) -> list[tuple]:
    path = rig.home / "links.json"
    return [(r["login"], r["address"], r["scope"]) for r in json.loads(path.read_text())] if path.exists() else []


def signed_in(rig, answer):
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert len(rig.site.attempts()) == 1 and len(rig.codes.attempts()) == 1


def test_the_first_time_the_phone_links_the_two_and_after_that_one_approval_is_enough(rig):
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(fill="login")
    first = rig.phone_answers().request
    assert first.methods == ["password", "totp"] and first.login_origin is None and first.code_origins is None
    until(lambda: rig.pending_ids() and rig.pending()[0].request.id != first.id, 20, "the question about the code")
    assert not answer  # the agent has heard nothing: it need not look at the page, or ask
    second = rig.phone_answers(link="code").request
    assert (second.origin, second.login_origin, second.link, second.follows) == (rig.codes.origin, rig.site.origin, "ask", True)
    assert second.methods == ["totp"] and second.account == "work"
    signed_in(rig, answer)
    assert links(rig) == [(rig.site.origin, rig.codes.origin, "code")]

    rig.site.posts.clear(), rig.codes.posts.clear(), rig.context.clear_cookies()
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(fill="login")
    only = rig.phone_answers().request
    assert only.code_origins == [rig.codes.origin]  # the phone names it
    signed_in(rig, answer)
    assert rig.pending_ids() == []


def test_a_texted_code_is_asked_for_on_the_phone_without_the_agent(rig):
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(account="no-seed", fill="password")
    first = rig.phone_answers().request
    until(lambda: rig.pending_ids() and rig.pending()[0].request.id != first.id, 20, "the question about the code")
    signed = rig.pending()[0].request
    assert signed.methods == ["otp"] and signed.wants_otp and signed.keys == [] and signed.link == "ask"
    rig.phone_answers(otp=totp(SEED))  # stands in for the texted code
    signed_in(rig, answer)
    assert totp(SEED) not in json.dumps(answer)
    assert links(rig) == [(rig.site.origin, rig.codes.origin, "code")]


def test_a_login_stored_for_a_neighbour_is_used_once_the_owner_links_it_for_the_password(rig):
    rig.page.goto(f"{rig.codes.origin}/plain-form")
    answer = rig.agent_asks(origin=rig.codes.origin, account="work")
    signed = rig.phone_answers().request
    assert (signed.origin, signed.login_origin, signed.link) == (rig.codes.origin, rig.site.origin, "ask")
    until(lambda: answer, 30, "the agent's answer")
    assert answer["status"] == "filled", answer
    rig.page.get_by_text("Welcome back").wait_for(timeout=8000)
    assert links(rig) == [(rig.site.origin, rig.codes.origin, "all")]


def test_a_hand_over_types_the_code_on_a_linked_address_only(rig):
    from agent_auth.approvals.links import Links
    from agent_auth.audit.log import AuditLog

    for linked in (False, True):
        if linked:
            Links(rig.home / "links.json", AuditLog(rig.home / "audit.jsonl")).add(rig.site.origin, rig.codes.origin, "code", "test")
        rig.page.goto(f"{rig.site.origin}/far")
        answer = rig.agent_signs_in(url=f"{rig.site.origin}/far")
        rig.phone_answers_session()
        until(lambda: answer, 60, "the agent's answer")
        assert len(rig.codes.attempts()) == (1 if linked else 0), (answer, rig.codes.posts)
        if not linked:
            assert answer["status"] == "failed" and rig.codes.origin in answer["detail"], answer


@pytest.mark.parametrize("rule", ["agent_fill = false", "fill_in_browser = false", "blocked = true", 'methods = ["password"]'])
def test_a_linked_address_the_owner_closed_since_gets_no_code(rig, rule):
    from agent_auth.approvals.links import Links
    from agent_auth.audit.log import AuditLog

    Links(rig.home / "links.json", AuditLog(rig.home / "audit.jsonl")).add(rig.site.origin, rig.codes.origin, "code", "test")
    policy = rig.home / "policy.toml"
    before = policy.read_text()
    policy.write_text(f'{before}\n[site."{rig.codes.origin}"]\n{rule}\n')
    try:
        rig.page.goto(f"{rig.site.origin}/far")
        answer = rig.agent_asks(fill="login")
        assert rig.phone_answers().request.code_origins is None
        until(lambda: answer, 40, "the agent's answer")
        assert rig.codes.attempts() == [] and rig.pending_ids() == [], answer
        if "fill" in rule:
            return  # these two are about the person's Chrome
        rig.context.clear_cookies()
        rig.page.goto(f"{rig.site.origin}/far")
        answer = rig.agent_signs_in(url=f"{rig.site.origin}/far")
        rig.phone_answers_session()
        until(lambda: answer, 60, "the agent's answer")
        assert answer["status"] != "signed_in" and rig.codes.attempts() == [], answer
    finally:
        policy.write_text(before)


# These two last: a no makes agent-auth hold off that address for a while.
def test_a_no_to_the_link_leaves_it_unlinked_and_the_code_unsent(rig):
    from agent_auth.approvals.models import Verdict

    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(fill="login")
    first = rig.phone_answers().request
    until(lambda: rig.pending_ids() and rig.pending()[0].request.id != first.id, 20, "the question about the code")
    rig.phone_answers(Verdict.DENY)
    until(lambda: answer, 20, "the agent's answer")
    assert answer["status"] == "denied" and "password was filled" in answer["detail"], answer
    assert links(rig) == [] and rig.codes.attempts() == []


def test_an_app_too_old_to_show_both_addresses_cannot_link_them(rig):
    rig.page.goto(f"{rig.site.origin}/far")
    answer = rig.agent_asks(account="no-seed", fill="password")
    first = rig.phone_answers().request
    until(lambda: rig.pending_ids() and rig.pending()[0].request.id != first.id, 20, "the question about the code")
    rig.phone_answers(otp="123456", unlinkable=True)
    until(lambda: answer, 20, "the agent's answer")
    assert answer["status"] == "rejected" and "too old" in answer["detail"], answer
    assert links(rig) == [] and rig.codes.attempts() == []

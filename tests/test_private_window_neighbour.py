"""A login stored for one address of a site, and the site's sign-in form on another: linked on the phone, then the same sign-in goes on.

The login here is stored for signin.shop.test and the form is on www.shop.test. Nothing of it may go there before the owner
has said on the phone that the two belong together, and never into the tab.
"""

from __future__ import annotations

import json

import pytest

from agent_auth.approvals.models import SignedFillRequest, Verdict
from quick import s
from test_extension_e2e import _SKIP, until
from test_failures_private_window_hosts import HostsRig

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


# As the options page grants them. The portal's session cookie has no "Secure" mark, so Chrome shows it only with the second.
BOTH = ["https://*.shop.test/*", "http://*.shop.test/*"]


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = HostsRig.__new__(HostsRig)
    try:
        r.granted = BOTH
        r.__init__(tmp_path_factory.mktemp("neighbour"))
        r.allow(True)
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    (shared.home / "links.json").unlink(missing_ok=True)
    r = shared.fresh()
    r.site.second_step = False
    r.www = f"https://www.shop.test:{r.site.port}"
    yield r
    shared.done()


def links(rig):
    path = rig.home / "links.json"
    return [(x["login"], x["address"], x["scope"]) for x in json.loads(path.read_text())] if path.exists() else []


def asked_for_the_link(rig, link="ask", answer=()):
    until(lambda: rig.pending_ids() or answer, 60, "the phone")
    assert not answer, str(answer)
    signed = rig.asked(SignedFillRequest)
    asked = signed.request
    assert (asked.origin, asked.login_origin, asked.link, asked.account) == (rig.www, rig.site.origin, link, "work")
    assert "in a private window" in asked.reason and "password" in [m.value for m in asked.methods]
    assert rig.passwords == []
    return signed


def signed_in(rig, answer):
    until(lambda: answer, 90, "the agent's answer")
    assert answer["status"] == "signed_in" and "private window" in answer["detail"], answer
    assert len(rig.passwords) == 1 and links(rig) == [(rig.site.origin, rig.www, "all")]
    rig.nothing_left()


def test_the_phone_links_the_two_once_and_the_sign_in_goes_on(rig):
    for link in ("ask", "all"):
        rig.passwords.clear()
        rig.context.clear_cookies()
        rig.page.goto(f"{rig.www}/login")
        answer = rig.agent_signs_in(url=f"{rig.www}/login")
        rig.fills(asked_for_the_link(rig, link, answer))
        signed_in(rig, answer)


def test_from_the_page_that_lists_what_can_be_signed_in(rig):
    rig.page.goto(f"{rig.www}/login")
    page = rig.chat()
    page.get_by_role("button", name=f"Sign in to {rig.www} as work ({rig.site.origin})").click()
    rig.fills(asked_for_the_link(rig))
    said = rig.told(page, 90)
    assert ": signed in." in said, said
    assert links(rig) == [(rig.site.origin, rig.www, "all")]
    rig.nothing_left()


@pytest.mark.parametrize("front_page_open", [False, True])
def test_the_agent_names_the_stored_address_and_the_site_has_gone_on_to_the_other(rig, front_page_open):
    front = None
    if front_page_open:
        rig.serve({"GET /front": "<title>Shop</title><h1>The shop</h1><p>News of the week.</p>"})
        front = rig.context.new_page()
        front.goto(f"{rig.site.origin}/front")
    rig.page.goto(f"{rig.www}/login")
    answer = rig.agent_signs_in(url=f"{rig.site.origin}/front")
    if front:  # the page the agent named is open and is tried first; a slow site rings the phone for that, as always
        until(lambda: rig.pending_ids() or answer, 60, "the phone")
        if rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"][0]["envelope"]["request"]["kind"] == "browser_session":
            first = rig.phone_answers_session()
            until(lambda: rig.pending_ids() and first.request.id not in rig.pending_ids(), 60, "the question about the other address")
    rig.fills(asked_for_the_link(rig, answer=answer))
    signed_in(rig, answer)
    if front:
        front.close()


def test_not_linked_nothing_goes_there(rig):
    rig.page.goto(f"{rig.www}/login")
    answer = rig.agent_signs_in(url=f"{rig.www}/login")
    rig.fills(asked_for_the_link(rig), verdict=Verdict.DENY)
    until(lambda: answer, 60, "the agent's answer")
    assert answer["status"] == "denied" and rig.passwords == [] and links(rig) == [], answer
    rig.nothing_left()


@pytest.mark.parametrize("closed", ["www", "signin"])
def test_an_address_the_owner_closed_gets_nothing(rig, closed):
    policy = rig.home / "policy.toml"
    before = policy.read_text()
    here, there = f'[site."{rig.www}"]\nagent_fill = false\n', f'[site."{rig.site.origin}"]'
    policy.write_text(f"{before}\n{here}" if closed == "www" else before.replace(there, f"{there}\nagent_fill = false") if there in before else f"{before}\n{there}\nagent_fill = false\n")
    try:
        rig.page.goto(f"{rig.www}/login")
        assert f"Sign in to {rig.www}" not in rig.chat().inner_text("main")
        for url in (f"{rig.www}/login", f"{rig.site.origin}/login"):
            answer = rig.agent_signs_in(url=url)
            until(lambda: answer, 60, "the agent's answer")
            assert answer["status"] in ("refused", "off", "failed", "wrong_tab"), answer
        assert rig.pending_ids() == [] and rig.passwords == [] and rig.private() == []
    finally:
        policy.write_text(before)


def test_with_both_granted_the_options_page_names_the_site_once(rig):
    rig.ext_page.reload()
    until(lambda: "shop.test" in rig.ext_page.inner_text("#granted"), 10, "the list")
    assert rig.ext_page.locator("#granted li").count() == 1 and not rig.ext_page.locator("#cookies").is_visible()


def test_without_incognito_it_says_what_to_do_and_asks_nothing(rig):
    rig.allow(False)
    try:
        rig.page.goto(f"{rig.www}/login")
        answer = rig.agent_signs_in(url=f"{rig.www}/login")
        until(lambda: answer, 60, "the agent's answer")
        assert answer["status"] == "failed" and "Incognito" in answer["detail"] and "stored for" in answer["detail"], answer
        assert rig.pending_ids() == [] and rig.passwords == [] and links(rig) == []
    finally:
        rig.allow(True)
        rig.page.wait_for_timeout(s(1000))

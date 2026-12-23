"""Two linked Chromes on one computer, both with the site open: the person's own and the agent's.

Seen on a real Mac: the person approved, their own Chrome was signed in, and the
agent was told "signed_in" while its Chrome was not.
"""

from __future__ import annotations

import shutil
import time

import pytest

from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]
HANDLES = ("context", "ext_page", "page", "browser_key", "pin", "profile")


def test_only_the_chrome_the_agent_drives_is_signed_in(tmp_path):
    r = Rig.__new__(Rig)
    contexts = []
    try:
        r.__init__(tmp_path)
        contexts.append(r.context)
        mine = {h: getattr(r, h) for h in HANDLES}
        r.profile = tmp_path / "agents-profile"
        shutil.copytree(mine["profile"] / "NativeMessagingHosts", r.profile / "NativeMessagingHosts")
        # A request made while only the first Chrome is known, still on the phone when the second one starts.
        mine["page"].goto(f"{r.site.origin}/login")
        early = r.agent_signs_in()
        until(r.pending_ids, what="a request on the phone")
        r.open_chrome()  # from here on, r is the agent's Chrome
        until(lambda: early, 10, "the agent to be told")
        assert early["status"] == "needs_choice" and "showed up" in early["detail"], early
        until(lambda: not r.pending_ids(), 5, "the request to leave the phone")
        contexts.append(r.context)
        assert r.browser_key != mine["browser_key"]
        # The owner gives it a name on its options page.
        r.ext_page.fill("#new-name", "Agent")
        r.ext_page.click("#rename button")
        r.ext_page.get_by_text("Renamed.").wait_for()
        assert "“Agent " in r.ext_page.inner_text("#name")

        for page in (r.page, mine["page"]):
            page.goto(f"{r.site.origin}/login")
        known = r.home / "agent-browsers.json"
        until(lambda: known.exists() and known.read_text().count("Chrome ") >= 1 and "Agent " in known.read_text(), 60, "both to say their names")

        unclear = r.agent_signs_in()
        until(lambda: unclear, 5, "an answer")
        assert unclear["status"] == "needs_choice" and "“Agent " in unclear["detail"] and "“Chrome " in unclear["detail"], unclear
        assert r.pending_ids() == []

        for ask, answer in ((r.agent_signs_in, r.phone_answers_session), (r.agent_asks, r.phone_answers)):
            r.page.goto(f"{r.site.origin}/login")
            got = ask(browser="Agent")
            first = answer()  # checks that the key in the request is this Chrome's, not the other's
            if answer == r.phone_answers:
                r.phone_answers_code(first, got)  # the page asks for a code: the same check, for the same Chrome
            until(lambda: got, 60, "the agent's answer")
            assert got["status"] in ("signed_in", "filled") and "(In “Agent " in got["detail"], got
            r.context.clear_cookies()
        time.sleep(0.5)
        assert mine["context"].cookies() == [] and mine["page"].url.endswith("/login")
        assert mine["page"].input_value("input[name=password]") == ""
    finally:
        for context in contexts[:1]:
            try:
                context.close()
            except Exception:
                pass
        r.close()

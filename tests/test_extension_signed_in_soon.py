"""How soon a handed-over session is called signed in: at once where agent-auth's own browser saw the page to its end, and not
where something the page fetched there has put a question over it."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("agent_auth_relay.app")

from failure_rig import HOME, FailureRig  # noqa: E402
from quick import s  # noqa: E402
from test_extension_e2e import _SKIP, until  # noqa: E402

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]

# Looks signed in from the first moment. What it fetches takes a while, and then there is a question over it.
ASKS_LATE = HOME + """<div id="more"></div><script>fetch("/approved").then((r) => r.text()).then(() => {
  document.getElementById("more").innerHTML = '<div role="dialog"><h2>Verify your identity</h2><p>Choose how to go on.</p></div>'; });</script>"""


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = FailureRig.__new__(FailureRig)
    try:
        r.__init__(tmp_path_factory.mktemp("soon"))
        yield r
    finally:
        r.close()


def _hand_over(rig):
    rig.site.second_step = False
    answer = rig.agent_signs_in(account="plain", url=f"{rig.site.origin}/login")
    rig.phone_answers_session()
    tapped = time.time()
    until(lambda: answer, 60, "the agent's answer")
    return answer, time.time() - tapped


def test_a_page_seen_to_its_end_is_not_watched_for_long(rig):
    rig.fresh()
    answer, took = _hand_over(rig)
    assert answer["status"] == "signed_in", answer
    assert took < 5  # the wait for a page nobody had seen before is five seconds by itself


def test_a_question_that_a_slow_call_brings_is_waited_for(rig):
    rig.fresh()

    def slow(method, path, handler):
        if path == "/approved":
            time.sleep(0.8)  # longer than the look that calls a page finished, shorter than what counts as background work
        return False

    rig.site.hook, rig.site.home = slow, ASKS_LATE
    answer, _ = _hand_over(rig)
    assert answer["status"] != "signed_in", answer


def test_a_question_that_comes_later_here_than_in_our_own_browser_is_waited_for(rig):
    """Our own browser has its answer at once and no question. In the tab the same call takes longer, and brings one."""
    rig.fresh()
    calls = []

    def slow_here(method, path, handler):
        if path == "/approved":
            calls.append(path)
            if len(calls) > 1:
                time.sleep(s(3))
        return False

    asks_here = ASKS_LATE.replace(".then(() => {", ".then(() => { if (performance.now() < 500) return;")
    rig.site.hook, rig.site.home = slow_here, asks_here
    answer, _ = _hand_over(rig)
    assert len(calls) == 2 and answer["status"] != "signed_in", answer

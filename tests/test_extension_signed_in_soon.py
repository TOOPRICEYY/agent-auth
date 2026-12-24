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
    took = {"finished": [], "not known": []}
    # The second calls one address twice, so that it may go on doing so: then it is watched for the full five seconds.
    # A busy computer can make any one sign-in slow, so the quickest of a few counts.
    for _ in range(4):
        for name, more in (("finished", ""), ("not known", "<script>fetch('/approved'); fetch('/approved');</script>")):
            rig.fresh()
            rig.site.home = HOME + more
            answer, seconds = _hand_over(rig)
            assert answer["status"] == "signed_in", answer
            took[name].append(seconds)
        if min(took["finished"]) < min(took["not known"]) - s(2.5):
            return
    raise AssertionError(took)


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


ASK = """const ask = () => { document.getElementById("more").innerHTML = '<div role="dialog"><h2>Verify your identity</h2><p>Choose how to go on.</p></div>'; };"""
ONLY_HERE = """const here = (then) => fetch("/approved").then((r) => r.text()).then((t) => { if (t === "here") then(); });"""


@pytest.mark.parametrize("how", [
    pytest.param('new WebSocket(`ws://${location.host}/live`); setTimeout(ask, 3000);', id="over a socket"),
    pytest.param('new EventSource("/live"); setTimeout(ask, 3000);', id="over an event stream"),
    pytest.param('const beat = () => fetch("/ping"); beat(); setInterval(beat, 1000); here(ask);', id="beside a heartbeat"),
    pytest.param('here(() => setTimeout(ask, 500));', id="drawn a moment after the answer"),
])
def test_a_question_that_counting_answers_would_miss_is_waited_for(rig, how):
    rig.fresh()
    calls = []

    def hook(method, path, handler):
        if path != "/approved":
            return False
        calls.append(path)
        if len(calls) > 1:
            time.sleep(s(2.5))
        handler._send_text("here" if len(calls) > 1 else "there")
        return True

    rig.site.hook, rig.site.home = hook, HOME + f'<div id="more"></div><script>{ASK}{ONLY_HERE}{how}</script>'
    answer, _ = _hand_over(rig)
    assert answer["status"] != "signed_in", answer


def test_a_sign_in_that_ends_on_another_address_leaves_the_tab_to_be_looked_at_itself(rig):
    """Our own browser ends on another address. The tab gets the front page of this one, which nobody has looked at yet."""
    rig.fresh()
    port, there = rig.site.origin.rsplit(":", 1)[1], []
    other = f"http://{'127.0.0.1' if 'localhost' in rig.site.origin else 'localhost'}:{port}"

    def hook(method, path, handler):
        if path == "/home" and not there:
            there.append(path)
            handler.send_response(303)
            handler.send_header("Location", f"{other}/elsewhere")
            handler.end_headers()
        elif path == "/elsewhere":
            there.append(path)
            handler._send(HOME)
        elif path == "/" and there:
            there.append(path)
            handler._send(ASKS_LATE)
        elif path == "/approved":
            time.sleep(s(3))
            return False
        else:
            return False
        return True

    rig.site.hook = hook
    answer, _ = _hand_over(rig)
    assert "/elsewhere" in there and there[-1] == "/" and answer["status"] != "signed_in", answer

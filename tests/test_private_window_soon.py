"""The private window: how long a page is watched before it is called signed in. Once in full, there or in the tab, and what
comes up late is still seen."""

from __future__ import annotations

import time

import pytest

from failure_rig import HOME
from quick import s
from test_extension_signed_in_soon import ASK
from test_private_window import pytestmark, rig, shared, turned_away  # noqa: F401

HERE = "const here = (then) => fetch('/approved').then((r) => r.text()).then((t) => { if (t === 'here') then(); });"


def _page(script):
    return HOME + f'<div id="more"></div><script>{ASK}{HERE}{script}</script>'


def _signs_in(rig):
    """What the page said at the end, and how long that took from the phone's yes."""
    page = rig.press()
    signed = rig.in_the_window()
    rig.fills(signed)
    tapped = time.time()
    return rig.told(page), time.time() - tapped


def _question_in_the_tab(rig, slow):
    """The window's page gets its answer at once and no question. In the tab the same call is slow, and brings one."""
    calls = []

    def hook(method, path, handler):
        if turned_away(method, path, handler):
            return True
        if path != "/approved":
            return False
        calls.append(path)
        if len(calls) > 1:
            time.sleep(slow)
        handler._send_text("here" if len(calls) > 1 else "there")
        return True

    rig.site.hook = hook
    return calls


def test_the_page_is_watched_in_full_only_once(rig):
    rig.site.second_step = False
    took = {"once": [], "twice": []}
    # The second comes up at the address of the form, where the tab may get another page: that is watched in full as well.
    for _ in range(3):
        for name, script in (("once", ""), ("twice", "history.replaceState(null, '', '/login')")):
            rig.site.home = _page(script)
            said, seconds = _signs_in(rig)
            assert ": signed in." in said, said
            rig.nothing_left()
            took[name].append(seconds)
            rig.done()
            rig.fresh()
            rig.site.second_step = False
        if min(took["once"]) < min(took["twice"]) - s(2.5):
            return
    raise AssertionError(took)


def test_a_question_that_opens_late_in_the_window_is_seen(rig):
    rig.site.second_step, rig.site.home = False, _page("setTimeout(ask, 3500);")
    said, _ = _signs_in(rig)
    assert ": signed in." not in said, said
    rig.nothing_left()


@pytest.mark.parametrize("script", ["here(ask);", "here(() => setTimeout(ask, 500));", "const beat = () => fetch('/ping'); beat(); setInterval(beat, 1000); here(ask);"])
def test_a_question_that_only_the_tab_gets_is_waited_for(rig, script):
    rig.site.second_step, rig.site.home = False, _page(script)
    calls = _question_in_the_tab(rig, s(2.5))
    said, _ = _signs_in(rig)
    assert len(calls) == 2 and ": signed in." not in said, said
    rig.nothing_left()

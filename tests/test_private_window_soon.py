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
        for name, script in (("once", "fetch('/ping');"), ("twice", "fetch('/ping'); history.replaceState(null, '', '/login');")):
            rig.site.home = _page(script)
            said, seconds = _signs_in(rig)
            assert ": signed in." in said, said
            rig.nothing_left()
            took[name].append(seconds)
            rig.done()
            rig.fresh()
            rig.site.second_step = False
        if min(took["once"]) < min(took["twice"]) - s(1.5):
            return
    raise AssertionError(took)


def test_a_question_that_opens_late_in_the_window_is_seen(rig):
    rig.site.second_step, rig.site.home = False, _page("setTimeout(ask, 4500);")
    said, _ = _signs_in(rig)
    assert ": signed in." not in said, said
    rig.nothing_left()


IN_A_FRAME = "const f = document.createElement('iframe'); f.srcdoc = '<script>fetch(\\'/approved\\').then((r) => r.text()).then((t) => { if (t === \\'here\\') parent.ask(); })<\\/script>'; document.body.append(f); window.ask = ask;"


@pytest.mark.parametrize("script", [
    pytest.param("here(ask);", id="a slow call"),
    pytest.param("here(() => setTimeout(ask, 500));", id="drawn a moment after the answer"),
    pytest.param("const beat = () => fetch('/ping'); beat(); setInterval(beat, 1000); here(ask);", id="beside a heartbeat"),
    pytest.param("fetch('/approved?poll').then((r) => r.text()).then((t) => { if (t === 'here') setTimeout(ask, 1700); });", id="long after the answer"),
    pytest.param(IN_A_FRAME, id="a call of a frame"),
])
def test_a_question_that_only_the_tab_gets_is_waited_for(rig, script):
    rig.site.second_step, rig.site.home = False, _page(script)
    calls = _question_in_the_tab(rig, s(2.5))
    said, _ = _signs_in(rig)
    assert len(calls) == 2 and ": signed in." not in said, said
    rig.nothing_left()


def test_a_page_that_never_left_the_forms_document_is_watched_in_full_in_the_tab(rig):
    """One document from the form on, whose first calls were those of the form. What signed-in pages call came later."""
    rig.site.second_step = False
    calls = []

    def hook(method, path, handler):
        if turned_away(method, path, handler):
            return True
        if path == "/approved":
            calls.append(path)
            if len(calls) > 1:
                time.sleep(s(3.5))
            handler._send_text("here" if len(calls) > 1 else "there")
            return True
        if path == "/login" and method == "GET" and handler._sid not in rig.site.full:
            handler._send("""<title>Sign in</title><div id="all"><form><input name="username" autocomplete="username"><input name="password" type="password"><button>Sign in</button></form></div>
<script>fetch('/config'); document.querySelector('form').onsubmit = async (e) => { e.preventDefault(); await fetch('/login', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
history.pushState(null, '', '/home'); document.title = 'Portal - Home'; document.getElementById('all').innerHTML = `""" + HOME + """<div id="more"></div>`; """ + ASK + HERE + """ here(ask); };</script>""")
            return True
        return False

    rig.site.hook, rig.site.home = hook, _page("fetch('/config'); here(ask);")
    rig.page.goto(f"{rig.site.origin}/login")
    page = rig.press()
    signed = rig.in_the_window()
    time.sleep(s(8))  # an owner who takes their time: the form's document is no longer new when its page changes
    rig.fills(signed)
    said = rig.told(page)
    assert len(calls) == 2 and ": signed in." not in said, said
    rig.nothing_left()

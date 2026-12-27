"""A request that the extension cannot carry out has an end: the agent is told, and the next request is not refused for it."""

from __future__ import annotations

import pytest

from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("ends"))
        yield r
    finally:
        r.close()


@pytest.mark.parametrize("ask", ["agent_asks", "agent_signs_in"])
def test_an_error_nobody_foresaw_does_not_block_the_next_request(rig, ask):
    rig.page.goto(f"{rig.site.origin}/login")
    worker = next(w for w in rig.context.service_workers if w.url.endswith("/background.js"))
    worker.evaluate("() => { globalThis.real = chrome.permissions.contains; chrome.permissions.contains = async () => { throw new Error('out of order: Cannot access contents of url https://login.test/in?token=T0KEN'); }; }")
    try:
        answer = getattr(rig, ask)(url=f"{rig.site.origin}/login")
        until(lambda: answer, 20, "an end of the request")
    finally:
        worker.evaluate("() => { chrome.permissions.contains = globalThis.real; }")
    assert answer["status"] == "failed" and "out of order" in answer["detail"] and "T0KEN" not in answer["detail"] and not rig.pending_ids(), answer
    second = rig.agent_asks()
    rig.phone_answers_code(rig.phone_answers(), second)
    until(lambda: second, 40, "the answer to the next one")
    assert second["status"] == "filled", second

"""Chrome closing, or crashing, in the middle of what the agent asked for.

The phone must not go on asking for something that can no longer finish, an
approval must not start a sign-in nobody can receive, and the agent must hear
at once. Seen on a real Mac: Chrome was started again while the phone waited.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time

import pytest

from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


def pids(pattern: str, *also: str) -> list[int]:
    found = subprocess.run(["pgrep", *also, "-f", "--", pattern], capture_output=True, text=True).stdout.split()
    return [int(p) for p in found]


def quit_chrome(rig):
    rig.context.close()


def crash_chrome(rig):
    for pid in pids(f"user-data-dir={rig.profile}"):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("closing"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    (shared.home / "prompts.json").unlink(missing_ok=True)
    yield shared
    crash_chrome(shared)  # whatever is left of it
    until(lambda: not pids(f"user-data-dir={shared.profile}"), what="Chrome to be gone")
    shared.open_chrome()


def waiting(rig) -> list:
    return rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]


def events(rig, name: str) -> int:
    log = rig.home / "audit.jsonl"
    return sum(json.loads(line)["event"] == name for line in log.read_text().splitlines()) if log.exists() else 0


def ends_at_once(rig, got):
    began = time.time()
    until(lambda: got, 10, "the agent to be told")
    assert time.time() - began < 5
    assert got["status"] == "unavailable" and "closed" in got["detail"], got
    until(lambda: not waiting(rig), 5, "the request to leave the phone")


@pytest.mark.parametrize("close", [quit_chrome, crash_chrome])
@pytest.mark.parametrize("ask", ["session", "fill"])
def test_chrome_closing_while_the_phone_is_asked(rig, close, ask):
    rig.page.goto(f"{rig.site.origin}/login")
    signed_in = events(rig, "handover.approved")
    got = rig.agent_signs_in() if ask == "session" else rig.agent_asks()
    until(lambda: waiting(rig), what="a request on the phone")
    close(rig)
    ends_at_once(rig, got)
    assert events(rig, "handover.approved") == signed_in


def test_only_the_process_that_brought_the_request_dying_is_noticed_too(rig):
    """No farewell from anyone: the daemon sees the connection drop."""
    rig.page.goto(f"{rig.site.origin}/login")
    got = rig.agent_signs_in()
    until(lambda: waiting(rig), what="a request on the phone")
    hosts = [host for chrome in pids(f"user-data-dir={rig.profile}") for host in pids("agent_auth native-host", "-P", str(chrome))]
    assert hosts, "no native host was started by this Chrome"
    for pid in hosts:
        os.kill(pid, signal.SIGKILL)
    ends_at_once(rig, got)


def test_chrome_closing_after_the_approval_stops_the_sign_in(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    sealed = events(rig, "handover.sealed")
    got = rig.agent_signs_in()
    until(lambda: waiting(rig), what="a request on the phone")
    approved = events(rig, "handover.approved")
    rig.phone_answers_session()
    until(lambda: events(rig, "handover.approved") > approved, what="the sign-in to start")
    crash_chrome(rig)
    ends_at_once(rig, got)
    until(lambda: not list(rig.home.glob("**/handover-*")), what="the profile made for it to be removed")
    assert events(rig, "handover.sealed") == sealed


def test_chrome_started_again_can_be_signed_in(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    got = rig.agent_signs_in()
    until(lambda: waiting(rig), what="a request on the phone")
    crash_chrome(rig)
    ends_at_once(rig, got)
    rig.open_chrome()
    rig.page.goto(f"{rig.site.origin}/login")
    again = rig.agent_signs_in()
    rig.phone_answers_session()
    until(lambda: again, 60, "the second try to finish")
    assert again["status"] == "signed_in", again

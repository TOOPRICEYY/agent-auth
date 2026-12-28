"""Time in the tests that run the real extension and the real daemon: everything they wait for passes PACE times as fast.

A sign-in is mostly waiting: five seconds of looking at a page before it is called signed in, twelve for a site to take
a password, and so on. What the tests check is how those waits relate to each other and to a slow site, not how long they
are. So all of them are divided by one number, here, and a test that makes a site slow or lets an owner dawdle divides by
the same one: `time.sleep(s(15))`.

Only what a test starts is changed, never what is shipped: the copy of the extension that the test makes for its own
Chrome, and the test's own daemon through a sitecustomize. The product has no setting for this, so there is none to find.
A wait that was renamed or went away in the product stops the tests here, instead of quietly being the real one again.

AGENT_AUTH_TEST_PACE=1 runs everything with the real times (.github/workflows/real-times.yml does, every night).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

PACE = float(os.environ.get("AGENT_AUTH_TEST_PACE") or 4)
assert PACE >= 1, "AGENT_AUTH_TEST_PACE slows nothing down: 1 is the real time"


def s(seconds: float) -> float:
    """So many of the product's seconds, as they pass in this run."""
    return seconds / PACE


# file: (name of the constant, the least it may become). What a busy computer needs for real work does not shrink.
EXTENSION = {
    "background.js": {
        "PAGE_MS": 2_500, "RETRY_MS": 500, "DRAW_MS": 1_000, "STEP_MS": 6_000, "TEXT_MS": 7_000, "TEXT_IDLE_MS": 2_000,
        "PRESSED_MS": 600, "RESULT_MS": 2_500, "SLOW_MS": 9_000, "MOVED_MS": 3_000, "DONE_MS": 9_000, "NEXT_MS": 2_500, "NEXT_STEP_MS": 5_000, "LOAD_MS": 5_000,
        "CALM_MS": 150, "CODE_CALM_MS": 75, "ASKS_AGAIN_MS": 2_000,
    },
    "page.js": {"LEFTOVER_MS": 1_500, "AUTO_MS": 1_000},
    "lib.js": {"LAST_MOMENT_MS": 3_500},  # codes keep the real time; this has to stay between AUTO_MS and STEP_MS
}
# Waits without a name: the text as it stands, and the number in it.
UNNAMED = {
    "background.js": [("const pause = (ms) => new Promise((r) => setTimeout(r, ms));", "const pause = (ms) => new Promise((r) => setTimeout(r, ms / PACE));")],
    "private_window.js": [("new Promise((r) => setTimeout(r, 1_500))", "new Promise((r) => setTimeout(r, 1_500 / PACE))"),
                          ("await new Promise((r) => setTimeout(r, 1_000));", "await new Promise((r) => setTimeout(r, 1_000 / PACE));")],
}


def quicken_extension(copy: Path) -> None:
    """Rewrite the waits in a test's own copy of the extension."""
    if PACE == 1:
        return
    for name in {*EXTENSION, *UNNAMED}:
        source = (copy / name).read_text()
        for constant, least in EXTENSION.get(name, {}).items():
            source, n = re.subn(rf"(?m)^(\s*const {constant} = )([\d_]+);", lambda m: f"{m[1]}{max(least, round(int(m[2]) / PACE))};", source)
            assert n == 1, f"{name} has {n} constants {constant}: tests/quick.py has to follow what the extension calls its waits"
        for old, new in UNNAMED.get(name, []):
            assert source.count(old) == 1, f"{name} no longer has {old!r}: tests/quick.py has to follow it"
            source = source.replace(old, new.replace("PACE", f"{PACE:g}"))
        (copy / name).write_text(source)


# module: (name, the least it may become), in seconds, or in milliseconds where the name says so. Not here: limits on
# work that this computer really does, such as LOOK_FIRST_S in daemon.py, within which a browser has to start.
DAEMON = {
    "agent_auth.auth.detect": {"SETTLE_MS": 1_500, "STILL_LOADING_MS": 3_500, "LOOK_MS": 75, "ENTERED_LOOK_MS": 40},
    "agent_auth.auth.password": {"SLOW_SITE_MS": 1_500},
    "agent_auth.auth.settle": {"BACKGROUND_S": 1.2, "SLOW_SITE_S": 5.0},
    "agent_auth.auth.page_step": {"SLOW_S": 3.5, "MOVED_S": 3.5, "DONE_S": 9.0, "NEXT_S": 2.5, "NEXT_STEP_S": 5.0, "LOOK_S": 0.1, "WAITING_LOOK_S": 0.1, "EMPTIED_S": 3.5},
    "agent_auth.auth.named_fields": {"DRAW_S": 1.5, "GO_ON_S": 1.5},
    "agent_auth.auth.ask_for_text": {"GIVE_UP_S": 6.0, "IDLE_S": 2.0, "PRESSED_S": 0.15},
    "agent_auth.approvals.agent_fill": {"COLLECT_S": 7.5},
    "agent_auth.approvals.channels.relay": {"DELIVER_FOR_S": 3.5},
}
GUARD = {"agent_auth.chrome_guard": {"LINGER_S": 12.0}}  # `agent-auth chrome guard`, a process of its own too

# The timers of the fake sites' own pages, which set the pace of what a sign-in waits for. The extension's are not
# among them: its functions run in a world of their own in the page.
PAGE_CLOCK = "" if PACE == 1 else (
    "<script>for (const name of ['setTimeout', 'setInterval']) { const real = window[name];"
    f" window[name] = (f, ms, ...more) => real(f, (ms ?? 0) / {PACE:g}, ...more); }} document.currentScript.remove();</script>"
)

SITECUSTOMIZE = '''
if waits := {daemon!r} if "serve" in sys.orig_argv else {guard!r} if "guard" in sys.orig_argv else None:
    import importlib
    for name, constants in waits.items():
        module = importlib.import_module(name)
        for constant, least in constants.items():
            real = getattr(module, constant)  # gone: the daemon does not start, and its log says why
            setattr(module, constant, type(real)(max(least, real / {pace!r})))
'''


# A daemon is not for others of its account to look into (hardening.py), so its environment cannot be read to tell whose it is.
NOTE_PID = '''
if "serve" in sys.orig_argv:
    import os
    with open(os.path.join(os.path.dirname(__file__), "pids"), "a") as noted: noted.write(f"{os.getpid()}\\n")
'''


def quick_daemon(folder: Path, more: str = "") -> str:
    """A folder that, first on PYTHONPATH, has a daemon started with it wait less. `more`: lines for its sitecustomize that come
    before anything else is imported, as some modules copy a value when they are."""
    folder.mkdir(exist_ok=True)
    (folder / "sitecustomize.py").write_text("import sys\n" + NOTE_PID + more + (SITECUSTOMIZE.format(daemon=DAEMON, guard=GUARD, pace=PACE) if PACE != 1 else ""))
    return str(folder)


def daemons(folder: Path) -> list[int]:
    """Those running that were started with this folder (quick_daemon), by whomever."""
    noted = (folder / "pids").read_text().split() if (folder / "pids").exists() else []
    ps = ["ps", "-ww", "-o", "command=", "-p"]
    return [int(pid) for pid in noted if "agent_auth serve" in subprocess.run([*ps, pid], capture_output=True, text=True).stdout]


class No:
    """A "no" on the phone keeps things quiet for a while, also for the test that comes next, whichever that is."""

    until = 0.0

    @classmethod
    def seen(cls, request, quiet_s: float) -> None:
        """For the phone's httpx client: every answer it sends passes here."""
        if request.url.path.endswith("/decision") and b'"deny"' in request.content:
            cls.until = time.time() + quiet_s + 1

    @classmethod
    def wait_out(cls) -> None:
        time.sleep(max(0.0, cls.until - time.time()))


def no_for(seconds: float) -> str:
    """Lines for `quick_daemon`: how long a "no" keeps it quiet, which is a minute or more in the product."""
    return f'''
if "serve" in sys.orig_argv:
    from agent_auth.approvals import agent_fill, ask_page, fill, handover, service
    for m in (agent_fill, fill, handover, service): m.DENY_COOLDOWN_S = {seconds}
    ask_page.DENY_QUIET_S = {seconds}
'''

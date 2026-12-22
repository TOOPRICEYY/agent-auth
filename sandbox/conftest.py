"""Brings the sandbox world up once for the whole run. See world.py and README.md."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

import world as w  # noqa: E402


def pytest_configure(config):
    if os.geteuid() != 0 or os.environ.get("AGENT_AUTH_SANDBOX") != "1":
        raise pytest.UsageError(
            "The sandbox creates accounts, edits /etc/hosts and trusts a new CA. "
            "Run it in its container: sandbox/run.sh (or set AGENT_AUTH_SANDBOX=1 as root on a throwaway machine)."
        )


class World:
    """Handles every scenario shares, filled in as the run goes."""

    def __init__(self):
        self.phone: w.VirtualPhone | None = None
        self.mac: w.VirtualPhone | None = None
        self.agent: w.Agent | None = None
        self.sites: dict[str, object] = {}
        self.install_log = ""
        self.notes: dict[str, object] = {}  # numbers worth reporting (timings, counts)


@pytest.fixture(scope="session")
def world():
    from fakesite import Site
    from realsites import RealSite

    # A fresh world every run, even on a machine that ran it before.
    w.run(["pkill", "-u", w.SERVICE], check=False)
    w.run(["pkill", "-u", w.RELAY_USER], check=False)
    w.run(["pkill", "-u", w.PHONE_USER], check=False)
    w.run(["pkill", "-u", w.AGENT], check=False)
    shutil.rmtree(f"/home/{w.AGENT}/.config/chromium", ignore_errors=True)
    shutil.rmtree(w.WORK, ignore_errors=True)
    shutil.rmtree(w.S_HOME, ignore_errors=True)
    w.WORK.mkdir(parents=True, exist_ok=True)
    w.OUT.mkdir(parents=True, exist_ok=True)
    for user in (w.AGENT, w.PHONE_USER):
        w.ensure_user(user)
    ca, cert, key = w.make_ca(w.WORK / "pki")
    w.trust_ca(ca)
    w.normalise_ca_env()
    w.map_host()
    front = w.TlsFront(cert, key)

    wd = World()
    wd.ca = ca
    # Three sites, three origins: one allows filling into Chrome, one says
    # nothing (so no fill), one is blocked outright.
    wd.sites = {name: Site() for name in ("work", "quiet", "blocked")}
    # And one with sign-in pages in the shapes real sites use (tests/realsites.py).
    wd.sites["real"] = RealSite()
    phone_port = w.free_port()
    wd.install_log = w.install(phone_port)
    (w.OUT / "install.log").write_text(wd.install_log)
    w.trust_ca_in_certifi(ca)
    relay = w.start_relay(phone_port)
    wd.phone = w.VirtualPhone("phone", phone_port, ca, "sandbox-phone")
    wd.phone_port = phone_port
    yield wd

    report = {"notes": wd.notes, "phone": wd.phone.state() if wd.phone else None}
    (w.OUT / "world.json").write_text(json.dumps(report, indent=2, default=str))
    for closer in (
        lambda: wd.agent and wd.agent.close(),
        lambda: wd.phone and wd.phone.close(),
        lambda: wd.mac and wd.mac.close(),
        lambda: relay.terminate(),
        front.close,
        *[s.close for s in wd.sites.values()],
    ):
        try:
            closer()
        except Exception:
            pass
    # Logs the broker wrote, for whoever reads the report.
    for name in ("daemon.log", "audit.jsonl"):
        src = w.S_HOME / name
        if src.exists():
            shutil.copy(src, w.OUT / name)

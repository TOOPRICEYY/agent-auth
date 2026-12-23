"""The Chrome extension starts on its new files by itself after an update, and does not go round in circles."""

from __future__ import annotations

import json
import shutil
import time

import pytest
import test_extension_e2e as e2e
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from test_extension_e2e import pytestmark, until  # noqa: F401  (skips where no browser can load an extension)

from agent_auth import native_host

# In the daemon and the native host: the folder that root keeps, where nothing here is installed by root.
SHIM = """
import os
from pathlib import Path
from agent_auth import updates
updates.managed_extension = lambda: Path(os.environ["AA_TEST_MANAGED"])
"""


def stamp(folder, version: str) -> None:
    path = folder / "manifest.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "version_name": version}))


def test_it_reloads_once_per_version(tmp_path, monkeypatch):
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "sitecustomize.py").write_text(SHIM)
    managed = tmp_path / "managed"
    shutil.copytree(native_host.extension_dir(), managed)
    stamp(managed, "1 (one)")
    monkeypatch.setenv("PYTHONPATH", str(shim))
    monkeypatch.setenv("AA_TEST_MANAGED", str(managed))
    monkeypatch.setattr(native_host, "extension_dir", lambda: managed)
    rig = e2e.Rig(tmp_path)
    try:
        # Chrome runs an unpacked extension only with Developer mode on. Set as a person would: macOS ignores it in a file.
        page = rig.context.new_page()
        page.goto("chrome://extensions")
        page.evaluate("chrome.developerPrivate.updateProfileConfiguration({inDeveloperMode: true})")
        page.close()

        def ask(script: str):
            """Something from one of the extension's own pages; None while it is reloading, which closes them."""
            page = rig.context.new_page()
            try:
                page.goto(f"{e2e.EXT}/options.html")
                return page.evaluate(script)
            except Exception:  # noqa: BLE001
                return None
            finally:
                page.close()

        def running():
            time.sleep(1)
            return ask("chrome.runtime.getManifest().version_name")

        def key():
            return ask("import('./keys.js').then((k) => k.loadKeys()).then((k) => Array.from(k.publicPoint).join())")

        before = key()
        assert before and running() == "1 (one)"
        # The rig's browser loads a copy of the folder, so an update is written to both.
        stamp(rig._ext, "1 (two)")
        stamp(managed, "1 (two)")
        until(lambda: running() == "1 (two)", timeout=60, what="the extension to reload itself")
        assert key() == before  # still the Chrome the phone was linked with
        # Files it does not run from change: it tries once, comes back the same, and lets it be.
        stamp(managed, "1 (three)")
        page = rig.context.new_page()
        page.goto(f"{e2e.EXT}/options.html")
        if not page.is_closed():
            page.wait_for_event("close", timeout=60_000)  # the one try
        page = until(lambda: _stays(rig.context), what="the extension to come back")
        with pytest.raises(PlaywrightTimeout):
            page.wait_for_event("close", timeout=32_000)  # longer than the time between two looks
        assert running() == "1 (two)"
    finally:
        rig.close()


def _stays(context):
    page = context.new_page()
    try:
        page.goto(f"{e2e.EXT}/options.html")
        return page
    except Exception:  # noqa: BLE001 - not back yet
        page.close()
        return None

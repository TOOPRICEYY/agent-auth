"""The Chrome extension for real: Chromium, the extension, Chrome's native messaging,
the daemon, the relay, and a phone that answers.

Nothing here is stubbed between the page and the phone. The only stand-ins are
the phone itself (conftest's, which does what the app does) and two lines of
the extension's manifest: the test copy is given access to localhost up
front, because the real grant (`activeTab`) is made by a person clicking the
toolbar button, which a test cannot do. The test then speaks to the
background script the way the popup does, from one of the extension's own
pages.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

relay_app = pytest.importorskip("agent_auth_relay.app")

from conftest import Phone, chromium_path, phone_decide_fill, phone_decide_session, playwright_browsers_for  # noqa: E402
from fakesite import PASSWORD, SEED, USERNAME, Site  # noqa: E402
from ports import free_port  # noqa: E402
from quick import PAGE_CLOCK, No, no_for, quick_daemon, quicken_extension  # noqa: E402

from agent_auth import native_host, state  # noqa: E402
from agent_auth.approvals import signing  # noqa: E402
from agent_auth.approvals.canonical import b64u_encode  # noqa: E402
from agent_auth.approvals.devices import DeviceRegistry  # noqa: E402
from agent_auth.approvals.fill import wire as fill_wire  # noqa: E402
from agent_auth.approvals.models import SignedFillRequest, SignedRequest, SignedSessionRequest, Verdict  # noqa: E402
from agent_auth.vault.base import PasswordLogin, Secret  # noqa: E402
from agent_auth.vault.local import LocalVault  # noqa: E402

CHROMIUM = chromium_path()


def _why_not() -> str | None:
    """Why this browser cannot run the test, or None if it can."""
    if CHROMIUM is None:
        return "no Chromium to run"
    try:
        version = subprocess.run([CHROMIUM, "--version"], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None  # let the launch say what is wrong
    # Google's own build of Chrome (137 and later) ignores --load-extension:
    # an extension gets in only through the store or a person clicking
    # "Load unpacked". Chromium and Chrome for Testing still take the flag.
    if version.startswith("Google Chrome") and "for Testing" not in version:
        return (
            f"{version} ignores --load-extension, so a test cannot put the extension in. "
            "Run this with Chromium or Chrome for Testing; in Google Chrome, load it by hand (docs/CHROME_EXTENSION.md)."
        )
    return None


_SKIP = _why_not()
pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]
EXT_ID = native_host.EXTENSION_ID
EXT = f"chrome-extension://{EXT_ID}"


def until(check, timeout=20.0, what="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {what}")


# The servers here close an idle connection after 5 s, which is also when httpx stops using one. At that very moment a
# request can go out on a connection that is being closed, and fail.
LETS_GO_FIRST = httpx.Limits(keepalive_expiry=2)


class Rig:
    """Everything running, with the handles a test needs."""

    chrome_args: list[str] = []
    no_s = 8  # how long a "no" keeps things quiet; conftest waits that out before the next test
    set_up = False  # whether its new extension has been through setting up
    daemon_waits = ""  # further lines for the sitecustomize of its daemon (quick.py)

    def __init__(self, tmp: Path, site=None):
        import uvicorn
        from playwright.sync_api import sync_playwright

        self.site = site or Site()
        self.site.clock = PAGE_CLOCK
        # The same server under its other name: a different origin as far as a browser is concerned.
        self.other_origin = f"http://127.0.0.1:{self.site.port}"

        # -- relay, in a thread
        relay_port = free_port()
        self._relay = uvicorn.Server(uvicorn.Config(relay_app.create_app(), host="127.0.0.1", port=relay_port, log_level="error"))
        threading.Thread(target=self._relay.run, daemon=True).start()
        relay_url = f"http://127.0.0.1:{relay_port}"
        self.relay = httpx.Client(base_url=relay_url, trust_env=False, timeout=10, limits=LETS_GO_FIRST,
                                  event_hooks={"request": [lambda sent: No.seen(sent, self.no_s)]})
        until(lambda: self._relay.started, what="the relay")
        box = self.relay.post("/v1/mailboxes").json()
        self.mailbox = box["mailbox_id"]
        self.relay.headers["Authorization"] = f"Bearer {box['device_token']}"

        # -- the broker's home: a paired phone, a stored login, and policy that allows this one site
        self.home = tmp / "agent-auth"
        self.home.mkdir(mode=0o700)
        self.phone = Phone()
        devices = DeviceRegistry(self.home / "devices.json")
        devices.add(self.phone.device_id, self.phone.name, self.phone.public_key, self.phone.enc_public_key)
        vault = LocalVault(self.home / "vault.json", devices)
        self.vault = vault  # the daemon reads the same file
        for label in ("work", "spare"):
            vault.set_password(self.site.origin, label, PasswordLogin(USERNAME, Secret(PASSWORD)))
        vault.set_totp(self.site.origin, "work", SEED)
        vault.set_password(self.other_origin, "work", PasswordLogin(USERNAME, Secret(PASSWORD)))
        (self.home / "policy.toml").write_text(f'[site."{self.site.origin}"]\nfill_in_browser = true\n[site."{self.other_origin}"]\nfill_in_browser = false\n')
        state.save_relay_config(
            self.home, {"base_url": relay_url, "mailbox_id": self.mailbox, "broker_token": box["broker_token"]}
        )
        _, broker_key = state.load_identity(self.home)
        self.broker_public = signing.public_key_b64u(broker_key)

        # -- the daemon, as its own process
        port = free_port()
        self.quick = tmp / "quick"
        env = {
            **os.environ,
            "AGENT_AUTH_HOME": str(self.home),
            "AGENT_AUTH_PORT": str(port),
            "AGENT_AUTH_SYSTEM_CONFIG": str(tmp / "no-system-config"),  # not an install on this machine
            # The broker's own browser, for a session hand-over: Playwright's Chromium.
            "AGENT_AUTH_CHANNEL": "chromium",
            **playwright_browsers_for(tmp),
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "PYTHONPATH": os.pathsep.join(filter(None, [quick_daemon(self.quick, self.daemon_waits + no_for(self.no_s)), os.environ.get("PYTHONPATH")])),
        }
        # The token every local caller presents. Normally made on first use; made here so the test holds it too.
        (self.home / ".chromium").write_text("ok\n")  # already installed; do not fetch it again
        token = secrets.token_urlsafe(32)
        (self.home / "daemon.token").write_text(token)
        (self.home / "daemon.token").chmod(0o600)
        self.daemon_log = open(tmp / "daemon.log", "w")
        self._daemon = subprocess.Popen(
            [sys.executable, "-m", "agent_auth", "serve"], env=env, stdout=self.daemon_log, stderr=subprocess.STDOUT
        )
        daemon = httpx.Client(base_url=f"http://127.0.0.1:{port}", headers={"Authorization": f"Bearer {token}"}, trust_env=False, limits=LETS_GO_FIRST)

        def up():
            try:
                return daemon.get("/health").status_code == 200
            except httpx.HTTPError:
                return False

        until(up, 60, "the daemon")
        self.daemon = daemon  # the agent's way in: what the MCP tool calls

        # -- Chromium with the extension and the native messaging host
        ext = tmp / "extension"
        shutil.copytree(native_host.extension_dir(), ext)
        manifest = json.loads((ext / "manifest.json").read_text())
        manifest["host_permissions"] = ["http://localhost/*", "http://127.0.0.1/*"]
        manifest["permissions"] = [*manifest["permissions"], "cookies"]  # granted on the options page in real use
        (ext / "manifest.json").write_text(json.dumps(manifest))
        quicken_extension(ext)
        profile = tmp / "profile"
        self.tmp = tmp
        launcher = tmp / "native-host"
        launcher.write_text(f"#!/bin/sh\nexec '{sys.executable}' -m agent_auth native-host \"$@\"\n")
        launcher.chmod(0o755)
        # Chromium on Linux looks for per-user hosts under its user data directory.
        hosts = profile / "NativeMessagingHosts"
        hosts.mkdir(parents=True)
        (hosts / f"{native_host.HOST_NAME}.json").write_text(
            json.dumps(
                {
                    "name": native_host.HOST_NAME,
                    "description": "test",
                    "path": str(launcher),
                    "type": "stdio",
                    "allowed_origins": [f"{EXT}/"],
                }
            )
        )
        self._pw = sync_playwright().start()
        self.profile, self._ext, self._env = profile, ext, env
        self.open_chrome()

    def open_chrome(self):
        """Start the browser, or start it again after it was closed. Same profile, so the same linked extension."""
        profile, ext, env = self.profile, self._ext, self._env
        self.context = self._pw.chromium.launch_persistent_context(
            str(profile),
            executable_path=CHROMIUM,
            headless=False,  # extensions need the full browser; --headless=new gives it without a display
            args=["--headless=new", f"--disable-extensions-except={ext}", f"--load-extension={ext}", "--no-sandbox", *self.chrome_args],
            env=env,
        )
        if not self.context.service_workers:
            self.context.wait_for_event("serviceworker", timeout=20000)
        # One of the extension's own pages, to speak to the background script from.
        self.ext_page = self.context.new_page()
        self.ext_page.goto(f"{EXT}/options.html")
        keys = until(
            lambda: self.ext_page.evaluate(
                "import('./keys.js').then(m => m.loadKeys()).then(k => k && ({pub: Array.from(k.publicPoint), pin: Array.from(k.pin)}))"
            ),
            what="the extension's keys",
        )
        self.browser_key = b64u_encode(bytes(keys["pub"]))
        self.pin = bytes(keys["pin"])
        self.past_setup()
        self.page = self.context.new_page()

    def past_setup(self):
        """A new extension opens its page at chrome://extensions once, in front (setUpSwitch). A test's own page would be
        behind it, where Chrome slows it down by seconds, so that tab has come and gone before a test begins."""
        if self.set_up:
            return

        def shown():
            self.ext_page.wait_for_timeout(50)  # Playwright hears of new tabs only while it is at work
            return [p for p in self.context.pages if p.url.startswith("chrome://extensions")]

        for page in until(shown, what="the extension to show the switch"):
            page.close()
        self.set_up = True

    # -- the extension, as its popup drives it

    def tab(self, page=None) -> int:
        page = page or self.page
        tabs = self.ext_page.evaluate("chrome.tabs.query({}).then(ts => ts.map(t => [t.id, t.url]))")
        return next(i for i, url in tabs if url == page.url)

    def send(self, message: dict):
        return self.ext_page.evaluate("m => chrome.runtime.sendMessage(m)", message)

    def outcome(self, tab: int) -> dict:
        """Wait for the fill in flight to finish and return how it ended."""
        job = until(
            lambda: (j := self.send({"type": "progress", "tabId": tab})["job"]) and j["status"] != "waiting" and j,
            what="the fill to finish",
        )
        self.send({"type": "seen", "tabId": tab})
        return job

    # -- the phone

    def pending_ids(self) -> list[str]:
        return [w["envelope"]["request"]["id"] for w in self.relay.get(f"/v1/mailboxes/{self.mailbox}/requests").json()["requests"]]

    def pending(self) -> list[SignedFillRequest]:
        waiting = self.relay.get(f"/v1/mailboxes/{self.mailbox}/requests").json()["requests"]
        return [SignedFillRequest.model_validate(w["envelope"]) for w in waiting]

    def phone_answers(self, verdict=Verdict.APPROVE, *, pin: bytes | None = None, before=None,
                      otp: str | None = None, link: str | None = None, unlinkable: bool = False, text_instead: bool = False,
                      pick: str | None = None, answers: dict[str, str] | None = None) -> SignedFillRequest:
        """What the app does: fetch, verify the broker's signature, decide, send."""
        signed = until(lambda: (p := self.pending()) and p[0], what="a request on the phone")
        assert signing.verify(self.broker_public, signed.request.model_dump(mode="json"), signed.sig)
        assert signed.request.browser.enc_public_key == self.browser_key  # the phone seals only to the Chrome it pinned
        if before:
            before()
        answer = phone_decide_fill(self.phone, signed, pin or self.pin, verdict, otp=otp, link=link, unlinkable=unlinkable, text_instead=text_instead,
                                   pick=pick, answers=answers)
        r = self.relay.post(
            f"/v1/mailboxes/{self.mailbox}/requests/{signed.request.id}/decision",
            # Exactly the fields the phone signed, as the app sends them.
            json={"envelope": {"decision": fill_wire(answer.decision), "sig": answer.sig}},
        )
        assert r.status_code == 202
        return signed

    def phone_answers_code(self, first: SignedFillRequest, answer: dict, **kw) -> SignedFillRequest:
        """After an approved password: the request for the code, which comes with the agent knowing nothing of it."""
        until(lambda: any(i != first.request.id for i in self.pending_ids()), what="the request for the code")
        assert not answer
        return self.phone_answers(**kw)

    # -- the agent

    def agent_asks(self, origin: str | None = None, **body) -> dict:
        """Start what `fill_in_my_browser` starts, and return a holder that gets the agent's answer when it comes."""
        got: dict = {}

        def run():
            r = self.daemon.post(
                "/browser/agent-fill",
                json={"url": f"{origin or self.site.origin}/login", "account": "work", "reason": "Reading your invoices.", **body},
                timeout=120,
            )
            got.update(r.json())

        threading.Thread(target=run, daemon=True).start()
        return got

    def agent_signs_in(self, **body) -> dict:
        """Start what `sign_in_my_browser` starts."""
        got: dict = {}

        def run():
            r = self.daemon.post(
                "/browser/agent-session",
                json={"url": f"{self.site.origin}/account", "account": "work", "reason": "Reading your invoices.", **body},
                timeout=200,
            )
            got.update(r.json())

        threading.Thread(target=run, daemon=True).start()
        return got

    def phone_answers_session(self, verdict=Verdict.APPROVE, *, pin: bytes | None = None):
        signed = until(lambda: (p := self.relay.get(f"/v1/mailboxes/{self.mailbox}/requests").json()["requests"]) and p[0]["envelope"],
                       what="a request on the phone")
        signed = SignedSessionRequest.model_validate(signed)
        assert signing.verify(self.broker_public, signed.request.model_dump(mode="json"), signed.sig)
        assert signed.request.browser.enc_public_key == self.browser_key
        answer = phone_decide_session(self.phone, signed, pin or self.pin, verdict)
        r = self.relay.post(
            f"/v1/mailboxes/{self.mailbox}/requests/{signed.request.id}/decision",
            json={"envelope": answer.model_dump(mode="json")},
        )
        assert r.status_code == 202
        return signed

    def badge(self, tab: int) -> str:
        return self.ext_page.evaluate("id => chrome.action.getBadgeText({ tabId: id })", tab)

    def close(self):
        """Stop whatever was started. Safe on a rig whose setup failed half way."""

        def has(name):
            return getattr(self, name, None)

        steps = [
            lambda: has("context") and self.context.close(),
            # Playwright's sync API keeps an event loop running on this thread
            # until it is stopped. Left running, every later test that needs a
            # loop of its own (async tests, other browser tests) fails.
            lambda: has("_pw") and self._pw.stop(),
            lambda: has("_daemon") and (self._daemon.terminate(), self._daemon.wait(timeout=10)),
            lambda: has("site") and self.site.close(),
            lambda: has("_relay") and setattr(self._relay, "should_exit", True),
            lambda: has("daemon_log") and self.daemon_log.close(),
        ]
        for step in steps:
            try:
                step()
            except Exception:
                pass


@pytest.fixture(autouse=True)
def _a_fresh_prompt_budget(rig):
    """One daemon serves every test here, and together they ask the phone far more often than
    the broker lets anyone ask in ten minutes (agent_auth/policy/budget.py). Each test starts the count again,
    and without what was remembered of where signing in worked, or did not."""
    for name in ("prompts.json", "sign-in-pages.json", "turned-away.json"):
        (rig.home / name).unlink(missing_ok=True)


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("extension"))
    except BaseException:
        r.close()  # a browser that would not start must not take the rest of the run with it
        raise
    yield r
    r.close()


def test_the_options_page_shows_a_code_and_the_popup_loads(rig):
    assert rig.ext_page.evaluate("document.getElementById('qr').width") > 100
    assert "Your phone and the agent call this browser" in rig.ext_page.text_content("#name")
    popup = rig.context.new_page()
    errors = []
    popup.on("pageerror", lambda e: errors.append(e))
    popup.goto(f"{EXT}/popup.html")
    # Opened as a tab, the "current page" is the extension's own, where nothing is ever filled.
    until(lambda: "Nothing is filled on this kind of page" in popup.text_content("#main"), what="the popup to draw")
    assert errors == []
    popup.close()


def test_a_login_is_filled_after_the_phone_approves_and_the_code_follows(rig):
    rig.site.posts.clear()
    rig.page.goto(f"{rig.site.origin}/login")
    tab = rig.tab()
    listed = rig.send({"type": "state", "tabId": tab})
    assert listed["site"] == rig.site.origin and listed["enabled"] is True
    assert {"label": "work", "methods": ["password", "totp", "otp"]} in listed["accounts"]

    started = rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password", "totp"]})
    # While it waits, nothing else can start: the digits on the phone are always this request's.
    assert "waiting for your phone" in rig.send({"type": "fill", "tabId": tab, "account": "spare", "methods": ["password"]})["error"]
    assert rig.page.input_value("input[name=password]") == ""  # nothing before approval
    seen = rig.phone_answers()
    # What the phone was shown: the tab's real origin, the account, and the digits Chrome displays.
    assert (seen.request.origin, seen.request.account) == (rig.site.origin, "work")
    assert seen.request.browser.code == started["code"] and len(started["code"]) == 4

    done = rig.outcome(tab)
    assert done["status"] == "done" and "Filled the username and password" in done["detail"], done["detail"]
    assert rig.page.input_value("input[name=username]") == USERNAME
    assert rig.page.input_value("input[name=password]") == PASSWORD
    # The authenticator code had no field on this page. It waits, briefly, for the next one.
    assert "code stays ready" in done["detail"]
    assert rig.send({"type": "progress", "tabId": tab})["held"]["what"] == ["code"]

    rig.page.click("button")
    rig.page.wait_for_url("**/login/totp")
    assert "Filled the code" in rig.send({"type": "fillHeld", "tabId": tab})["detail"]
    assert rig.send({"type": "progress", "tabId": tab})["held"] is None  # used once, then gone
    assert "run out" in rig.send({"type": "fillHeld", "tabId": tab})["error"]
    rig.page.click("button")
    rig.page.wait_for_url("**/home")  # the site checked the code itself
    assert [path for path, _ in rig.site.posts] == ["/login", "/login/totp"]

    # Nothing the computer stored or logged holds the password or the seed.
    for path in rig.home.rglob("*"):
        if path.is_file():
            text = path.read_bytes()
            assert PASSWORD.encode() not in text and SEED.secret.reveal().encode() not in text, path


def test_nothing_is_filled_if_the_tab_has_moved_to_another_site(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    tab = rig.tab()
    rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password"]})
    # Approved for localhost; by the time the answer arrives the tab shows a
    # look-alike login form on another origin.
    seen = rig.phone_answers(before=lambda: rig.page.goto(f"{rig.other_origin}/login"))
    assert seen.request.origin == rig.site.origin
    done = rig.outcome(tab)
    assert done["status"] == "failed" and "moved to another site" in done["detail"]
    assert rig.page.input_value("input[name=password]") == "" and rig.page.input_value("input[name=username]") == ""
    assert rig.send({"type": "progress", "tabId": tab})["held"] is None


def test_only_frames_of_the_approved_origin_are_filled(rig):
    rig.page.goto(f"{rig.site.origin}/blank")
    rig.page.evaluate(
        """([same, other]) => { for (const [id, src] of [["same", same], ["other", other]]) {
             const f = document.createElement("iframe"); f.id = id; f.src = src; document.body.append(f); } }""",
        [f"{rig.site.origin}/login", f"{rig.other_origin}/login"],
    )
    same = rig.page.frame_locator("#same")
    other = rig.page.frame_locator("#other")
    for frame in (same, other):
        frame.locator("input[name=password]").wait_for()
    tab = rig.tab()
    rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password"]})
    rig.phone_answers()
    assert rig.outcome(tab)["status"] == "done"
    assert same.locator("input[name=password]").input_value() == PASSWORD
    assert same.locator("input[name=username]").input_value() == USERNAME
    # The embedded page from elsewhere got nothing, though the extension could reach it.
    for field in ("username", "password"):
        assert other.locator(f"input[name={field}]").input_value() == ""


def test_a_site_the_owner_turned_off_is_never_filled_and_never_rings_the_phone(rig):
    rig.page.goto(f"{rig.other_origin}/login")  # a login is stored for it, but the owner turned it off
    tab = rig.tab()
    listed = rig.send({"type": "state", "tabId": tab})
    assert listed["enabled"] is False and "fill_in_browser" in listed["detail"]
    rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password"]})
    done = rig.outcome(tab)
    assert done["status"] == "failed" and "filling is off" in done["detail"]
    assert rig.pending() == [] and rig.page.input_value("input[name=password]") == ""


def test_an_answer_from_a_phone_that_never_scanned_this_browser_fills_nothing(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    tab = rig.tab()
    rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password"]})
    # A correctly signed approval from the paired phone, with valid boxes, but
    # without the secret from this browser's code: what anything able to seal
    # to the extension's public key could produce.
    rig.phone_answers(pin=os.urandom(32))
    done = rig.outcome(tab)
    assert done["status"] == "failed" and "not written by your phone" in done["detail"]
    assert rig.page.input_value("input[name=password]") == ""


def test_a_deny_fills_nothing(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    tab = rig.tab()
    rig.send({"type": "fill", "tabId": tab, "account": "spare", "methods": ["password"]})
    rig.phone_answers(Verdict.DENY)
    done = rig.outcome(tab)
    assert done["status"] == "failed" and "Denied on your phone" in done["detail"]
    assert rig.page.input_value("input[name=password]") == ""
    # And asking again straight away does not ring the phone a second time.
    rig.send({"type": "fill", "tabId": tab, "account": "spare", "methods": ["password"]})
    assert "was not asked again" in rig.outcome(tab)["detail"] and rig.pending() == []


def username_only_page(rig):
    """A username-first sign-in: the password box is on the next page."""
    rig.page.goto(f"{rig.site.origin}/blank")
    rig.page.evaluate("""() => { document.body.innerHTML = '<input name="q" placeholder="Search"><form><input name="email" type="email"></form>'; }""")
    tab = rig.tab()
    rig.send({"type": "fill", "tabId": tab, "account": "work", "methods": ["password"]})
    rig.phone_answers()
    done = rig.outcome(tab)
    assert "Filled the username" in done["detail"] and "password stays ready" in done["detail"]
    assert rig.page.input_value("input[name=email]") == USERNAME and rig.page.input_value("input[name=q]") == ""
    return tab


def test_on_a_username_first_sign_in_the_password_waits_for_its_page(rig):
    tab = username_only_page(rig)
    assert rig.send({"type": "progress", "tabId": tab})["held"]["what"] == ["password"]
    rig.page.goto(f"{rig.site.origin}/login")  # the next step of the same site's sign-in
    assert "Filled the password" in rig.send({"type": "fillHeld", "tabId": tab})["detail"]
    assert rig.page.input_value("input[name=password]") == PASSWORD
    assert rig.send({"type": "progress", "tabId": tab})["held"] is None


def test_a_waiting_password_does_not_survive_a_visit_elsewhere_even_unobserved(rig):
    # Leave and come back without the popup being opened in between: nobody
    # asks the extension anything while the tab is on the other site.
    tab = username_only_page(rig)
    rig.page.goto(f"{rig.other_origin}/login")
    rig.page.goto(f"{rig.site.origin}/login")
    until(lambda: "run out" in (rig.send({"type": "fillHeld", "tabId": tab}).get("error") or ""), what="the held password to be dropped")
    assert rig.page.input_value("input[name=password]") == ""


def test_a_waiting_password_is_dropped_when_the_tab_leaves_the_site(rig):
    tab = username_only_page(rig)
    rig.page.goto(f"{rig.other_origin}/login")
    assert rig.send({"type": "progress", "tabId": tab})["held"] is None
    assert "run out" in rig.send({"type": "fillHeld", "tabId": tab})["error"]
    assert rig.page.input_value("input[name=password]") == ""
    # Going back does not bring it back.
    rig.page.goto(f"{rig.site.origin}/login")
    assert "run out" in rig.send({"type": "fillHeld", "tabId": tab})["error"]
    assert rig.page.input_value("input[name=password]") == ""


# -- the agent asking, with nobody clicking anything --------------------------------------------


def test_the_agent_asks_the_phone_approves_and_the_form_is_filled_and_sent(rig):
    rig.site.posts.clear()
    rig.page.goto(f"{rig.site.origin}/login")
    rig.page.bring_to_front()
    tab = rig.tab()
    answer = rig.agent_asks()
    seen = rig.phone_answers(before=lambda: until(lambda: rig.badge(tab), what="the digits on the toolbar button"))
    # The phone was told who asked, in whose words, about which page; and the digits are the ones Chrome shows.
    assert (seen.request.asked_by, seen.request.reason) == ("agent", "[page /login] Reading your invoices.")
    assert (seen.request.origin, seen.request.account, seen.request.methods) == (rig.site.origin, "work", ["password"])
    assert seen.request.tab_title == "Sign in" or seen.request.tab_title  # whatever the page calls itself, as Chrome reports it
    # The page then asks for a code. The phone is asked for it at once, as an approval of its own.
    second = rig.phone_answers_code(seen, answer, before=lambda: until(lambda: rig.badge(tab), what="the digits on the toolbar button"))
    assert second.request.methods == ["totp"] and second.request.asked_by == "agent" and second.request.follows
    assert second.request.login_origin is None and second.request.link is None  # the same address: nothing to link
    assert [path for path, _ in rig.site.posts][:1] == ["/login"]
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "filled" and "then asked for a code" in answer["detail"], answer
    assert PASSWORD not in json.dumps(answer) and USERNAME not in json.dumps(answer)
    rig.page.wait_for_url("**/home")
    assert len(rig.site.posts) == 2 and rig.badge(tab) == ""
    # Nothing waits in the extension afterwards.
    assert rig.send({"type": "progress", "tabId": tab})["held"] is None
    rig.send({"type": "seen", "tabId": tab})


def test_the_agent_asks_for_a_code_alone(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    tab = rig.tab()
    rig.page.fill("input[name=username]", USERNAME)
    rig.page.fill("input[name=password]", PASSWORD)
    rig.page.press("input[name=password]", "Enter")
    rig.page.wait_for_url("**/login/totp")
    answer = rig.agent_asks(fill="code")
    seen = rig.phone_answers()
    assert seen.request.methods == ["totp"] and seen.request.asked_by == "agent"
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "filled"
    rig.page.wait_for_url("**/home")
    rig.send({"type": "seen", "tabId": tab})


def test_a_tab_on_the_site_is_filled_even_behind_another_and_no_tab_means_nothing(rig):
    rig.site.posts.clear()
    rig.page.goto(f"{rig.site.origin}/login")
    # Another site's page is in front; the site the agent names is open behind it. That tab is the one filled.
    front = rig.context.new_page()
    front.goto(f"{rig.other_origin}/login")
    front.bring_to_front()
    answer = rig.agent_asks()
    rig.phone_answers_code(rig.phone_answers(), answer)
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "filled", answer
    rig.page.wait_for_url("**/home")
    assert len(rig.site.posts) == 2
    assert front.input_value("input[name=password]") == ""  # the other site's page is untouched
    rig.send({"type": "seen", "tabId": rig.tab()})
    # Naming the other site does not help where the owner has not allowed filling.
    answer = rig.agent_asks(origin=rig.other_origin)
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "off" and rig.pending() == []
    # No tab open on the site at all: nothing is asked.
    rig.page.goto(f"{rig.other_origin}/blank")
    answer = rig.agent_asks()
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "wrong_tab" and rig.pending() == []
    front.close()
    rig.page.bring_to_front()


def test_nothing_is_filled_if_the_tab_left_the_site_while_the_phone_was_asked(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    rig.page.bring_to_front()
    answer = rig.agent_asks()
    rig.phone_answers(before=lambda: rig.page.goto(f"{rig.other_origin}/login"))
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "failed" and "left the site" in answer["detail"]
    assert rig.page.input_value("input[name=password]") == ""
    rig.page.goto(f"{rig.site.origin}/login")
    rig.send({"type": "seen", "tabId": rig.tab()})


def test_the_agent_has_chrome_signed_in_by_session_hand_over(rig):
    rig.site.posts.clear()
    rig.site.require_session = True
    rig.context.clear_cookies()  # signed out: earlier tests signed this browser in by filling
    try:
        rig.page.goto(f"{rig.site.origin}/account")  # behind the login: this browser has no session yet
        assert rig.page.locator("input[type=password]").count() == 1
        tab = rig.tab()
        # Behind another site's page: the hand-over does not need the tab in front.
        front = rig.context.new_page()
        front.goto(f"{rig.other_origin}/blank")
        front.bring_to_front()
        rig.page.evaluate("""() => { window.typed = []; for (const el of document.querySelectorAll("input"))
                                       el.addEventListener("input", () => window.typed.push(el.name)); }""")
        answer = rig.agent_signs_in()
        seen = rig.phone_answers_session()
        # What the phone was shown: a hand-over the agent asked for, of this site and account, and what the broker uses.
        assert (seen.request.kind, seen.request.asked_by, seen.request.origin) == ("browser_session", "agent", rig.site.origin)
        assert seen.request.account == "work" and [m.value for m in seen.request.methods] == ["password", "totp"]
        until(lambda: answer, 90, "the agent's answer")
        assert answer["status"] == "signed_in", answer
        # The broker signed in, in its own browser: password, then the authenticator code.
        assert [path for path, _ in rig.site.posts] == ["/login", "/login/totp"]
        # This browser got the session and moved on, signed in, without a field on its page being touched.
        rig.page.wait_for_url("**/home")
        assert "Welcome back" in rig.page.text_content("body")
        rig.page.goto(f"{rig.site.origin}/account")
        assert "Welcome back" in rig.page.text_content("body")
        names = {c["name"] for c in rig.context.cookies(rig.site.origin)}
        assert {"sid", "theme"} <= names
        # Only that one request went to the phone: no fill, so no password was ever sealed to this browser.
        assert rig.pending() == [] and {k.device_id for k in seen.request.keys} == {rig.phone.device_id}
        # The broker's own profile for it is gone.
        assert not any(p.name.startswith("handover-") for p in (rig.home / "profiles").glob("*"))
        rig.send({"type": "seen", "tabId": tab})
        front.close()
    finally:
        rig.site.require_session = False
        rig.context.clear_cookies()


def test_a_new_tab_of_a_signed_in_site_does_not_ring_the_phone_again(rig):
    rig.site.require_session = True
    rig.context.clear_cookies()
    new = None
    try:
        rig.page.goto(f"{rig.site.origin}/account")
        first = rig.agent_signs_in()
        rig.phone_answers_session()
        until(lambda: first, 90, "the agent's answer")
        assert first["status"] == "signed_in", first
        new = rig.context.new_page()
        new.goto(f"{rig.site.origin}/account")
        new.bring_to_front()
        again = rig.agent_signs_in()
        until(lambda: again or rig.pending_ids(), 40, "an answer, or the phone")
        assert rig.pending_ids() == [] and again["status"] == "unconfirmed", again
        assert "signed in already" in again["detail"] and "phone was not asked" in again["detail"]
        # Signed out, as for another account: now it is a real sign-in, and the owner is asked.
        rig.context.clear_cookies()
        for page in (rig.page, new):
            page.goto(f"{rig.site.origin}/account")
        third = rig.agent_signs_in()
        rig.phone_answers_session()
        until(lambda: third, 90, "the agent's answer")
        assert third["status"] == "signed_in", third
    finally:
        if new:
            new.close()
        rig.site.require_session = False
        rig.context.clear_cookies()


@pytest.mark.parametrize("page", [
    "<h1>Acme</h1><p>Shoes for everyone.</p><nav><a href=#a>Men</a> <a href=#b>Women</a> <a href=#c>Kids</a> <a href=#d>Sale</a> <a href=#e>Stores</a></nav><a href=/login>Sign in</a>",
    "<h1>Verify your identity</h1><p>Before you go on.</p><nav><a href=#a>Overview</a> <a href=#b>Orders</a> <a href=#c>Messages</a> <a href=#d>Payments</a> <a href=#e>Reports</a></nav><a href=/logout>Sign out</a>",
], ids=["a front page, signed out", "half signed in"])
def test_a_tab_that_is_not_plainly_signed_in_still_rings_the_phone(rig, page):
    rig.context.clear_cookies()
    rig.page.goto(f"{rig.site.origin}/blank")
    rig.page.evaluate("(html) => { document.body.innerHTML = html }", page)
    answer = rig.agent_signs_in(url=f"{rig.site.origin}/login")
    rig.phone_answers_session()  # fails if the phone does not ring. Not a Deny: that would quiet the tests after this one
    until(lambda: answer, 90, "the agent's answer")


def test_a_site_that_does_not_take_the_session_is_reported_so_the_agent_can_fill_instead(rig):
    rig.site.require_session = True
    rig.site.reject_sessions = True
    rig.context.clear_cookies()
    try:
        rig.page.goto(f"{rig.site.origin}/account")
        rig.page.bring_to_front()
        answer = rig.agent_signs_in()
        rig.phone_answers_session()
        until(lambda: answer, 90, "the agent's answer")
        assert answer["status"] == "not_accepted" and "fill_in_my_browser" in answer["detail"]
        rig.send({"type": "seen", "tabId": rig.tab()})
    finally:
        rig.site.require_session = rig.site.reject_sessions = False
        rig.context.clear_cookies()


def test_a_hand_over_with_no_tab_on_the_site_changes_nothing(rig):
    rig.context.clear_cookies()
    rig.page.goto(f"{rig.other_origin}/blank")
    front = rig.context.new_page()
    front.goto(f"{rig.other_origin}/login")
    front.bring_to_front()
    answer = rig.agent_signs_in()
    until(lambda: answer, 30, "the agent's answer")
    assert answer["status"] == "wrong_tab", answer
    assert rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"] == []
    assert rig.context.cookies(rig.site.origin) == []
    front.close()


def test_a_page_in_this_chrome_gets_a_passkey_the_broker_signs_after_the_phone_approves(rig):
    import base64
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from test_extension_passkey import make_passkey

    credential, public = make_passkey("localhost")
    rig.vault.save_passkey(rig.site.origin, "keys", credential)
    rig.page.goto(f"{rig.site.origin}/passkey")
    rig.page.bring_to_front()
    tab = rig.tab()
    answer = rig.agent_asks(fill="passkey", account="keys")
    # The extension presses the page's own passkey button and catches its question. The phone gets an ordinary sign-in.
    waiting = until(lambda: (p := rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]) and p[0]["envelope"],
                    30, "a request on the phone")
    signed = SignedRequest.model_validate(waiting)
    assert signing.verify(rig.broker_public, signed.request.model_dump(mode="json"), signed.sig)
    assert (signed.request.origin, signed.request.account, [m.value for m in signed.request.methods]) == (
        rig.site.origin, "keys", ["passkey"])
    assert signed.request.agent.client == "chrome-extension" and "Asked by the agent" in signed.request.reason
    decision = rig.phone.decide(signed)
    r = rig.relay.post(f"/v1/mailboxes/{rig.mailbox}/requests/{signed.request.id}/decision",
                       json={"envelope": decision.model_dump(mode="json")})
    assert r.status_code == 202
    until(lambda: answer, 30, "the agent's answer")
    assert answer["status"] == "filled", answer
    # The page's own promise resolved with a credential, and the signature is good for this site and its challenge.
    until(lambda: rig.page.title() == "asserted", 10, "the page to be signed in")
    got = rig.page.evaluate("window.assertion")
    client = base64.b64decode(got["clientDataJSON"])
    assert json.loads(client)["origin"] == rig.site.origin and json.loads(client)["type"] == "webauthn.get"
    auth = base64.b64decode(got["authData"])
    assert auth[:32] == hashlib.sha256(b"localhost").digest()
    public.verify(base64.b64decode(got["signature"]), auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    # The page's credentials.get is its own again.
    assert rig.page.evaluate("navigator.credentials.get.toString()").count("native code") == 1
    assert rig.badge(tab) == ""
    rig.send({"type": "seen", "tabId": tab})


def test_a_deny_of_the_agents_request_fills_nothing_and_quiets_it(rig):
    rig.page.goto(f"{rig.site.origin}/login")
    rig.page.bring_to_front()
    answer = rig.agent_asks()
    rig.phone_answers(Verdict.DENY)
    until(lambda: answer, what="the agent's answer")
    assert answer["status"] == "denied"
    assert rig.page.input_value("input[name=password]") == ""
    again = rig.agent_asks()
    until(lambda: again, what="the agent's answer")
    assert again["status"] == "refused" and "Do not retry" in again["detail"] and rig.pending() == []
    rig.send({"type": "seen", "tabId": rig.tab()})


# -- the agent having this Chrome signed in, with no password coming here ----------------------------


def test_a_fresh_browser_makes_one_key_however_many_ask_at_once(rig, tmp_path):
    """The options page and the background script both ask on first start. Two keys would mean two names for one Chrome."""
    context = rig._pw.chromium.launch_persistent_context(
        str(tmp_path / "fresh"), executable_path=CHROMIUM, headless=False,
        args=["--headless=new", f"--disable-extensions-except={rig._ext}", f"--load-extension={rig._ext}", "--no-sandbox"],
    )
    try:
        page = context.new_page()
        page.goto(f"{EXT}/options.html")
        page.get_by_text("Your phone and the agent call this browser").wait_for()
        names = page.evaluate(
            """async () => {
              const { ensureKeys, loadKeys } = await import("./keys.js");
              const db = await new Promise((ok) => { const r = indexedDB.open("agent-auth", 1); r.onsuccess = () => ok(r.result); });
              await new Promise((ok) => { const tx = db.transaction("keys", "readwrite"); tx.objectStore("keys").delete("browser"); tx.oncomplete = ok; });
              db.close();
              const all = await Promise.all(Array.from({ length: 5 }, () => ensureKeys()));
              return [...all, await loadKeys()].map((k) => k.name);
            }"""
        )
        assert len(set(names)) == 1, names
    finally:
        context.close()

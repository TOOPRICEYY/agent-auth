"""The agent's own Chrome: the extension, installed the documented way, signed in with only a phone approval.

Chromium runs as the agent's login user with its normal profile folder, the
native messaging host is installed by `agent-auth chrome install`, and the
agent asks through MCP (`fill_in_my_browser`, `sign_in_my_browser`). The only
stand-in is the extension's site access: a test copy is granted localhost up
front, because the real grant is a person clicking the toolbar button.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import world as w
from fakesite import PASSWORD, USERNAME

AGENT_HOME = Path("/Users" if w.MAC else "/home") / w.AGENT
PROFILE = AGENT_HOME / ("Library/Application Support/Chromium" if w.MAC else ".config/chromium")
EXT_COPY = AGENT_HOME / "agent-auth-extension"


def chromium() -> str:
    found = sorted(Path("/opt/pw-browsers").glob("chromium-*/chrome-mac*/*.app/Contents/MacOS/*" if w.MAC else "chromium-*/chrome-linux*/chrome")) or sorted(
        Path.home().glob(".cache/ms-playwright/chromium-*/chrome-linux*/chrome")
    )
    if not found:
        pytest.skip("no Chromium (Chrome for Testing) to run the extension in")
    return str(found[-1])


class Chrome:
    def __init__(self, world):
        from playwright.sync_api import sync_playwright

        src = Path(w.as_agent(f"{w.B} chrome path").stdout.strip().splitlines()[-1])
        shutil.rmtree(EXT_COPY, ignore_errors=True)
        shutil.copytree(src, EXT_COPY)
        manifest = json.loads((EXT_COPY / "manifest.json").read_text())
        manifest["host_permissions"] = ["http://localhost/*", "http://127.0.0.1/*"]
        manifest["permissions"] = [*manifest["permissions"], "cookies"]  # granted on the options page in real use
        (EXT_COPY / "manifest.json").write_text(json.dumps(manifest))
        w.run(["chown", "-R", w.AGENT, str(EXT_COPY)])
        self.install_out = w.as_agent(f"{w.B} chrome install --browser chromium").stdout
        port = w.free_port()
        args = [
            chromium(), "--headless=new", f"--user-data-dir={PROFILE}", f"--disable-extensions-except={EXT_COPY}",
            f"--load-extension={EXT_COPY}", f"--remote-debugging-port={port}", "--no-sandbox", "--no-first-run",
            "--no-default-browser-check", "about:blank",
        ]
        if w.MAC:  # else Chromium waits for good for somebody to unlock this account's keychain, which it keeps its cookies' key in
            args.insert(1, "--use-mock-keychain")
        self.proc = subprocess.Popen(
            w.shell_as(w.AGENT, "cd ~ && exec " + " ".join(f"'{a}'" for a in args)),
            stdout=open(w.OUT / "chrome.log", "ab"), stderr=subprocess.STDOUT,
        )
        import httpx

        w.until(lambda: httpx.get(f"http://127.0.0.1:{port}/json/version", trust_env=False).status_code == 200, 30, "Chromium")
        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}")
        self.context = self.browser.contexts[0]
        from agent_auth.native_host import EXTENSION_ID as ext_id  # fixed by the manifest's key

        w.until(lambda: any(ext_id in sw.url for sw in self.context.service_workers), 30, "the extension's background worker")
        self.ext = f"chrome-extension://{ext_id}"
        self.ext_page = self.context.new_page()
        self.ext_page.goto(f"{self.ext}/options.html")
        self.card = w.until(lambda: self.ext_page.evaluate(
            """Promise.all([import('./keys.js'), import('./lib.js')]).then(([k, l]) => k.ensureKeys().then(keys =>
                 l.browserCardUri({ name: keys.name, encPublicKey: l.b64uEncode(keys.publicPoint), pin: keys.pin })))"""
        ), 20, "the extension's code")
        self.page = self.context.new_page()

    def tab(self, page) -> int:
        tabs = self.ext_page.evaluate("chrome.tabs.query({}).then(ts => ts.map(t => [t.id, t.url]))")
        return next(i for i, url in tabs if url == page.url)

    def badge(self, tab: int) -> str:
        return self.ext_page.evaluate("id => chrome.action.getBadgeText({ tabId: id })", tab)

    def close(self):
        for step in (self.browser.close, self._pw.stop, self.proc.terminate):
            try:
                step()
            except Exception:
                pass


@pytest.fixture(scope="module")
def chrome(world):
    work = world.sites["work"]
    # The owner's rules: none for the work site, which needs none; the quiet site kept out of Chrome; one blocked.
    w.write_service_file(
        "policy.toml",
        f'[site."{world.sites["quiet"].origin}"]\nfill_in_browser = false\n\n'
        f'[site."{world.sites["blocked"].origin}"]\nblocked = true\n',
    )
    w.restart_daemon()
    if world.agent:
        world.agent.close()
    world.agent = w.Agent()
    c = Chrome(world)
    world.phone.scan(c.card)  # "Link your phone": the phone pins this Chrome's key
    yield c
    c.close()


@pytest.fixture(autouse=True)
def _a_fresh_prompt_budget(world):
    """These scenarios ring the phone more often than the broker allows in ten minutes (policy/budget.py)."""
    (w.S_HOME / "prompts.json").unlink(missing_ok=True)


def test_native_host_installed_for_the_agents_chromium(chrome):
    hosts = list((PROFILE / "NativeMessagingHosts").glob("*.json"))
    assert hosts, chrome.install_out
    host = json.loads(hosts[0].read_text())
    assert chrome.ext.split("//")[1] in " ".join(host["allowed_origins"]), host


def test_agent_fill_password_then_code(world, chrome):
    site, phone = world.sites["work"], world.phone
    site.posts.clear()
    chrome.page.goto(f"{site.origin}/login")
    tab = chrome.tab(chrome.page)
    before = len(phone.prompts())
    pending = world.agent.call_async("fill_in_my_browser", url=f"{site.origin}/login", fill="password", reason="Reading your invoices.")
    item = phone.wait_for("fill", origin=site.origin)
    assert item["asked_by"] == "agent" and item["reason"].endswith("Reading your invoices."), item
    # The digits the phone shows are the ones on Chrome's toolbar button.
    assert w.until(lambda: chrome.badge(tab), 20, "the digits on the toolbar") == item["code"]
    phone.decide(item["id"], "approve")
    # The page then asks for a code: the phone is asked for that at once, with the agent still waiting.
    first = item["id"]
    w.until(lambda: phone.wait_for("fill", origin=site.origin)["id"] != first, 20, "the request for the code")
    phone.decide(phone.wait_for("fill", origin=site.origin)["id"], "approve")
    answer = w.Agent.text(pending)
    assert "filled" in answer.lower() and PASSWORD not in answer and USERNAME not in answer, answer
    chrome.page.wait_for_url("**/home", timeout=20000)
    assert [p for p, _ in site.posts] == ["/login", "/login/totp"]
    assert len(phone.prompts()) - before == 2  # one Face ID per approval
    chrome.context.clear_cookies()


def test_session_hand_over_signs_chrome_in_without_typing(world, chrome):
    site, phone = world.sites["work"], world.phone
    site.posts.clear()
    site.require_session = True
    try:
        chrome.page.goto(f"{site.origin}/account")
        assert chrome.page.locator("input[type=password]").count() == 1
        pending = world.agent.call_async("sign_in_my_browser", url=f"{site.origin}/account", reason="Reading your invoices.")
        item = phone.wait_for("session", timeout=90, origin=site.origin)
        phone.decide(item["id"], "approve")
        answer = w.Agent.text(pending, timeout=200)
        (w.OUT / "handover-answer.txt").write_text(answer)
        assert "signed" in answer.lower(), answer
        chrome.page.wait_for_url("**/home", timeout=30000)
        assert "Welcome back" in chrome.page.text_content("body")
        names = {c["name"] for c in chrome.context.cookies(site.origin)}
        assert "sid" in names, names
        # The broker signed in in its own browser; this Chrome never had a field typed into.
        assert [p for p, _ in site.posts] == ["/login", "/login/totp"]
    finally:
        site.require_session = False
        chrome.context.clear_cookies()


@pytest.mark.parametrize("path", ["/spa", "/r/invoices"])
def test_a_realistic_sign_in_takes_one_approval(world, chrome, path):
    """A single-page app with no form and a code split over six boxes; and name, password and code each on a page of its own."""
    site, phone = world.sites["real"], world.phone
    for tool, kind, args in (("fill_in_my_browser", "fill", {"fill": "login"}), ("sign_in_my_browser", "session", {})):
        site.posts.clear()
        chrome.context.clear_cookies()
        chrome.page.goto(f"{site.origin}{path}")
        before = len(phone.prompts())
        started = time.time()
        pending = world.agent.call_async(tool, url=f"{site.origin}{path}", reason="Reading your invoices.", **args)
        item = phone.wait_for(kind, timeout=60, origin=site.origin)
        rang = time.time()
        phone.decide(item["id"], "approve")
        answer = w.Agent.text(pending)
        world.notes[f"{tool} {path}: seconds until the phone rang, then until the agent was answered"] = [
            round(rang - started, 1), round(time.time() - rang, 1)]
        assert answer.startswith(("filled", "signed_in")), answer
        assert PASSWORD not in answer and USERNAME not in answer
        chrome.page.get_by_text("Welcome back").wait_for(timeout=10000)
        assert len(site.attempts()) == 2, site.posts  # the password once, the code once
        assert len(phone.prompts()) - before == 1  # one Face ID for the whole sign-in
    chrome.context.clear_cookies()


def test_fill_policy_off_site_never_rings_the_phone(world, chrome):
    site, phone = world.sites["quiet"], world.phone
    chrome.page.goto(f"{site.origin}/login")
    pushes = len(phone.state()["pushes"])
    world.agent.call("fill_in_my_browser", url=f"{site.origin}/login", reason="not allowed here")
    time.sleep(2)
    assert len(phone.state()["pushes"]) == pushes, "a site kept out of Chrome rang the phone"
    assert chrome.page.input_value("input[name=password]") == ""


def test_blocked_site_refuses_the_agent_in_chrome_too(world, chrome):
    site = world.sites["blocked"]
    chrome.page.goto(f"{site.origin}/login")
    pushes = len(world.phone.state()["pushes"])
    world.agent.call("fill_in_my_browser", url=f"{site.origin}/login", reason="blocked")
    time.sleep(2)
    assert len(world.phone.state()["pushes"]) == pushes
    assert chrome.page.input_value("input[name=password]") == ""


def test_deny_with_never_quiets_the_agent_for_that_site(world, chrome):
    site, phone = world.sites["work"], world.phone
    chrome.page.goto(f"{site.origin}/login")
    pending = world.agent.call_async("fill_in_my_browser", url=f"{site.origin}/login", reason="again")
    item = phone.wait_for("fill", origin=site.origin)
    phone.decide(item["id"], "deny", never=True)
    w.Agent.text(pending)
    assert chrome.page.input_value("input[name=password]") == ""
    pushes = len(phone.state()["pushes"])
    again = world.agent.call("fill_in_my_browser", url=f"{site.origin}/login", reason="please")
    time.sleep(2)
    assert len(phone.state()["pushes"]) == pushes, f"the agent could ask again after 'never': {again}"

"""Sign-in pages that behave the way real ones do: slow, script-drawn, and particular about how they are used.

The site is played by Playwright's request interception, so each page can
answer as late as it likes. tests/fakesite.py is the quick, plain one.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import parse_qs

import pytest
from playwright.async_api import async_playwright

from agent_auth.approvals import signing
from agent_auth.approvals.models import AgentInfo
from agent_auth.approvals.service import ApprovalService
from agent_auth.auth import settle
from agent_auth.auth.orchestrator import Orchestrator
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.base import PasswordLogin, Secret
from agent_auth.vault.memory import MemoryVault
from conftest import chromium_path
from test_approvals import FakeChannel

pytestmark = [pytest.mark.browser, pytest.mark.skipif(chromium_path() is None, reason="no Chromium available")]

ORIGIN = "https://shop.example"
USER, PASSWORD = "someone", "correct horse battery staple"
HOME = "<h1>Welcome back</h1><p>Your orders</p>"
FIELDS = '<input name="username" autocomplete="username"><input name="password" type="password">'
PLAIN = f'<h1>Sign in</h1><form method="post" action="/account">{FIELDS}<button>Sign in</button></form>'


class RoughSite:
    def __init__(self, page):
        self.pages: dict[str, tuple[float, str]] = {}  # path -> (seconds it takes, body)
        self.posts: list[dict] = []
        self.page = page

    async def start(self):
        await self.page.route(f"{ORIGIN}/**", self._answer)

    async def _answer(self, route):
        path = route.request.url[len(ORIGIN):].split("?")[0]
        if route.request.method == "POST":
            self.posts.append({k: v[0] for k, v in parse_qs(route.request.post_data or "", keep_blank_values=True).items()})
        wait, body = self.pages.get(path, (0, "not found"))
        await asyncio.sleep(wait)
        try:
            await route.fulfill(status=200, content_type="text/html", body=body)
        except Exception:
            pass  # the page has gone


@pytest.fixture
async def rough(devices, audit, phone):
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
        page = await browser.new_page()
        settle.watch(page)  # as the daemon does, before the page is sent anywhere
        site = RoughSite(page)
        await site.start()
        vault = MemoryVault()
        vault.set_password(ORIGIN, "work", PasswordLogin(USER, Secret(PASSWORD)))
        channel = FakeChannel(lambda signed: phone.decide(signed))
        approvals = ApprovalService(
            broker_id="brk_test", key=signing.generate_private_key(), devices=devices, channels=[channel], audit=audit
        )
        orchestrator = Orchestrator(vault=vault, policy=PolicyEngine(), approvals=approvals, audit=audit)

        async def login(path="/login"):
            await page.goto(ORIGIN + path, wait_until="domcontentloaded")
            started = time.monotonic()
            outcome = await orchestrator.login(
                session="s", page=page, account=vault.accounts()[0], agent=AgentInfo(client="t", session="s")
            )
            return outcome, time.monotonic() - started

        site.login, site.channel = login, channel
        yield site
        await browser.close()


SENT_ONCE = [{"username": USER, "password": PASSWORD}]


async def test_a_quick_site_costs_no_fixed_pauses(rough):
    rough.pages = {"/login": (0, PLAIN), "/account": (0, HOME)}
    outcome, took = await rough.login()
    assert outcome.status == "signed_in" and rough.posts == SENT_ONCE
    assert took < 2.5, f"{took:.1f}s"  # it was 2.8 with the pauses; about 1.5 now, with room for a busy machine


async def test_a_server_that_takes_nine_seconds_to_check_a_password(rough):
    """The sign-in page stays on screen all that time. It is not the site asking again."""
    rough.pages = {"/login": (0, PLAIN), "/account": (9, HOME)}
    outcome, _ = await rough.login()
    assert outcome.status == "signed_in", outcome
    assert rough.posts == SENT_ONCE


async def test_a_form_that_signs_in_by_script_behind_a_spinner(rough):
    script = """<div id="app"><h1>Sign in</h1><form>%s<button>Sign in</button></form></div><script>
      document.querySelector('form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const body = new URLSearchParams(new FormData(e.target));
        document.getElementById('app').innerHTML = '<p>One moment</p>';
        await fetch('/api/login', {method: 'POST', body});
        const me = await (await fetch('/api/me')).text();
        history.pushState({}, '', '/orders');
        document.getElementById('app').innerHTML = me;
      });</script>""" % FIELDS
    rough.pages = {"/login": (0, script), "/api/login": (2, "ok"), "/api/me": (2, "<h1>Welcome back</h1>")}
    outcome, _ = await rough.login()
    assert outcome.status == "signed_in" and rough.posts == SENT_ONCE
    assert "Welcome back" in await rough.page.inner_text("body")  # not told "signed in" over a spinner


async def test_a_page_still_asking_who_you_are_is_not_taken_for_signed_in(rough):
    """The usual single-page app: a frame first, and the sign-in form only once its server says nobody is signed in."""
    page = """<div id="app"><p>Shop</p></div><script>
      fetch('/api/me').then(() => { document.getElementById('app').innerHTML = `%s`; });</script>""" % PLAIN
    rough.pages = {"/shop": (0, page), "/api/me": (4, "no"), "/account": (0, HOME)}
    outcome, _ = await rough.login("/shop")
    assert outcome.status == "signed_in" and outcome.steps, outcome
    assert rough.posts == SENT_ONCE


async def test_a_form_emptied_as_its_script_takes_over_is_filled_again(rough):
    page = PLAIN + """<script>
      // What taking over a server-drawn form does to what was already typed in it.
      let once = false;
      document.addEventListener('input', () => { if (!once) { once = true; setTimeout(() => {
        document.querySelectorAll('input').forEach((i) => { i.value = ''; }); }, 0); } });</script>"""
    rough.pages = {"/login": (0, page), "/account": (0, HOME)}
    outcome, _ = await rough.login()
    assert outcome.status == "signed_in", outcome
    assert rough.posts == SENT_ONCE


async def test_a_form_that_listens_only_to_its_button(rough):
    page = """<h1>Sign in</h1><div>%s<button type="button">Show</button><button type="button" id="go">Log in</button></div><script>
      document.getElementById('go').onclick = async () => {
        const v = (n) => document.querySelector(`[name=${n}]`).value;
        await fetch('/api/login', {method: 'POST', body: new URLSearchParams({username: v('username'), password: v('password')})});
        location.href = '/home';
      };</script>""" % FIELDS
    rough.pages = {"/login": (0, page), "/api/login": (0.5, "ok"), "/home": (0, HOME)}
    outcome, _ = await rough.login()
    assert outcome.status == "signed_in" and rough.posts == SENT_ONCE


async def test_a_page_that_never_stops_talking_to_its_server_still_gets_done(rough):
    talk = "<script>setInterval(() => fetch('/api/beat'), 400); fetch('/api/events');</script>"
    rough.pages = {
        "/login": (0, PLAIN + talk),
        "/account": (0, HOME + talk), "/api/beat": (0.05, "ok"), "/api/events": (60, ""),
    }
    outcome, took = await rough.login()
    assert outcome.status == "signed_in" and rough.posts == SENT_ONCE
    assert took < 20, f"{took:.1f}s"


async def test_a_wrong_password_said_in_place_is_not_typed_twice(rough):
    page = """<h1>Sign in</h1><form>%s<button>Sign in</button></form><p id="e"></p><script>
      document.querySelector('form').addEventListener('submit', async (e) => {
        e.preventDefault();
        await fetch('/api/login', {method: 'POST', body: new URLSearchParams(new FormData(e.target))});
        document.getElementById('e').textContent = 'That password is not right';
      });</script>""" % FIELDS
    rough.pages = {"/login": (0, page), "/api/login": (1, "no")}
    outcome, _ = await rough.login()
    assert outcome.status == "needs_human" and "rejected" in outcome.detail
    assert rough.posts == SENT_ONCE


async def test_the_browser_dying_mid_login_is_a_failed_login_not_a_crash(rough):
    rough.pages = {"/login": (0, PLAIN), "/account": (30, HOME)}
    asking = asyncio.create_task(rough.login())
    while not rough.posts:
        await asyncio.sleep(0.05)
    await rough.page.close()
    outcome, _ = await asyncio.wait_for(asking, 10)
    assert outcome.status == "failed", outcome
    assert PASSWORD not in outcome.detail

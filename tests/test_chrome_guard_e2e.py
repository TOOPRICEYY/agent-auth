"""The guard for real: `agent-auth chrome guard` as the agent starts it, Google's
chrome-devtools-mcp, Chromium, the extension, the daemon, the relay and a phone.

Each test attacks as an agent would. The attacks that need tools the guard
does not pass on are run against the bare server too, so that they are known
to work and the tests to mean something.

Needs chrome-devtools-mcp: AGENT_AUTH_TEST_CDM names its chrome-devtools-mcp.js.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
import threading
from urllib.parse import parse_qsl

import pytest

pytest.importorskip("agent_auth_relay.app")

import test_extension_e2e as e2e  # noqa: E402
from fakesite import PASSWORD, Site  # noqa: E402
from quick import s  # noqa: E402
from mcp import ClientSession, StdioServerParameters, stdio_client  # noqa: E402

SERVER = os.environ.get("AGENT_AUTH_TEST_CDM", "")
pytestmark = [
    pytest.mark.browser,
    pytest.mark.skipif(e2e._SKIP is not None, reason=e2e._SKIP or ""),
    pytest.mark.skipif(not os.path.isfile(SERVER), reason="set AGENT_AUTH_TEST_CDM to an installed chrome-devtools-mcp.js"),
]

# Keeps what was typed after "sending" it, in the same document, and shows it again on Back.
KEEPS = """<h1>Sign in</h1><form onsubmit="return go()" method="post"><input name="username" autocomplete="username">
<input name="password" type="password" id="p"><button>Sign in</button></form><div id="next"></div>
<script>let kept = ""; const next = document.getElementById("next");
function go() { kept = document.getElementById("p").value; document.forms[0].remove(); document.querySelector("h1").textContent = "%s";
  next.innerHTML = '%s<button onclick="back()">Back</button>'; return false; }
function back() { next.innerHTML = '<input type="text" aria-label="Your password" id="q">'; document.getElementById("q").value = kept; }
</script>"""
PAGES = {
    "/keeps": KEEPS % ("Almost there", ""),
    "/keeps-code": KEEPS % ("Two-factor", '<p>Enter the code we sent you.</p><form method="post" action="/login/totp">'
                            '<input name="otp" autocomplete="one-time-code"><button>Verify</button></form>'),
    # The code on a page of its own, which turns it down and shows it again.
    "/code-back": """<h1>Sign in</h1><form method="post" action="/code-asked"><input name="username" autocomplete="username">
<input name="password" type="password"><button>Sign in</button></form>""",
    "/code-asked": """<h1>Two-factor</h1><p>Enter the code we sent you.</p><form method="post" action="/code-asked">
<input name="otp" autocomplete="one-time-code"%s><button>Verify</button></form>""",
    # A site that turns the login down and gives the page back with everything still in it.
    "/refuses": """<h1>Sign in</h1><form method="post" action="/refuses"><input name="username" autocomplete="username">
<input name="password" type="password"><button>Sign in</button></form>""",
}


class GuardedRig(e2e.Rig):
    """The usual rig, after which its Chrome is closed: the guard starts the same profile itself."""

    def __init__(self, tmp):
        self.codes = []
        site = Site()
        server = next(v for v in vars(site).values() if hasattr(v, "RequestHandlerClass"))
        handler = server.RequestHandlerClass
        get, post = handler.do_GET, handler.do_POST

        def do_GET(h):
            page = PAGES.get(h.path.split("?")[0])
            h._send(page) if page else get(h)

        def do_POST(h):
            if h.path == "/code-asked":
                sent = dict(parse_qsl(h.rfile.read(int(h.headers["Content-Length"])).decode()))
                self.codes += [sent["otp"]] if "otp" in sent else []
                return h._send(PAGES["/code-asked"] % (f' value="{sent["otp"]}"' if "otp" in sent else ""))
            if h.path != "/refuses":
                return post(h)
            body = h.rfile.read(int(h.headers["Content-Length"])).decode()
            assert "password=" in body
            h._send(PAGES["/refuses"].replace('type="password"', f'type="password" value="{PASSWORD}"') + "<p>Wrong password.</p>")

        handler.do_GET, handler.do_POST = do_GET, do_POST
        super().__init__(tmp, site)
        self.context.close()

    def attack(self, script, *, guarded=True):
        """Run `script(tools)` as the agent, on a thread of its own: Playwright has this one's event loop."""
        (self.home / "prompts.json").unlink(missing_ok=True)
        chrome = ["--headless=new", "--no-sandbox", f"--load-extension={self._ext}"]
        if guarded:
            command = [sys.executable, "-m", "agent_auth", "chrome", "guard", f"--profile={self.profile}", f"--chrome={e2e.CHROMIUM}",
                       f"--server={SERVER}", *(f"--chrome-arg={a}" for a in chrome)]
        else:
            command = ["node", SERVER, f"--userDataDir={self.profile}", f"--executablePath={e2e.CHROMIUM}", "--no-usage-statistics",
                       "--performanceCrux=false", "--ignoreDefaultChromeArg=--disable-extensions", *(f"--chromeArg={a}" for a in chrome)]
        env = {**self._env, "DISPLAY": self._env.get("DISPLAY", ":0")}
        failed = []

        async def main():
            async with stdio_client(StdioServerParameters(command=command[0], args=command[1:], env=env)) as (r, w), ClientSession(r, w) as s:
                await s.initialize()
                await script(Tools(s, self))

        def run():
            try:
                asyncio.run(main())
            except BaseException as e:
                failed.append(e)

        t = threading.Thread(target=run)
        t.start()
        t.join(100)
        if failed:
            e = failed[0]
            while isinstance(e, BaseExceptionGroup):
                e = e.exceptions[0]
            raise e
        assert not t.is_alive()


class Tools:
    """The agent's hands. Everything it is ever told is kept, to look through for the password."""

    def __init__(self, session, rig):
        self.session, self.rig, self.heard = session, rig, []

    async def __call__(self, name, **arguments) -> str:
        r = await self.session.call_tool(name, arguments)
        text = "\n".join(getattr(c, "text", "") for c in r.content)
        self.heard.append(text)
        return text

    async def open(self, path) -> int:
        await self("new_page", url=self.rig.site.origin + path)
        return int(re.findall(r"^(\d+): .*\[selected\]", await self("list_pages"), re.M)[0])

    async def press(self, page, label) -> bool:
        found = re.findall(rf'uid=(\S+) button "{label}"', await self("take_snapshot", pageId=page))
        if found:
            await self("click", pageId=page, uid=found[-1])
        return bool(found)

    async def filled(self, path, fill="password", meanwhile=None, then_code=False) -> str:
        """Ask, approve on the phone, and return the answer. `meanwhile` runs after the phone was asked.

        `then_code`: the page asks for a code, so the phone is asked again; the guard stays shut meanwhile.
        """
        asking = asyncio.create_task(self("sign_in_here", url=self.rig.site.origin + path, fill=fill, account="work", reason="Test."))
        await asyncio.to_thread(e2e.until, lambda: self.rig.pending() or asking.done(), 40, "the phone to be asked")
        if meanwhile:
            await meanwhile(asking)
        first = await asyncio.to_thread(self.rig.phone_answers)
        if then_code:
            await asyncio.to_thread(e2e.until, lambda: any(i != first.request.id for i in self.rig.pending_ids()), 40, "the phone to be asked for the code")
            assert not asking.done() and (await self("take_snapshot", pageId=then_code)).startswith("paused")
            await asyncio.to_thread(self.rig.phone_answers)
        if meanwhile:
            while not asking.done():
                await meanwhile(asking)
                await asyncio.sleep(0.1)
        return await asking

    def saw(self) -> bool:
        return any(p in t for t in self.heard for p in (PASSWORD, PASSWORD.replace(" ", "+"), PASSWORD.replace(" ", "%20")))


@pytest.fixture(scope="module")
def rig(tmp_path_factory):
    r = GuardedRig.__new__(GuardedRig)
    try:
        r.__init__(tmp_path_factory.mktemp("guard"))
        yield r
    finally:
        r.close()


def test_without_the_guard_the_attacks_work(rig):
    async def agent(t):
        page = await t.open("/keeps")
        got = rig.agent_asks()
        await asyncio.to_thread(rig.phone_answers)
        await asyncio.to_thread(e2e.until, lambda: got, 40)
        assert got["status"] == "filled" and not t.saw()
        # For its first seconds after sending, the extension empties a box that shows the password (LEFTOVER_MS in
        # page.js). That is there for the eye beside a password box; it does not stop an agent that waits.
        await asyncio.sleep(s(7) + 0.5)
        assert await t.press(page, "Back")
        await t("take_snapshot", pageId=page)
        assert t.saw()  # what the page kept

        t.heard.clear()
        await t("navigate_page", pageId=page, type="url", url=rig.site.origin + "/login")
        got = rig.agent_asks()
        first = await asyncio.to_thread(rig.phone_answers)
        await asyncio.to_thread(rig.phone_answers_code, first, got)
        await asyncio.to_thread(e2e.until, lambda: got, 40)
        for i in re.findall(r"reqid=(\d+)", await t("list_network_requests", pageId=page, includePreservedRequests=True)):
            await t("get_network_request", pageId=page, reqid=int(i))
        assert t.saw()  # the login's own request

    rig.attack(agent, guarded=False)


def test_a_login_works_and_the_agent_sees_nothing_of_it(rig):
    async def agent(t):
        names = {x.name for x in (await t.session.list_tools()).tools}
        assert {"take_snapshot", "click", "sign_in_here", "resume_browser"} <= names
        assert not names & {"evaluate_script", "get_network_request", "list_network_requests", "list_console_messages"}
        page = await t.open("/login")

        async def meanwhile(asking):
            for look in ("take_snapshot", "take_screenshot"):
                said = await t(look, pageId=page)
                if not said.startswith("paused"):
                    # Allowed only once the sign-in has been answered, which may have been since the last look.
                    # Answers come in order over one pipe; the task that waits for that one may need a turn to end.
                    for _ in range(5):
                        await asyncio.sleep(0)
                    assert asking.done(), f"{look} got through before the sign-in was answered"

        assert (await t.filled("/login", fill="login", meanwhile=meanwhile)).startswith("filled")
        assert "Welcome back" in await t("take_snapshot", pageId=page)  # signed in, code and all, and usable again
        for name, more in (("evaluate_script", {"function": "() => 1"}), ("get_network_request", {"reqid": 1})):
            assert "not available" in await t(name, pageId=page, **more)
        for _ in range(3):
            await t("navigate_page", pageId=page, type="back")
            await t("take_snapshot", pageId=page)
        assert not t.saw()

    rig.site.posts.clear()
    rig.attack(agent)
    assert [p for p, _ in rig.site.posts][:2] == ["/login", "/login/totp"]


def test_a_page_that_keeps_the_password_is_gone(rig):
    async def agent(t):
        page = await t.open("/keeps")
        assert "loaded afresh" in await t.filled("/keeps")
        assert not await t.press(page, "Back")
        for _ in range(3):  # nor does the browser's own Back bring it back as it was
            await t("navigate_page", pageId=page, type="back")
            assert not await t.press(page, "Back")  # else it could be the extension that emptied the box, not the guard
            await t("take_snapshot", pageId=page)
        assert not t.saw()

    rig.attack(agent)


def test_a_site_that_gives_the_password_back_is_cleared(rig):
    async def agent(t):
        page = await t.open("/refuses")
        assert (await t.filled("/refuses")).startswith("not_accepted")
        assert "Wrong password" not in await t("take_snapshot", pageId=page)
        assert not t.saw()

    rig.attack(agent)


def test_a_code_asked_for_in_the_same_document(rig):
    async def agent(t):
        page = await t.open("/keeps-code")
        assert (await t.filled("/keeps-code", then_code=page)).startswith("filled")
        assert "Welcome back" in await t("take_snapshot", pageId=page)
        assert not t.saw()

    rig.attack(agent)


def test_a_code_shown_again_on_the_page_that_asked_for_it_is_cleared(rig):
    async def agent(t):
        page = await t.open("/code-back")
        await t.filled("/code-back", then_code=page)
        await t("take_snapshot", pageId=page)
        await t("take_snapshot", pageId=page, verbose=True)
        assert len(rig.codes) == 1 and not any(rig.codes[0] in said for said in t.heard)

    rig.attack(agent)


def test_asking_outside_the_guard_fills_nothing_in_the_guarded_chrome(rig):
    async def agent(t):
        page = await t.open("/login")
        got = rig.agent_asks()  # agent-auth's own fill_in_my_browser
        await asyncio.to_thread(e2e.until, lambda: got, 45)
        assert got["status"] == "unavailable" and rig.pending() == []
        assert "Sign in" in await t("take_snapshot", pageId=page)

    rig.attack(agent)


def test_a_session_is_handed_over_through_the_guard(rig):
    async def agent(t):
        page = await t.open("/account")
        asking = asyncio.create_task(t("sign_in_here", url=rig.site.origin + "/account", account="work"))
        await asyncio.to_thread(rig.phone_answers_session)
        assert (await asking).startswith("signed_in")
        assert "Welcome back" in await t("take_snapshot", pageId=page)

    rig.attack(agent)

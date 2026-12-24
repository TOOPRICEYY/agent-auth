"""Sites that turn agent-auth's own browser away: the sign-in goes on in an Incognito window of the extension's.

The site here answers 403 to any browser but the person's Chrome. What is
checked besides "it works": that nothing is typed into the tab an agent can
read, that nothing of the window is left afterwards however it ends, and that
it is not used next to somebody else's Incognito window.
"""

from __future__ import annotations

import time

import pytest

from agent_auth.approvals.models import SignedFillRequest, Verdict
from fakesite import PASSWORD
from failure_rig import FailureRig, titled, until
from test_extension_e2e import _SKIP, EXT, EXT_ID

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]
THEIRS = "Mozilla/5.0 (X11; Linux x86_64) ThePersonsChrome"


def turned_away(method, path, h) -> bool:
    if THEIRS in h.headers.get("User-Agent", ""):
        return False
    if method == "POST":
        h.rfile.read(int(h.headers["Content-Length"]))
    h._send(titled("Error", "<h1>SORRY</h1><p>Something went wrong on our end.</p>"), 403)
    return True


class PrivateRig(FailureRig):
    chrome_args = [f"--user-agent={THEIRS}"]

    def allow(self, yes: bool):
        """The switch "Allow in Incognito" on chrome://extensions. Chrome restarts the extension when it is moved."""
        settings = self.context.new_page()
        settings.goto("chrome://extensions")
        settings.evaluate("chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true })")
        settings.evaluate("([id, on]) => chrome.developerPrivate.updateExtensionConfiguration({ extensionId: id, incognitoAccess: on })", [EXT_ID, yes])
        settings.wait_for_timeout(1500)
        settings.close()
        self.ext_page = self.context.new_page()

        def there():
            try:
                self.ext_page.goto(f"{EXT}/options.html")
                return self.ext_page.evaluate("chrome.extension.isAllowedIncognitoAccess()") is yes
            except Exception:
                return False

        until(there, 20, "the extension to be back")

    def fresh(self):
        super().fresh()
        self.site.hook = turned_away
        self.page.goto(f"{self.site.origin}/login")
        self.sent_in_the_tab = []
        self.page.on("request", lambda r: self.sent_in_the_tab.append(r.post_data or ""))
        return self

    def menu(self) -> str:
        page = self.context.new_page()
        try:
            page.goto(f"{EXT}/popup.html")
            page.wait_for_timeout(700)
            return page.inner_text("body")
        finally:
            page.close()

    def private(self) -> list[str]:
        """The addresses open in Incognito windows."""
        return self.ext_page.evaluate("chrome.tabs.query({}).then((ts) => ts.filter((t) => t.incognito).map((t) => t.url || t.pendingUrl))")

    def in_the_window(self):
        """The phone's question for the private window, and that it says so."""
        signed = self.asked(SignedFillRequest)
        assert "in a private window" in signed.request.reason and signed.request.account == "work"
        return signed

    def fills(self, signed, **kw):
        self.text_me(signed, **(kw or {"verdict": Verdict.APPROVE}))

    def nothing_left(self):
        until(lambda: not self.private(), 10, "the private window to be closed")
        assert self.pending_ids() == []
        assert PASSWORD not in "".join(self.sent_in_the_tab)


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = PrivateRig.__new__(PrivateRig)
    try:
        r.__init__(tmp_path_factory.mktemp("private"))
        r.allow(True)
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


def test_signed_in_through_the_window_with_the_phone_alone(rig):
    rig.site.second_step = False
    page = rig.press()
    signed = rig.in_the_window()
    assert rig.private() == [f"{rig.site.origin}/login"]
    until(lambda: "private window" in rig.said(page), 10, "the page to say where it happens")
    assert page.inner_text(".code") == signed.request.browser.code
    rig.fills(signed)
    said = rig.told(page)
    assert ": signed in." in said and "private window" in said, said
    rig.nothing_left()
    assert "Your health" in rig.page.inner_text("body")


def fill_requests(rig, answer, within=100) -> str:
    """Answer each question of the phone with `answer(signed)` until the page says how it ended."""
    page, seen, ends = rig.press(), set(), time.time() + within
    while time.time() < ends:
        said = rig.said(page)
        if said and not said.startswith(("Asking for", "Waiting for")):
            return said
        for waiting in rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]:
            signed = SignedFillRequest.model_validate(waiting["envelope"])
            if signed.request.id not in seen:
                seen.add(signed.request.id)
                assert "in a private window" in signed.request.reason
                rig.fills(signed, **answer(signed.request))
        time.sleep(0.2)
    raise AssertionError(f"never ended: {rig.said(page)}")


def owner(rig, code=None):
    """An owner who approves the password, has the code texted, and types it."""
    codes = iter(code or [rig.site.code] * 3)

    def answer(request):
        if [m.value for m in request.methods] != ["otp"]:
            return {"verdict": Verdict.APPROVE}
        return {"text_instead": True} if request.text_offer else {"otp": next(codes)}

    return answer


def test_a_texted_code_is_part_of_it(rig):
    said = fill_requests(rig, owner(rig))
    assert ": signed in." in said, said
    rig.nothing_left()
    assert rig.site.codes() == [rig.site.code] and "Your health" in rig.page.inner_text("body")


def test_one_mistyped_code_is_asked_for_again(rig):
    said = fill_requests(rig, owner(rig, ["000000", rig.site.code]))
    assert ": signed in." in said, said
    rig.nothing_left()


def not_signed_in(rig, said, *words):
    assert ": signed in." not in said and "failed" in said, said
    for word in words:
        assert word in said, said
    rig.nothing_left()
    rig.page.goto(f"{rig.site.origin}/home")
    assert "Your health" not in rig.page.inner_text("body")
    # What the window was signed in with is gone too: a new one starts signed out.
    assert rig.ext_page.evaluate("""(url) => chrome.windows.create({ incognito: true, url }).then(async (w) => {
        await new Promise((r) => setTimeout(r, 1500));
        const store = (await chrome.cookies.getAllCookieStores()).find((s) => s.tabIds.includes(w.tabs[0].id));
        const left = await chrome.cookies.getAll({ storeId: store.id });
        await chrome.windows.remove(w.id);
        return left.length; })""", f"{rig.site.origin}/nothing") == 0


def test_wrong_codes_to_the_end(rig):
    not_signed_in(rig, fill_requests(rig, owner(rig, ["000000", "000001", "000002"])), "a code")


def test_a_no_on_the_phone(rig):
    page = rig.press()
    rig.fills(rig.in_the_window(), verdict=Verdict.DENY)
    said = rig.told(page)
    assert "denied" in said, said
    rig.nothing_left()


def test_a_no_to_the_code(rig):
    time.sleep(7)  # the pause after the "no" of another test
    page = rig.press()
    first = rig.in_the_window()
    rig.fills(first)
    rig.fills(rig.asked(SignedFillRequest, {first.request.id}), verdict=Verdict.DENY)
    said = rig.told(page)
    assert "denied" in said and rig.site.codes() == [], said
    rig.nothing_left()


def test_no_answer(rig):
    time.sleep(7)
    rig.answer_within(4)
    page = rig.press()
    rig.in_the_window()
    said = rig.told(page)
    assert "signed in." not in said, said
    rig.nothing_left()


def test_the_request_is_taken_back(rig):
    page = rig.press()
    rig.in_the_window()
    page.close()
    rig.nothing_left()


def test_somebody_closes_the_window(rig):
    page = rig.press()
    rig.in_the_window()
    rig.ext_page.evaluate("chrome.tabs.query({}).then((ts) => Promise.all(ts.filter((t) => t.incognito).map((t) => chrome.tabs.remove(t.id))))")
    not_signed_in(rig, rig.told(page), "window was closed")


def test_not_beside_an_incognito_window_that_is_open(rig):
    theirs = rig.ext_page.evaluate("chrome.windows.create({ incognito: true, url: 'about:blank' }).then((w) => w.id)")
    try:
        said = rig.told(rig.press())
        assert "another Incognito window is open" in said and rig.pending_ids() == [], said
        assert len(rig.private()) == 1  # theirs is left alone
    finally:
        rig.ext_page.evaluate("(id) => chrome.windows.remove(id)", theirs)


@pytest.mark.parametrize("when", ["before the answer", "after the answer"])
def test_given_up_when_another_one_opens(rig, when):
    rig.site.second_step = when != "before the answer"
    page = rig.press()
    signed = rig.in_the_window()
    if when == "after the answer":
        rig.fills(signed)
        rig.asked(SignedFillRequest, {signed.request.id})
    theirs = rig.ext_page.evaluate("chrome.windows.create({ incognito: true, url: 'about:blank' }).then((w) => w.id)")
    said = rig.told(page)
    assert "Another Incognito window was opened" in said, said
    assert len(rig.private()) == 1  # theirs
    left = rig.ext_page.evaluate("chrome.cookies.getAllCookieStores().then((all) => chrome.cookies.getAll({ storeId: all.find((s) => s.id !== '0').id }))")
    rig.ext_page.evaluate("(id) => chrome.windows.remove(id)", theirs)
    assert left == []
    not_signed_in(rig, said)


def test_the_extension_stops_halfway(rig):
    rig.press()
    rig.in_the_window()
    assert rig.private()
    rig.reload_extension()
    rig.nothing_left()


def test_the_site_shows_an_error_after_the_login(rig):
    broken = titled("Error Page", "<h1>SORRY</h1><p>Something went wrong on our end</p>")
    rig.site.second_step, rig.site.home = False, broken
    not_signed_in(rig, fill_requests(rig, owner(rig)), "error page")


def test_a_captcha_instead_of_a_code(rig):
    rig.site.ways = titled("Portal", "<h1>Verify you are human</h1><p>Choose all pictures with a bus.</p>")
    said = fill_requests(rig, owner(rig))
    assert ": signed in." not in said, said
    rig.nothing_left()


def test_a_session_tied_to_the_browser_that_made_it(rig):
    """The site lets agent-auth's own browser in, but takes no session of its from another browser."""
    time.sleep(7)  # the pause after the "no" of another test
    made = {}

    def tied(method, path, h):
        ours = THEIRS in h.headers.get("User-Agent", "")
        sid = h._sid
        if method == "GET" and path == "/home" and sid:
            if made.setdefault(sid, ours) != ours:
                h._send("<title>Portal</title><form method=post action=/login><input name=user autocomplete=username><input type=password name=pw><button>Sign in</button></form>")
                return True
        return False

    rig.site.hook, rig.site.second_step = tied, False
    page = rig.press()
    first = rig.phone_answers_session()
    signed = rig.asked(SignedFillRequest, {first.request.id})
    assert "in a private window" in signed.request.reason
    rig.fills(signed)
    said = rig.told(page)
    assert ": signed in." in said, said
    rig.nothing_left()


def test_an_open_incognito_tab_is_not_offered_nor_used(rig):
    rig.page.goto("about:blank")
    theirs = rig.ext_page.evaluate("(url) => chrome.windows.create({ incognito: true, url }).then((w) => w.id)", f"{rig.site.origin}/login")
    try:
        assert "No open tab" in rig.chat().inner_text("main")
    finally:
        rig.ext_page.evaluate("(id) => chrome.windows.remove(id)", theirs)


def test_the_owners_rule_against_passwords_in_chrome_holds(rig):
    policy = rig.home / "policy.toml"
    before = policy.read_text()
    policy.write_text(before.replace("fill_in_browser = true", "fill_in_browser = true\nagent_fill = false", 1))
    try:
        said = rig.told(rig.press())
        assert "private" not in said and rig.pending_ids() == [] and rig.private() == [], said
    finally:
        policy.write_text(before)


@pytest.fixture
def switched_off(rig):
    rig.allow(False)
    rig.page.goto(f"{rig.site.origin}/login")
    yield rig
    rig.allow(True)


def test_switched_off_it_is_explained_and_nothing_is_filled(switched_off):
    said = switched_off.told(switched_off.press())
    assert "Allow in Incognito" in said and "must stay off" in said, said
    assert switched_off.pending_ids() == [] and switched_off.site.sent() == []
    until(lambda: "One step of setting up" in switched_off.menu(), 10, "the menu to say so")


def test_the_menu_says_nothing_of_the_switch_once_it_is_on(rig):
    assert "setting up" not in rig.menu()


def test_the_user_is_taken_to_the_switch_once_and_not_in_a_guarded_chrome(switched_off):
    went = """async (guarded) => {
      const { setUpSwitch } = await import("./private_window.js");
      const keys = await new Promise((ok) => { const r = indexedDB.open("agent-auth", 1); r.onsuccess = () => ok(r.result); });
      if (guarded) await new Promise((ok) => { const tx = keys.transaction("keys", "readwrite"); tx.objectStore("keys").delete("switch-shown"); tx.oncomplete = ok; });
      keys.close();
      const before = (await chrome.tabs.query({})).map((t) => t.id);
      await setUpSwitch(guarded);
      const made = (await chrome.tabs.query({})).filter((t) => !before.includes(t.id));
      await chrome.tabs.remove(made.map((t) => t.id));
      return made.length;
    }"""
    assert [switched_off.ext_page.evaluate(went, guarded) for guarded in (True, False, False)] == [0, 1, 0]


def test_a_site_that_turned_it_away_goes_straight_to_the_window_the_next_time(rig):
    def looks():
        log = rig.home / "audit.jsonl"
        return sum("handover.no_form" in line for line in log.read_text().splitlines()) if log.exists() else 0

    rig.site.second_step, before = False, looks()
    for _ in range(2):
        rig.page.goto(f"{rig.site.origin}/login")
        began, page = time.time(), rig.press()
        signed = rig.in_the_window()
        waited = time.time() - began
        rig.fills(signed)
        assert ": signed in." in rig.told(page)
        rig.nothing_left()
        rig.page.context.clear_cookies()
        assert looks() - before <= 1, f"tried again after {waited:.1f} s"

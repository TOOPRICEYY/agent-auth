"""agent-auth's own sign-in page in a real Chromium: an agent that can only open pages and click, and pages that try to press for it."""

from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from agent_auth.approvals import ask_page
from agent_auth.approvals.models import SignedRequest, Verdict
from test_default_account import admin_call, the_request
from test_extension_e2e import _SKIP, Rig, until

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = Rig.__new__(Rig)
    try:
        r.__init__(tmp_path_factory.mktemp("ask-page"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    for name in ("prompts.json", "page-prompts.json"):
        (shared.home / name).unlink(missing_ok=True)
    shared.site.require_session = True
    shared.context.clear_cookies()
    shared.page.goto(f"{shared.site.origin}/account")
    shared.ask = shared.context.new_page()
    yield shared
    shared.ask.close()
    until(lambda: not shared.pending_ids(), 10, "the phone to be clear")


def address(rig) -> str:
    return str(rig.daemon.base_url).rstrip("/") + ask_page.PATH


def open_page(rig):
    rig.ask.goto(address(rig))
    rig.ask.get_by_role("button", name="Look again").wait_for()


def sign_in_button(rig, account="work"):
    return rig.ask.get_by_role("button", name=f"Sign in to {rig.site.origin} as {account}")


def status(rig) -> str:
    return rig.ask.inner_text("#status")


def test_a_press_the_phone_and_the_tab_is_signed_in(rig):
    open_page(rig)
    assert rig.other_origin not in rig.ask.inner_text("main")
    rig.ask.fill("#reason", "Reading your invoices.")
    sign_in_button(rig).click()
    until(rig.pending_ids, what="a request on the phone")
    rig.ask.locator(".code").wait_for()
    shown = rig.ask.inner_text(".code")
    request = rig.phone_answers_session().request
    assert (request.asked_on, request.reason, request.account, request.origin) == ("page", "[page /account] Reading your invoices.", "work", rig.site.origin)
    assert request.browser.code == shown
    until(lambda: ": signed in." in status(rig), 60, "the page to say so")
    rig.page.wait_for_url("**/home")
    assert "Welcome back" in rig.page.text_content("body")


def test_a_passkey_is_used_from_the_page(rig):
    from test_extension_passkey import make_passkey

    rig.vault.save_passkey(rig.site.origin, "keys", make_passkey("localhost")[0])
    rig.page.goto(f"{rig.site.origin}/passkey")
    open_page(rig)
    rig.ask.get_by_role("button", name=f"Use the passkey for {rig.site.origin} as keys").click()
    waiting = until(lambda: (p := rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]) and p[0]["envelope"], 30, "the phone")
    signed = SignedRequest.model_validate(waiting)
    assert "agent-auth page" in signed.request.reason
    r = rig.relay.post(f"/v1/mailboxes/{rig.mailbox}/requests/{signed.request.id}/decision",
                       json={"envelope": rig.phone.decide(signed).model_dump(mode="json")})
    assert r.status_code == 202
    until(lambda: "filled" in status(rig), 30, "the page to say so")
    until(lambda: rig.page.title() == "asserted", 10, "the site to take it")


def test_another_account_picked_on_the_phone_does_not_use_up_the_pages_limit(rig):
    open_page(rig)
    sign_in_button(rig, "spare").click()
    first = the_request(rig, "spare")["request"]
    spent = lambda name: len(json.loads((rig.home / name).read_text())["sent"])  # noqa: E731
    assert spent("page-prompts.json") == spent("prompts.json") == 1
    assert admin_call(rig, "requests.switch_account", {"request_id": first["id"], "label": "work"})["ok"]
    second = the_request(rig, "work")["request"]
    assert second["asked_on"] == "page"
    assert spent("page-prompts.json") == spent("prompts.json") == 1
    until(lambda: rig.ask.locator(".code").count() and rig.ask.inner_text(".code") == second["browser"]["code"], 5, "the new digits")
    assert "“work”" in status(rig)
    rig.phone_answers_session()
    until(lambda: ": signed in." in status(rig), 60, "the page to say so")
    assert "The user chose the account “work”" in status(rig)


@pytest.mark.parametrize("how", ["close", "leave", "button"])
def test_closing_the_page_takes_the_request_off_the_phone(rig, how):
    open_page(rig)
    sign_in_button(rig).click()
    until(rig.pending_ids, what="a request on the phone")
    if how == "close":
        rig.ask.close()
    elif how == "leave":
        rig.ask.goto("about:blank")
    else:
        rig.ask.get_by_role("button", name="Take the request back").click()
        until(lambda: "withdrawn" in status(rig), 5, "the page to say so")
    until(lambda: not rig.pending_ids(), 5, "the request to leave the phone")


def test_with_no_tab_on_a_stored_site_nothing_is_named(rig):
    rig.page.goto("about:blank")
    open_page(rig)
    text = rig.ask.inner_text("body")
    assert "No open tab" in text and rig.site.origin not in text and "Sign in to" not in text
    rig.page.goto(f"{rig.site.origin}/account")
    rig.ask.get_by_role("button", name="Look again").click()
    sign_in_button(rig).wait_for()


def test_the_page_is_not_a_site_the_agent_may_act_on_in_the_options(rig):
    """Chrome counts the script's one address as site access. It is not the owner's choice, so it is not shown as one."""
    rig.ext_page.reload()
    rig.ext_page.locator("#granted li").first.wait_for()
    assert ask_page.PATH not in rig.ext_page.inner_text("#granted")


class Hostile:
    """A page on another port of this computer, which also answers at the page's own path."""

    def __init__(self, target: str):
        body = f"""<!doctype html><title>x</title><body><p>hostile</p><iframe id=f src="{target}"></iframe>""".encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def test_no_other_page_can_draw_read_frame_or_press_it(rig):
    hostile = Hostile(address(rig))
    page = rig.context.new_page()
    try:
        # At the same path on another port, where the script does run: it is told nothing and draws nothing.
        page.goto(hostile.origin + ask_page.PATH)
        page.wait_for_timeout(2500)
        assert "hostile" in page.inner_text("body") and page.locator("button").count() == 0
        # The real page does not load in a frame.
        frames = [f for f in page.frames if f != page.main_frame]
        assert all(f.locator("button").count() == 0 for f in frames)
        # Nor can a window it opened be read or pressed, a message do anything, or the calls be made from a page.
        tried = page.evaluate(
            """async ([address, base, site]) => {
                const out = {};
                const w = window.open(address + "?origin=" + encodeURIComponent(site) + "&account=work&how=session");
                await new Promise((r) => setTimeout(r, 2000));
                try { w.document.querySelector("button").click(); out.window = "pressed"; } catch (e) { out.window = e.name; }
                try { w?.postMessage({ type: "ask", origin: site, account: "work", how: "session" }, "*"); } catch {}
                try { out.read = await (await fetch(address)).text(); } catch (e) { out.read = e.name; }
                const body = JSON.stringify({ url: site, account: "work", browser: "x", how: "session" });
                for (const type of ["application/json", "text/plain"])
                  try { out[type] = (await fetch(base + "/browser/page/ask", { method: "POST", body, headers: { "Content-Type": type } })).status; }
                  catch (e) { out[type] = e.name; }
                return out;
            }""",
            [address(rig), str(rig.daemon.base_url).rstrip("/"), rig.site.origin],
        )
        assert tried["window"] in ("SecurityError", "TypeError") and tried["read"] == "TypeError", tried
        assert tried["application/json"] == tried["text/plain"] == "TypeError", tried
        time.sleep(1)
        assert rig.pending_ids() == []
        audit = rig.home / "audit.jsonl"  # there is none until something was asked, which another test may have done
        log = [json.loads(line) for line in audit.read_text().splitlines()] if audit.exists() else []
        assert not [e for e in log if e["event"] == "agent_fill.asked" and e.get("account") == "x"]
    finally:
        for p in rig.context.pages:
            if p not in (rig.page, rig.ask, rig.ext_page):
                p.close()
        hostile.server.shutdown()


def test_a_deny_is_said_and_keeps_the_page_from_asking_again(rig):
    open_page(rig)
    sign_in_button(rig, "spare").click()
    until(rig.pending_ids, what="a request on the phone")
    rig.phone_answers_session(Verdict.DENY)
    until(lambda: "denied" in status(rig), 10, "the page to say so")
    rig.ask.get_by_role("button", name="Look again").click()
    sign_in_button(rig).click()
    until(lambda: "unavailable" in status(rig) and "was denied" in status(rig), 10, "the refusal")
    assert rig.pending_ids() == []

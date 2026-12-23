"""What the test_failures_* files share: a site that can be made to misbehave at any step, a daemon with short waits, and a chat at the sign-in page.

The daemon is a process of its own, so its waits are shortened by a sitecustomize it loads first (quick.py), not with monkeypatch.
Every ending is written to $FAILURE_LOG (if set): what the chat was told, what the phone still shows, and the state of the tab.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from agent_auth.approvals.ask_page import PATH
from agent_auth.approvals.models import SignedFillRequest, SignedRequest
from conftest import phone_decide_fill
from portal import CODE, HOME, WAYS, Portal
from test_extension_e2e import Rig, until

NO_S = 3  # how long a "no" keeps things quiet; `after_a_no` waits that out
# On top of quick.py: what is minutes long, and is not to be compared with anything.
FAST = f'''
if "serve" in sys.orig_argv:
    from agent_auth.policy import budget
    budget.MIN_ANSWER_WITHIN_S = 1
    budget.UNANSWERED_QUIET_S = 3
    from agent_auth.approvals import agent_fill, ask_page, fill, handover, service
    for m in (agent_fill, fill, handover, service): m.DENY_COOLDOWN_S = {NO_S}
    ask_page.DENY_QUIET_S = {NO_S}
    ask_page.MAX_SHORT = 100
    from agent_auth.auth import push_2fa
    push_2fa.WAIT_S = 6.0
'''


def after_a_no() -> None:
    """Wait out the pause that the "no" of another test left behind."""
    time.sleep(NO_S + 1)


def titled(title: str, body: str) -> str:
    return f"<title>{title}</title>{body}"


class Trouble(Portal):
    """Portal, with a say in every request: `hook(method, path, handler)` returns True if it answered itself."""

    def __init__(self):
        super().__init__()
        self.reset()
        site, base = self, self._server.RequestHandlerClass

        class Handler(base):
            def do_GET(self):
                if not (site.hook and site.hook("GET", self.path.split("?")[0], self)):
                    super().do_GET()

            def do_POST(self):
                site.hits.append(self.path)
                if not (site.hook and site.hook("POST", self.path, self)):
                    super().do_POST()

        self._server.RequestHandlerClass = Handler

    def reset(self):
        self.hook, self.hits, self.home, self.ways, self.second_step = None, [], HOME, WAYS, True
        self.posts.clear()
        self.half.clear()
        self.full.clear()

    def codes(self) -> list[str]:
        return [f.get("code", "") for p, f in self.posts if p.endswith("/check")]


def read_post(h) -> None:
    h.rfile.read(int(h.headers["Content-Length"]))


class FailureRig(Rig):
    daemon_waits = FAST

    def __init__(self, tmp: Path):
        super().__init__(tmp, site=Trouble())
        self.vault.set_password(self.site.origin, "plain", self._login())
        self.asks = []
        inner, self.relay_down = self._relay.config.loaded_app, False

        async def app(scope, receive, send):
            if self.relay_down and scope["type"] == "http":
                await send({"type": "http.response.start", "status": 503, "headers": [(b"connection", b"close")]})
                await send({"type": "http.response.body", "body": b""})
                return
            await inner(scope, receive, send)

        self._relay.config.loaded_app = app

    @staticmethod
    def _login():
        from agent_auth.vault.base import PasswordLogin, Secret
        from fakesite import PASSWORD, USERNAME

        return PasswordLogin(USERNAME, Secret(PASSWORD))

    # -- between tests

    def fresh(self):
        for name in ("prompts.json", "page-prompts.json"):
            (self.home / name).unlink(missing_ok=True)
        # What a killed daemon left on the phone is not the next test's business.
        import httpx

        from agent_auth import state

        token = state.load_relay_config(self.home)["broker_token"]
        for i in self.pending_ids():
            httpx.delete(f"{self.relay.base_url}/v1/mailboxes/{self.mailbox}/requests/{i}".replace("//v1", "/v1"), headers={"Authorization": f"Bearer {token}"}, trust_env=False)
        assert not self.pending_ids()
        self.answer_within(60)
        self.context.clear_cookies()
        self.site.reset()
        if self.page.is_closed():
            self.page = self.context.new_page()
        self.page.goto(f"{self.site.origin}/login")
        return self

    def done(self):
        for p in self.asks:
            if not p.is_closed():
                p.close()
        self.asks.clear()

    def answer_within(self, s: int):
        f = self.home / "policy.toml"
        f.write_text(f.read_text().split("[prompts]")[0].rstrip() + f"\n[prompts]\nanswer_within_s = {s}\n")

    # -- the chat

    def chat(self):
        page = self.context.new_page()
        self.asks.append(page)
        page.goto(str(self.daemon.base_url).rstrip("/") + PATH)
        page.get_by_role("button", name="Look again").wait_for()
        return page

    def press(self, page=None, account="work"):
        page = page or self.chat()
        page.get_by_role("button", name=f"Sign in to {self.site.origin} as {account}").click()
        return page

    def again(self, page, account="work"):
        """Straight after an ending: look again, and press."""
        page.get_by_role("button", name="Look again").click()
        return self.press(page, account)

    def said(self, page) -> str:
        return page.inner_text("#status")

    def told(self, page, within=60, case="") -> str:
        """How it ended, as the page says it."""
        t = time.time()
        try:
            text = until(lambda: (s := self.said(page)) and not s.startswith(("Asking for", "Waiting for")) and s, within, "an ending on the page")
        except AssertionError:
            self.log(case, f"NEVER ENDED ({within}s); last: {self.said(page)}", t)
            raise
        self.log(case, text, t)
        return text

    def log(self, case, text, t):
        if out := os.environ.get("FAILURE_LOG"):
            time.sleep(0.5)
            with open(out, "a") as f:
                f.write(json.dumps({"case": case or os.environ.get("PYTEST_CURRENT_TEST", "").split("::")[-1], "told": text.replace(self.site.origin, "SITE"), "s": round(time.time() - t, 1),
                                    "phone": "relay down" if self.relay_down else len(self.pending_ids()), "tab": "closed" if self.page.is_closed() else self.page.url.replace(self.site.origin, ""),
                                    "sent": self.site.sent(), "codes": self.site.codes()}, ensure_ascii=False) + "\n")

    # -- the phone

    def asked(self, model, seen=(), within=60):
        envelope = until(lambda: next((w["envelope"] for w in self.relay.get(f"/v1/mailboxes/{self.mailbox}/requests").json()["requests"]
                                       if w["envelope"]["request"]["id"] not in seen), None), within, "the phone")
        return model.model_validate(envelope)

    def reply(self, signed, answer):
        r = self.relay.post(f"/v1/mailboxes/{self.mailbox}/requests/{signed.request.id}/decision", json={"envelope": answer})
        assert r.status_code == 202, r.text

    def text_me(self, choice, **kw):
        from agent_auth.approvals.fill import wire

        said = phone_decide_fill(self.phone, choice, self.pin, **(kw or {"text_instead": True}))
        self.reply(choice, {"decision": wire(said.decision), "sig": said.sig})

    def enter(self, signed, code, **kw):
        self.reply(signed, self.phone.decide(signed, otp=code, **kw).model_dump(mode="json"))

    def up_to(self, stage: str, page=None):
        """A press, answered on the phone up to `stage` ("first", "choice", "code"), which is then waiting there."""
        page = page or self.press()
        if stage == "first":
            until(self.pending_ids, 30, "the phone")
            return page, None
        first = self.phone_answers_session()
        choice = self.asked(SignedFillRequest, {first.request.id})
        if stage == "choice":
            return page, choice
        self.text_me(choice)
        return page, self.asked(SignedRequest, {choice.request.id})

    # -- breaking things

    def reload_extension(self):
        """What the owner's click on "reload" at chrome://extensions does. Its own pages close with it."""
        from test_extension_e2e import EXT

        # Chrome keeps a hand-loaded extension after a reload only in developer mode, as on the owner's computer.
        settings = self.context.new_page()
        settings.goto("chrome://extensions")
        settings.evaluate("chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true })")
        self.ext_page.evaluate("setTimeout(() => chrome.runtime.reload(), 50)")
        settings.wait_for_timeout(2500)
        settings.close()
        assert self.ext_page.is_closed()
        self.ext_page = self.context.new_page()

        def there():
            try:
                self.ext_page.goto(f"{EXT}/options.html")
                return True
            except Exception:
                return False

        until(there, 20, "the extension to be back")

    def daemons(self) -> list[int]:
        found = []
        if sys.platform == "darwin":  # no /proc: "e" adds a process's environment to its command line
            for line in subprocess.run(["ps", "-axwwE", "-o", "pid=,command="], capture_output=True, text=True).stdout.splitlines():
                pid, _, rest = line.strip().partition(" ")
                words = rest.split(" ")
                if "serve" in words and f"AGENT_AUTH_HOME={self.home}" in words:
                    found.append(int(pid))
            return found
        for p in Path("/proc").glob("[0-9]*"):
            try:
                if b"serve" in (p / "cmdline").read_bytes().split(b"\0") and f"AGENT_AUTH_HOME={self.home}".encode() in (p / "environ").read_bytes().split(b"\0"):
                    found.append(int(p.name))
            except OSError:
                pass
        return found

    def stop_daemon(self, how):
        for pid in self.daemons():
            os.kill(pid, how)
        self._daemon.wait(timeout=20)

    def daemon_up(self, within=60):
        def up():
            try:
                return self.daemon.get("/health").status_code == 200
            except Exception:
                return False

        until(up, within, "a daemon to be back")

    def stop_restarted_daemons(self):
        """Those that the extension's helper started. On a Mac they keep Chrome's crash helpers up, and closing Chrome waits for those."""
        first = getattr(self, "_daemon", None)
        for pid in self.daemons() if hasattr(self, "home") else []:
            if first is None or pid != first.pid:
                os.kill(pid, 15)

    def close(self):
        self.stop_restarted_daemons()
        context = getattr(self, "context", None)
        if context:
            try:
                context.close()
            except Exception:
                pass
        super().close()

    # -- what is left behind

    def leftovers(self) -> list[str]:
        """Throwaway profiles of a sign-in that has ended."""
        return [p.name for p in self.home.rglob("handover-*")]

    def clean(self):
        until(lambda: not self.pending_ids(), 10, "the phone to be clear")
        until(lambda: not self.leftovers(), 15, "agent-auth's own browser to be thrown away")

    def signed_in_after_all(self):
        """The next press works from here, by phone alone."""
        page = self.press()
        _, code = self.up_to("code", page)
        self.enter(code, self.site.code)
        said = self.told(page)
        assert ": signed in." in said, said


__all__ = ["CODE", "FailureRig", "HOME", "Trouble", "WAYS", "after_a_no", "read_post", "titled", "until"]

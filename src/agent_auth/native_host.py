"""Chrome native messaging host: the companion extension's way to the daemon.

Chrome starts this (`agent-auth native-host`) when the extension connects, and
talks to it over stdin and stdout: each message is a 4-byte length in native
byte order, then that many bytes of UTF-8 JSON. Chrome only starts it for an
extension listed in the host manifest's `allowed_origins`, which
`agent-auth chrome install` writes with the one extension ID it was given.
This process checks the caller again, since the manifest lives in a folder you
(and so anything running as you) can write.

It relays these things and nothing else: which accounts may be filled on a
page, "fill this one", what the sign-in page lists and asks for (see
agent_auth/approvals/ask_page.py), and the wait for a fill the agent asked for (a site
and an account label; see agent_auth/approvals/agent_fill.py). What comes
back for a fill is ciphertext the daemon
itself cannot read (see agent_auth/approvals/fill.py). Message contents are
never logged.
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import struct
import sys
import threading
from pathlib import Path
from typing import BinaryIO

import httpx

from agent_auth import BASE, HOME, browser_headers, chrome_profile
from agent_auth.approvals import ask_page
from agent_auth.waiting import LONGEST_S

LISTENER = secrets.token_hex(8)  # tells this Chrome's wait for the agent from another's; means nothing else

HOST_NAME = "com.agentauth.fill"
# The extension's ID follows from the public key in its manifest.json, so it
# is the same wherever the folder is loaded from.
EXTENSION_ID = "ecmkbkoofakmhpolaildkllaghjkohkm"
MAX_IN = 64 * 1024  # what we accept from Chrome
MAX_OUT = 1024 * 1024  # Chrome's own limit for a message to the extension
WAITING = frozenset({"fill", "session", "passkey", "agent_next", "page_ask"})  # calls that wait for a person: no use once Chrome is gone


GUARD_ENV = "AGENT_AUTH_GUARD"


def guard_id() -> str:
    """Which guarded Chrome started this process, or "" for any other (see chrome_guard.py).

    The guard puts it in Chrome's environment, and Chrome passes its environment on.
    """
    return os.environ.get(GUARD_ENV, "")[:64]


def config_path() -> Path:
    return HOME / "chrome.json"


def allowed_origins() -> set[str]:
    try:
        ids = json.loads(config_path().read_text()).get("extension_ids", [])
    except (OSError, ValueError):
        ids = []
    return {f"chrome-extension://{i}/" for i in (ids or [EXTENSION_ID])}


def read_message(stream: BinaryIO) -> dict | None:
    header = stream.read(4)
    if len(header) < 4:
        return None
    (length,) = struct.unpack("=I", header)
    if length > MAX_IN:
        raise ValueError("message too large")
    body = stream.read(length)
    if len(body) < length:
        return None
    message = json.loads(body.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("message must be a JSON object")
    return message


def write_message(stream: BinaryIO, message: dict) -> None:
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_OUT:
        body = json.dumps({"id": message.get("id"), "status": "error", "detail": "answer too large"}).encode()
    stream.write(struct.pack("=I", len(body)) + body)
    stream.flush()


STOPPED = ("agent-auth on this computer stopped or restarted, so the request ended and nobody was signed in by it. "
           "Wait a few seconds, load this page again and press again. If that fails too, tell the user.")


def handle(message: dict, http: httpx.Client) -> dict:
    kind = message.get("type")
    try:
        if kind == "hello":
            return {"status": "ok", "page": BASE + ask_page.PATH, "guarded": bool(guard_id())}
        if kind == "accounts":
            r = http.get("/browser/accounts", params={"url": str(message.get("url", ""))})
        elif kind == "fill":
            body = {k: message.get(k) for k in ("url", "account", "methods", "browser")}
            body["guard"] = guard_id()
            body["page"] = str(message.get("page") or "")[:2048]
            if message.get("agent_request") is not None:
                body["agent_request"] = str(message["agent_request"])
                body["tab_title"] = str(message.get("tab_title") or "")[:120]
                body["fields"] = message.get("fields")
                body["sends_to"] = str(message.get("sends_to") or "")[:300]
            r = http.post("/browser/fill", json=body, timeout=LONGEST_S)
        elif kind == "session":
            body = {
                "url": str(message.get("url", "")),
                "browser": message.get("browser"),
                "agent_request": str(message.get("agent_request", "")),
                "tab_title": str(message.get("tab_title") or "")[:120],
                "private_window": message.get("private_window") is True,
                "window_open": message.get("window_open") is True,
                "fields": message.get("fields"),
            }
            r = http.post("/browser/session", json=body, timeout=LONGEST_S)
        elif kind == "passkey":
            body = {
                "url": str(message.get("url", "")),
                "agent_request": str(message.get("agent_request", "")),
                "challenge": str(message.get("challenge", ""))[:2048],
                "rp_id": str(message.get("rp_id", ""))[:253],
                "page": str(message.get("page") or "")[:2048],
                "allow": [str(a)[:1400] for a in (message.get("allow") or [])][:20],
                "tab_title": str(message.get("tab_title") or "")[:120],
            }
            r = http.post("/browser/passkey", json=body, timeout=LONGEST_S)
        elif kind == "page_sites":
            urls = [str(u)[:2048] for u in (message.get("urls") or [])][:100]
            r = http.post("/browser/page/sites", json={"urls": urls, "guard": guard_id()})
        elif kind == "page_ask":
            body = {k: str(message.get(k) or "") for k in ("url", "account", "how", "browser", "fields")}
            body["reason"], body["guard"] = str(message.get("reason") or "")[:200], guard_id()
            r = http.post("/browser/page/ask", json=body, timeout=LONGEST_S)
        elif kind == "agent_next":
            developer = chrome_profile.here(EXTENSION_ID)
            r = http.get("/browser/agent-fill/next", params={"wait": 25, "listener": LISTENER, "name": str(message.get("name") or "")[:80], "guard": guard_id(), "version": str(message.get("version") or "")[:60], "developer": developer}, timeout=40.0)
        elif kind == "agent_step":
            r = http.post("/browser/agent-fill/step", json={"id": str(message.get("request", "")), "url": str(message.get("url", "")), "offer": message.get("offer"), "again": message.get("again") is True, "ask": message.get("ask"), "sent": message.get("sent") is True, "notice": message.get("notice") is True})
        elif kind == "agent_moved":
            r = http.post("/browser/agent-fill/moved", json={"id": str(message.get("request", ""))})
        elif kind == "agent_window":
            r = http.post("/browser/agent-fill/window", json={"id": str(message.get("request", "")), "url": str(message.get("url", ""))[:2048], "allowed": message.get("allowed") is True, "instead": message.get("instead") is True})
        elif kind == "agent_form_at":
            r = http.post("/browser/agent-fill/form-at", json={"id": str(message.get("request", "")), "url": str(message.get("url", ""))[:2048]})
        elif kind == "agent_open":
            r = http.post("/browser/agent-fill/open", json={"id": str(message.get("request", ""))})
        elif kind == "agent_done":
            body = {"id": str(message.get("request", "")), "status": str(message.get("status", "")),
                    "detail": str(message.get("detail") or "")[:1200]}
            r = http.post("/browser/agent-fill/done", json=body)
        else:
            return {"status": "error", "detail": "unknown message type"}
    except httpx.HTTPError:
        return {"status": "error", "detail": STOPPED if kind == "page_ask" else "the agent-auth daemon could not be reached"}
    try:
        answer = r.json()
    except ValueError:
        answer = {}
    if r.status_code >= 500 and kind == "page_ask":
        return {"status": "error", "detail": STOPPED}
    if r.status_code != 200:
        return {"status": "error", "detail": str(answer.get("detail") or f"daemon answered {r.status_code}")}
    if kind == "agent_next" and developer != "on":
        # Told of newer files it would reload itself, and without Developer mode Chrome would not start it again.
        answer.pop("extension", None)
    return {"status": "ok", **answer} if kind == "accounts" else answer


class Link:
    """Chrome's end of the conversation, watched from a thread of its own.

    Chrome closing (or the extension stopping) shows only as the end of stdin.
    A host that is waiting for the phone does not read stdin, so without this
    the request would stay on the phone, for a browser that cannot receive it.
    """

    def __init__(self, stream: BinaryIO):
        self._stream = stream
        self._messages: queue.Queue = queue.Queue()
        self._closed = threading.Event()
        self._busy = ""  # the kind of the call under way
        self.wish = ""  # the agent's request this Chrome has taken on and not finished
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        while True:
            try:
                message = read_message(self._stream)
            except ValueError as e:
                self._messages.put(e)
                return
            if message is None:
                self._closed.set()
                self._messages.put(None)
                if self._busy in WAITING:
                    self._leave()
                return
            self._messages.put(message)

    def next(self) -> dict | None:
        """The next message; None once Chrome has gone. Raises ValueError for one that is not a message."""
        message = self._messages.get()
        if isinstance(message, ValueError):
            raise message
        if message is None:
            self.report()
        return message

    def handle(self, message: dict, http: httpx.Client) -> dict:
        kind = str(message.get("type"))
        if kind == "agent_next":
            self.wish = ""  # it asks for the next one once it is done with the last
        self._busy = kind
        if self._closed.is_set() and kind in WAITING:
            self._leave()
        try:
            answer = handle(message, http)
        finally:
            self._busy = ""
        if kind == "agent_next" and isinstance(answer.get("wish"), dict):
            self.wish = str(answer["wish"].get("id", ""))
        return answer

    def report(self) -> None:
        if not self.wish:
            return
        try:
            httpx.post(f"{BASE}/browser/agent-fill/lost", json={"id": self.wish}, headers=browser_headers(), timeout=3.0, trust_env=False)
        except (httpx.HTTPError, OSError):
            pass  # the daemon is gone too, and the request with it

    def _leave(self) -> None:
        """End now, in the middle of a call: the daemon sees the connection drop and takes the request down."""
        self.report()
        os._exit(0)


def main(argv: list[str]) -> int:
    caller = argv[0] if argv else ""
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    # Nothing else may write to stdout: it is the message channel.
    sys.stdout = sys.stderr
    if caller not in allowed_origins():
        write_message(stdout, {"status": "error", "detail": "this extension is not the one agent-auth was set up for"})
        return 1
    from agent_auth.ensure import DaemonClient, ensure_daemon

    try:
        ensure_daemon()
    except (Exception, SystemExit):
        # ensure_daemon gives up with SystemExit, which would end this host
        # without a word and leave the extension saying only "not connected".
        pass  # the first request reports it
    link = Link(stdin)
    with DaemonClient(browser_headers, timeout=30.0) as http:
        while True:
            try:
                message = link.next()
            except ValueError as e:
                write_message(stdout, {"status": "error", "detail": str(e)})
                return 1
            if message is None:
                return 0
            answer = link.handle(message, http)
            answer["id"] = message.get("id")
            try:
                write_message(stdout, answer)
            except OSError:  # Chrome closed while this was being answered
                link.report()
                return 0


# -- installing ----------------------------------------------------------------

BROWSERS = {
    # name: (macOS folder under ~/Library/Application Support, Linux folder under ~/.config)
    "chrome": ("Google/Chrome", "google-chrome"),
    "chromium": ("Chromium", "chromium"),
    "brave": ("BraveSoftware/Brave-Browser", "BraveSoftware/Brave-Browser"),
    "edge": ("Microsoft Edge", "microsoft-edge"),
}


def manifest_dir(browser: str, home: Path | None = None) -> Path:
    home = home or Path.home()
    mac, linux = BROWSERS[browser]
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / mac / "NativeMessagingHosts"
    return home / ".config" / linux / "NativeMessagingHosts"


def extension_dir() -> Path:
    """Where to load the extension from. In separate-user mode a folder of root's that stays put across updates."""
    from agent_auth.updates import managed_extension

    if (managed := managed_extension()) is not None:
        return managed
    return Path(__file__).resolve().parent / "chrome_extension"


def install(browser: str, extension_ids: list[str], launcher: Path, home: Path | None = None) -> Path:
    """Write the launcher and the host manifest. Returns the manifest's path."""
    from agent_auth import ensure_home

    ensure_home()
    write_launcher(launcher)
    config_path().write_text(json.dumps({"extension_ids": extension_ids}, indent=2))
    config_path().chmod(0o600)
    return write_manifest(manifest_dir(browser, home), extension_ids, launcher)


def write_launcher(launcher: Path) -> Path:
    """The program a browser starts: this host, run with the Python agent-auth is installed for."""
    from agent_auth import separate

    installed = separate.load()
    # Where updates replace the program, by the name that stays the same: this very Python goes away with its version.
    program = f"'{installed.binary}'" if installed else f"'{sys.executable}' -m agent_auth"
    launcher.write_text(f"#!/bin/sh\nexec {program} native-host \"$@\"\n")
    launcher.chmod(0o755)
    return launcher


def write_manifest(folder: Path, extension_ids: list[str], launcher: Path) -> Path:
    """What tells a browser that looks in `folder` where the host is and which extension may start it."""
    folder.mkdir(parents=True, exist_ok=True)
    manifest = folder / f"{HOST_NAME}.json"
    manifest.write_text(
        json.dumps(
            {
                "name": HOST_NAME,
                "description": "agent-auth: fill logins approved on your phone",
                "path": str(launcher),
                "type": "stdio",
                "allowed_origins": [f"chrome-extension://{i}/" for i in extension_ids],
            },
            indent=2,
        )
    )
    return manifest

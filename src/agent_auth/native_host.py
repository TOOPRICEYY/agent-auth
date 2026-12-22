"""Chrome native messaging host: the companion extension's way to the daemon.

Chrome starts this (`agent-auth native-host`) when the extension connects, and
talks to it over stdin and stdout: each message is a 4-byte length in native
byte order, then that many bytes of UTF-8 JSON. Chrome only starts it for an
extension listed in the host manifest's `allowed_origins`, which
`agent-auth chrome install` writes with the one extension ID it was given.
This process checks the caller again, since the manifest lives in a folder you
(and so anything running as you) can write.

It relays three things and nothing else: which accounts may be filled on a
page, "fill this one", and the wait for a fill the agent asked for (a site
and an account label; see agent_auth/approvals/agent_fill.py). What comes
back for a fill is ciphertext the daemon
itself cannot read (see agent_auth/approvals/fill.py). Message contents are
never logged.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import BinaryIO

import httpx

from agent_auth import HOME, browser_headers
from agent_auth import HOME, browser_headers

HOST_NAME = "com.agentauth.fill"
# The extension's ID follows from the public key in its manifest.json, so it
# is the same wherever the folder is loaded from.
EXTENSION_ID = "ecmkbkoofakmhpolaildkllaghjkohkm"
MAX_IN = 64 * 1024  # what we accept from Chrome
MAX_OUT = 1024 * 1024  # Chrome's own limit for a message to the extension
FILL_WAIT_S = 180.0
SESSION_WAIT_S = 320.0  # the phone, then a whole sign-in in the broker's own browser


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


def handle(message: dict, http: httpx.Client) -> dict:
    kind = message.get("type")
    try:
        if kind == "hello":
            return {"status": "ok"}
        if kind == "accounts":
            r = http.get("/browser/accounts", params={"url": str(message.get("url", ""))})
        elif kind == "fill":
            body = {k: message.get(k) for k in ("url", "account", "methods", "browser")}
            if message.get("agent_request") is not None:
                body["agent_request"] = str(message["agent_request"])
                body["tab_title"] = str(message.get("tab_title") or "")[:120]
            r = http.post("/browser/fill", json=body, timeout=FILL_WAIT_S)
        elif kind == "session":
            body = {
                "url": str(message.get("url", "")),
                "browser": message.get("browser"),
                "agent_request": str(message.get("agent_request", "")),
                "tab_title": str(message.get("tab_title") or "")[:120],
            }
            r = http.post("/browser/session", json=body, timeout=SESSION_WAIT_S)
        elif kind == "passkey":
            body = {
                "url": str(message.get("url", "")),
                "agent_request": str(message.get("agent_request", "")),
                "challenge": str(message.get("challenge", ""))[:2048],
                "rp_id": str(message.get("rp_id", ""))[:253],
                "allow": [str(a)[:1400] for a in (message.get("allow") or [])][:20],
                "tab_title": str(message.get("tab_title") or "")[:120],
            }
            r = http.post("/browser/passkey", json=body, timeout=FILL_WAIT_S)
        elif kind == "agent_next":
            r = http.get("/browser/agent-fill/next", params={"wait": 25}, timeout=40.0)
        elif kind == "agent_done":
            body = {"id": str(message.get("request", "")), "status": str(message.get("status", "")),
                    "detail": str(message.get("detail") or "")[:300]}
            r = http.post("/browser/agent-fill/done", json=body)
        else:
            return {"status": "error", "detail": "unknown message type"}
    except httpx.HTTPError:
        return {"status": "error", "detail": "the agent-auth daemon could not be reached"}
    try:
        answer = r.json()
    except ValueError:
        answer = {}
    if r.status_code != 200:
        return {"status": "error", "detail": str(answer.get("detail") or f"daemon answered {r.status_code}")}
    return {"status": "ok", **answer} if kind == "accounts" else answer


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
    with DaemonClient(browser_headers, timeout=30.0) as http:
        while True:
            try:
                message = read_message(stdin)
            except ValueError as e:
                write_message(stdout, {"status": "error", "detail": str(e)})
                return 1
            if message is None:
                return 0
            answer = handle(message, http)
            answer["id"] = message.get("id")
            write_message(stdout, answer)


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
    return Path(__file__).resolve().parent / "chrome_extension"


def install(browser: str, extension_ids: list[str], launcher: Path, home: Path | None = None) -> Path:
    """Write the launcher and the host manifest. Returns the manifest's path."""
    from agent_auth import ensure_home

    ensure_home()
    launcher.write_text(f"#!/bin/sh\nexec '{sys.executable}' -m agent_auth native-host \"$@\"\n")
    launcher.chmod(0o755)
    config_path().write_text(json.dumps({"extension_ids": extension_ids}, indent=2))
    config_path().chmod(0o600)
    folder = manifest_dir(browser, home)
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

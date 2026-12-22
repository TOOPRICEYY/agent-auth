"""Stdio MCP process. Auto-starts the daemon, then proxies tools to it."""

from __future__ import annotations

import os

import httpx

from agent_auth import auth_headers
from agent_auth.ensure import DaemonClient, ensure_daemon

from mcp.server import MCPServer

mcp = MCPServer("agent-auth")
MY_BROWSER = os.environ.get("AGENT_AUTH_BROWSER") or None  # which linked Chrome this agent drives, where there are several
http = DaemonClient(auth_headers, timeout=120.0)


def _unreachable(e: httpx.HTTPError) -> str:
    """A tool must answer in words. An exception reaches the agent as an opaque
    tool failure, which it tends to retry or to report as "denied"."""
    if isinstance(e, httpx.TimeoutException):
        return "unavailable: agent-auth took too long to answer. The request may still be waiting on the user's phone; ask them before trying again."
    return "unavailable: the agent-auth daemon on this computer is not answering. Tell the user; `agent-auth doctor` says what is wrong."


def _err(e: httpx.HTTPStatusError) -> str:
    try:
        d = e.response.json()
        return d.get("detail") or d.get("message") or e.response.text
    except Exception:
        return e.response.text


@mcp.tool()
def sign_in(name: str, url: str, reason: str = "") -> str:
    """Let the user sign in to `url` by hand. `name` labels the session, which
    keeps its own browser profile, separate from the browser the user normally
    uses, so they sign in here once and it stays signed in. Usually this opens
    a window; when the broker runs as its own user, it sends the page to the
    user's approver app instead, and `reason` (one sentence: what you need the
    login for) is shown there. After the user says they are signed in, call
    complete_sign_in. Never ask for a password.
    """
    try:
        r = http.post(f"/sessions/{name}/sign-in", json={"url": url, "reason": reason, "client": "mcp"})
        r.raise_for_status()
        return r.json()["message"]
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def complete_sign_in(name: str) -> str:
    """Call after the user says they finished logging in. Saves the session
    (cookies stay in a local browser profile) and closes the login window.
    """
    try:
        r = http.post(f"/sessions/{name}/complete")
        r.raise_for_status()
        return r.json()["message"]
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def sign_in_my_browser(url: str, account: str | None = None, reason: str = "", browser: str | None = None) -> str:
    """Sign the user's own Chrome in to a site open in one of its tabs. Try this first.

    For when you are driving the user's everyday Chrome and reach a sign-in
    page. The user approves on their phone (it shows that you asked, and
    `reason`: one plain sentence saying why). agent-auth then signs in inside
    its own browser and hands the signed-in session to Chrome, and the tab
    moves on, signed in. No password is put into the page. You get back how
    it ended, nothing else. It can take a minute or two.

    `url` is the sign-in page's address. You do not choose a tab: a tab on
    that site is used (the one in front if it is, else the one used last); it
    need not be in front. If no tab is open on the site, the answer is
    wrong_tab: open it first.
    `account` is needed only when several are stored for the site.
    `browser` is the name of the Chrome you are driving, needed only when
    several are linked (the answer then is needs_choice and lists them). The
    wrong one would be signed in, so do not guess: ask the user.

    If the answer is not_accepted or failed (some sites tie a session to the
    browser that made it), use fill_in_my_browser with fill="login" instead.
    If the answer is denied, off or refused, do not retry: tell the user.
    """
    try:
        r = http.post("/browser/agent-session", json={"url": url, "account": account, "reason": reason, "browser": browser or MY_BROWSER}, timeout=380.0)
        r.raise_for_status()
        d = r.json()
        return f"{d['status']}: {d.get('detail', '')}".strip()
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError:
        return "Error: the agent-auth daemon did not answer"


@mcp.tool()
def fill_in_my_browser(
    url: str, fill: str = "login", account: str | None = None, reason: str = "", browser: str | None = None
) -> str:
    """Ask for a login to be filled into the user's own Chrome, in a tab on that site.

    Prefer sign_in_my_browser, which puts no password into the page; use this
    when that answers not_accepted or failed, or for a code on a later page.

    For when you are driving the user's everyday Chrome and reach a sign-in
    page. The user approves on their phone, which shows that you (the agent)
    asked, and `reason`: one plain sentence saying why. Nothing is returned to
    you but how it ended.

    `url` is the page's address; only its site (scheme, host, port) is used.
    You do not choose a tab: a tab on that site is filled (the one in front
    if it is, else the one used last); it need not be in front.
    `fill` is "login" (the whole sign-in: username and password, sent on at
    once, step by step where the name is asked for first, and the
    authenticator code if one is stored), "password" (the same without the
    stored code, which then needs an approval of its own),
    "code" (authenticator code), "phone_code" (a code the user types on
    their phone) or "passkey" (the agent's own passkey for the site: the
    extension presses the page's passkey button and answers the page's
    passkey question; no secret enters the page). If the page asks for
    a code right after the password, that is handled within this call: the
    user's phone asks them for it (a texted code is typed there) and you wait,
    up to several minutes. Ask for a code yourself only where a page asks for
    one later. Never look for a code in the user's messages or mail, and never
    press a page's "text me a code" yourself without asking the user, unless
    the answer is text_me: then they chose it on their phone and it could not be
    pressed for you. If a site asks afterwards whether to trust or remember this
    browser, do not agree on the user's behalf: decline or skip it.
    A login stored for another address of the same site can be used too: the
    user's phone asks them to link the two addresses the first time.
    `account` is needed only when several are stored for the site.
    `browser` is the name of the Chrome you are driving, as in
    sign_in_my_browser.

    The answer says what the page did next. not_accepted means it still asks:
    do not send a login twice, look at the page and tell the user.
    If the answer is denied, off, refused or not_allowed, do not retry: tell
    the user.
    """
    try:
        r = http.post(
            "/browser/agent-fill",
            json={"url": url, "fill": fill, "account": account, "reason": reason, "browser": browser or MY_BROWSER},
            timeout=440.0,  # the phone may be asked twice: for the login, then for a code
        )
        r.raise_for_status()
        d = r.json()
        return f"{d['status']}: {d.get('detail', '')}".strip()
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError:
        return "Error: the agent-auth daemon did not answer"


@mcp.tool()
def browse(name: str, url: str | None = None) -> str:
    """Read a page using a named session. Omit url to reuse the sign_in url.

    If the result is LOGIN_REQUIRED, call sign_in, wait, complete_sign_in, retry.
    """
    try:
        r = http.post(f"/sessions/{name}/browse", json={"url": url})
        r.raise_for_status()
        data = r.json()
        if data.get("login_required"):
            return data["text"]
        return f"URL: {data['url']}\n\n{data['text']}"
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def list_sessions() -> str:
    """List saved website sessions and whether a login window is open."""
    try:
        r = http.get("/sessions")
        r.raise_for_status()
        rows = r.json()["sessions"]
        if not rows:
            return "No sessions yet."
        lines = []
        for s in rows:
            flags = []
            if s.get("signing_in"):
                flags.append("signing-in")
            elif s.get("open"):
                flags.append("open")
            flag = f" ({', '.join(flags)})" if flags else ""
            lines.append(f"- {s['name']}: {s.get('url', '')}{flag}")
        return "\n".join(lines)
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def revoke(name: str) -> str:
    """Delete a named session and its local browser profile."""
    try:
        r = http.delete(f"/sessions/{name}")
        r.raise_for_status()
        return r.json()["message"]
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def login(name: str, url: str, account: str | None = None, reason: str = "") -> str:
    """Sign into a site using credentials the user stored in agent-auth, after
    they approve on their phone. You never see the password, code or passkey.

    `reason` is shown to the user on the approval screen: say what you are
    about to do and why, in one sentence. `account` picks between several
    stored logins for the same site (see list_accounts).

    Results: signed_in (carry on with browse), needs_human (ask the user to
    finish in the open window, then call complete_sign_in), needs_choice (ask
    which account), denied (the user said no: do not retry, tell them),
    no_answer (nobody answered on the phone in time: ask the user whether to
    try again), unavailable (no approver can be asked, the detail says why:
    tell the user), failed.
    """
    try:
        r = http.post(
            f"/sessions/{name}/login",
            json={"url": url, "account": account, "reason": reason, "client": "mcp"},
            timeout=200.0,
        )
        r.raise_for_status()
        data = r.json()
        return f"{data['status']}: {data['detail']}"
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


@mcp.tool()
def list_accounts(url: str | None = None) -> str:
    """List stored logins (site, label, available methods). Labels only, no secrets."""
    try:
        r = http.get("/accounts", params={"url": url} if url else None)
        r.raise_for_status()
        rows = r.json()["accounts"]
        if not rows:
            return "No stored accounts. Use sign_in so the user can log in themselves."
        return "\n".join(f"- {a['origin']} [{a['label']}]: {', '.join(a['methods']) or 'none'}" for a in rows)
    except httpx.HTTPStatusError as e:
        return f"Error: {_err(e)}"
    except httpx.HTTPError as e:
        return _unreachable(e)


def run_mcp() -> None:
    ensure_daemon()
    mcp.run()

"""agent-auth from Python, for an agent or tool that does not speak MCP.

    from agent_auth.client import Client

    agent_auth = Client("invoice-robot")
    outcome = agent_auth.login("invoices", "https://billing.example/login", reason="Download the November invoices.")
    if outcome.status == "signed_in":
        print(agent_auth.browse("invoices")["text"])

`AsyncClient` has the same methods, to be awaited. Both start the daemon if it
is not running, and both hold the agent's token and nothing more: they can ask
for a sign-in and hear how it ended, but not read a secret, approve anything
or change what is allowed. The MCP server (mcp_server.py) is written on this,
so what an agent can do over MCP and from here is the same.

A call that has to be approved returns when the owner has answered on their
phone, which may take as long as they allow a request to wait. Cancelling an
AsyncClient call takes the request off the phone. What the statuses mean:
docs/CLIENT.md.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from agent_auth import auth_headers
from agent_auth.ensure import AsyncDaemonClient, DaemonClient
from agent_auth.waiting import LONGEST_S

SHORT_S = 120.0  # for what no person has to answer; the first page may have to wait for a browser to start


class AgentAuthError(Exception):
    """The call came to nothing. The message is safe to show to an agent."""


class Refused(AgentAuthError):
    """The daemon would not do it: a malformed address, an unknown session, a site it may not open."""


class Unreachable(AgentAuthError):
    """No answer from the daemon. `may_be_waiting`: it had the request, which may still be on the phone."""

    def __init__(self, message: str, *, may_be_waiting: bool = False):
        super().__init__(message)
        self.may_be_waiting = may_be_waiting


@dataclass(frozen=True)
class Outcome:
    """How something that was asked for ended: a word for the program, a sentence for whoever reads it."""

    status: str
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.status}: {self.detail}".strip()


def _outcome(answer: dict) -> Outcome:
    return Outcome(answer["status"], answer.get("detail") or "")


def _read(r: httpx.Response) -> dict:
    if r.is_success:
        return r.json()
    try:
        said = r.json()
        why = said.get("detail") or said.get("message") or r.text
    except (ValueError, AttributeError):
        why = r.text
    raise Refused(str(why))


def _no_answer(e: httpx.HTTPError) -> Unreachable:
    if isinstance(e, httpx.TimeoutException):
        return Unreachable(
            "agent-auth took too long to answer. The request may still be waiting on the user's phone; ask them before trying again.",
            may_be_waiting=True,
        )
    return Unreachable("the agent-auth daemon on this computer is not answering. Tell the user; `agent-auth doctor` says what is wrong.")


class _Calls:
    """Every call, once. `_send` makes it: at once in Client, as something to await in AsyncClient."""

    def __init__(self, client: str = "python"):
        """`client`: what to call this program on the owner's phone and in the log, for a sign-in in agent-auth's own browser."""
        self._client = client

    def _send(self, method: str, path: str, make=None, *, timeout: float = SHORT_S, **request) -> Any:
        raise NotImplementedError

    # -- agent-auth's own browser: named sessions that stay signed in

    def login(self, name: str, url: str, *, account: str | None = None, reason: str = "") -> Any:
        """Sign session `name` in with a stored login, once the owner approves. -> Outcome"""
        body = {"url": url, "account": account, "reason": reason, "client": self._client}
        return self._send("POST", _session(name, "login"), _outcome, json=body, timeout=LONGEST_S)

    def sign_in(self, name: str, url: str, *, reason: str = "") -> Any:
        """Have the owner sign in by hand. -> what to tell them; call `complete_sign_in` once they are done."""
        body = {"url": url, "reason": reason, "client": self._client}
        return self._send("POST", _session(name, "sign-in"), _message, json=body)

    def complete_sign_in(self, name: str) -> Any:
        """-> what to tell the owner"""
        return self._send("POST", _session(name, "complete"), _message)

    def browse(self, name: str, url: str | None = None) -> Any:
        """Read a page in a session. -> dict with url and text; login_required is true if the session is not signed in there"""
        return self._send("POST", _session(name, "browse"), json={"url": url})

    def sessions(self) -> Any:
        """-> list of dicts with name and url"""
        return self._send("GET", "/sessions", lambda d: d["sessions"])

    def revoke(self, name: str) -> Any:
        """Delete a session and its browser profile. -> what to tell the owner"""
        return self._send("DELETE", _session(name), _message)

    # -- the owner's own Chrome, through the extension

    def sign_in_my_browser(self, url: str, *, account: str | None = None, reason: str = "", browser: str | None = None) -> Any:
        """Hand a signed-in session to the tab that shows `url`; no password enters the page. -> Outcome"""
        body = {"url": url, "account": account, "reason": reason, "browser": browser}
        return self._send("POST", "/browser/agent-session", _outcome, json=body, timeout=LONGEST_S)

    def fill_in_my_browser(
        self, url: str, fill: str = "login", *, account: str | None = None, reason: str = "", browser: str | None = None,
        fields: dict[str, str | list[str]] | None = None,
    ) -> Any:
        """Fill a login, code or sign-in step into the tab that shows `url`. `fields` names boxes on the page, never values. -> Outcome"""
        body = {"url": url, "fill": fill, "account": account, "reason": reason, "browser": browser,
                "fields": json.dumps(fields, sort_keys=True) if fields else ""}
        return self._send("POST", "/browser/agent-fill", _outcome, json=body, timeout=LONGEST_S)

    # -- stored logins: labels only

    def accounts(self, url: str | None = None) -> Any:
        """-> list of dicts with origin, label, methods and default"""
        return self._send("GET", "/accounts", lambda d: d["accounts"], params={"url": url} if url else None)

    def set_default_account(self, url: str, account: str) -> Any:
        """Which login a site uses when none is named. Only when the owner asks for it. -> Outcome"""
        return self._send("POST", "/accounts/default", _outcome, json={"url": url, "account": account})


def _session(name: str, what: str = "") -> str:
    if name in (".", ".."):  # these would lead to another address, escaped or not
        raise Refused(f"{name!r} cannot be the name of a session")
    return f"/sessions/{quote(name, safe='')}" + (f"/{what}" if what else "")


def _message(answer: dict) -> str:
    return answer["message"]


class Client(_Calls):
    def __init__(self, client: str = "python"):
        super().__init__(client)
        self._http = DaemonClient(auth_headers, timeout=SHORT_S)

    def _send(self, method: str, path: str, make=None, *, timeout: float = SHORT_S, **request) -> Any:
        try:
            answer = _read(self._http.request(method, path, timeout=timeout, **request))
        except httpx.HTTPError as e:
            raise _no_answer(e) from e
        return make(answer) if make else answer


class AsyncClient(_Calls):
    async def _send(self, method: str, path: str, make=None, *, timeout: float = SHORT_S, **request) -> Any:
        try:
            # A connection for each call: cancelling the call drops it, which is how the daemon knows that nobody waits any more.
            async with AsyncDaemonClient(auth_headers, timeout=timeout) as http:
                answer = _read(await http.request(method, path, **request))
        except httpx.HTTPError as e:
            raise _no_answer(e) from e
        return make(answer) if make else answer

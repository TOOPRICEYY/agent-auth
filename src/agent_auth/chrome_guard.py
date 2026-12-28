"""A guard between an agent and a Chrome of its own: `agent-auth chrome guard`.

An agent that drives Chrome through Google's chrome-devtools-mcp can read
whatever that Chrome holds, so a password agent-auth fills in there is the
agent's to read. The guard is an MCP server that starts that server (and so
Chrome) itself, passes on the calls that are safe, and cuts the agent off
while a login is filled in.

Pausing alone does not protect the password. Measured against
chrome-devtools-mcp 1.17.0, it can be read once the pause is over: from the
log of network requests (the login's body), by a script planted in the page
beforehand, and from a page that keeps what was typed and shows it again on
"Back". So the guard does four things:

  1. The agent never gets a tool that runs script, or reads network traffic,
     the console, memory, traces or files. Tools and their parameters are
     listed here by name (TOOLS); anything else, including whatever a later
     version of the server adds, is refused.
  2. During a fill every call is refused, and calls already under way are
     waited for before the phone is asked.
  3. Afterwards, any tab on that site still showing the document that was
     there during the fill is loaded afresh before the agent gets it back. If
     that cannot be done the tab is closed, and if that fails too the agent
     stays cut off.
  4. Nothing else can ask for a fill in this Chrome. The broker addresses each
     request to one browser, by an id only this process and the Chrome it
     started know. Chrome is reached through a pipe, so no debugging port is
     open.

What it cannot do: hold an agent that has another way in. One with a shell as
the same user can read this process's environment, or start a Chrome of its
own on the same profile. See docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx
from mcp import ClientSession, StdioServerParameters, stdio_client, stdio_server, types
from mcp.server.lowlevel import Server

from agent_auth import ensure_home, native_host
from agent_auth.policy import engine
from agent_auth.waiting import HOLD_S, LONGEST_S, Waits, client_name, hold_for, still_waiting

SERVER_PACKAGE = "chrome-devtools-mcp@1.17.0"  # pinned: TOOLS was checked against this version

# Tool -> the parameters passed on. Left out on purpose: evaluate_script and
# initScript (planted code), the network, console, memory, performance and
# screencast tools (they record), emulate and mock_network (they change what
# pages get), upload_file and every filePath (the computer's files), and
# isolatedContext (a window without the extension).
TOOLS: dict[str, frozenset[str]] = {
    "list_pages": frozenset(),
    "select_page": frozenset({"pageId", "bringToFront"}),
    "new_page": frozenset({"url", "background", "timeout"}),
    "close_page": frozenset({"pageId"}),
    "navigate_page": frozenset({"pageId", "type", "url", "ignoreCache", "handleBeforeUnload", "timeout"}),
    "take_snapshot": frozenset({"pageId", "verbose"}),
    "take_screenshot": frozenset({"pageId", "uid", "fullPage", "format", "quality"}),
    "wait_for": frozenset({"pageId", "text", "visible", "timeout"}),
    "click": frozenset({"pageId", "uid", "dblClick", "includeSnapshot"}),
    "hover": frozenset({"pageId", "uid", "includeSnapshot"}),
    "drag": frozenset({"pageId", "from_uid", "to_uid", "includeSnapshot"}),
    "fill": frozenset({"pageId", "uid", "value", "includeSnapshot"}),
    "fill_form": frozenset({"pageId", "elements", "includeSnapshot"}),
    "type_text": frozenset({"pageId", "text", "submitKey"}),
    "press_key": frozenset({"pageId", "key", "includeSnapshot"}),
    "handle_dialog": frozenset({"pageId", "action", "promptText"}),
    "resize_page": frozenset({"pageId", "width", "height"}),
}
KINDS = ("session", "password", "login", "code", "phone_code", "step", "passkey")
PUTS_SECRET_IN_PAGE = frozenset({"password", "login", "code", "phone_code", "step"})

MAX_CALL_MS = 30_000  # the longest wait an agent may ask of one call, so that a fill can wait it out
DRAIN_S = 40.0
CALL_S = 60.0
OWN_CALL_S = 20.0  # for the guard's own calls: a page that does not answer in this time is closed
LINGER_S = 50.0  # after an answer that leaves open whether the extension is still at work (it may type for up to 37 s after an approval)

PAUSED = "paused: a login is being filled in this browser, so nothing in it can be read or used. Call sign_in_here again with the same arguments to hear how it ended."
WITHDRAWN = (
    "paused: the last sign-in was withdrawn and the page is being cleared, so nothing in this browser can be read or used. "
    "Try again in a minute. Do not ask to sign in again unless you still need it: that asks the user anew."
)
HELD = (
    "paused: the page is waiting for a code and still holds the login, so nothing in it can be read or used. "
    "Call sign_in_here with fill=code or fill=phone_code, or resume_browser to give up on this sign-in (the page is loaded afresh)."
)
STUCK = (
    "paused: the page a login was filled into could not be cleared, so the browser stays closed to you. "
    "Call resume_browser to try again. If that keeps failing, tell the user to restart this browser."
)

SIGN_IN = types.Tool(
    name="sign_in_here",
    description=(
        "Sign this browser in to a site that is open in one of its tabs, with a login the user stored in agent-auth. "
        "The user approves on their phone, which shows that you asked and your reason. You never see the password: "
        "until this answers, every other tool of this browser is paused, and afterwards the page may have been loaded "
        "afresh, so take a new snapshot. The user may take ten minutes to answer: if the answer is waiting, call this "
        "again at once with the same arguments.\n\n"
        "A sign-in counts for every tab of this browser: look at a new tab first, and only ask if it shows that it is signed out.\n\n"
        "fill: 'session' (try this first: agent-auth signs in elsewhere and hands over the session), 'password' "
        "(fills and sends the form; use it when session answers not_accepted or failed), 'login' (the same, and the "
        "authenticator code if the site asks for one). If the page asks for a code right after the password, the user's "
        "phone is asked for it within the same call: do not ask for it yourself or look for it in their messages. 'code' (authenticator code), 'phone_code' (a code the user "
        "types on their phone), 'step' (the page wants something else before it lets the user in: a choice, an answer, a "
        "yes in an app; the user is shown the page's words), 'passkey'. account: only when several are stored for the site and none is its default. "
        "fields: which boxes and buttons you mean; give it whenever you can tell from the page, except with session and passkey.\n\n"
        "If the answer is denied, off, refused, not_allowed or not_accepted, do not retry the same way: tell the user. "
        "second_step_needed: the site took the login and wants something more, so it is not signed in: tell the user what "
        "the page asks for. unconfirmed: look at the page to see whether it is signed in. "
        "filled means the login was sent and the page moved on: look at the page to see whether it is signed in."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "The sign-in page's address."},
            "fill": {"type": "string", "enum": list(KINDS), "default": "session"},
            "account": {"type": "string"},
            "reason": {"type": "string", "description": "One plain sentence for the user: what you need the login for."},
            "fields": {
                "type": "object",
                "description": "Each a CSS selector or the exact visible name of one thing on the page now: username, password, code, "
                "button (the one that sends them on). Of a row of one-digit boxes, the first. Where only the name is asked for, leave password out. "
                "With fill=step: boxes (a list of all boxes and dropdowns) or choices (a list of all ways to go on, or boxes to tick), and button where one sends that on. Never a value.",
                "properties": {
                    **{k: {"type": "string"} for k in ("username", "password", "code", "button")},
                    **{k: {"type": "array", "items": {"type": "string"}} for k in ("boxes", "choices")},
                },
                "additionalProperties": False,
            },
        },
        "required": ["url"],
    },
)
RESUME = types.Tool(
    name="resume_browser",
    description="Use the browser again after sign_in_here left it paused. The page it was filling is loaded afresh first.",
    input_schema={"type": "object", "properties": {}},
)

# Runs in the page. Is this still the document that was here during the fill,
# and does any password box in it (or in its frames on the same site) hold
# something? And does a text box, or a row of one-character boxes, hold what
# may be a code? Answers yes or no, never what.
_PROBE = """() => {
  const holds = (root) => [...root.querySelectorAll("*")].some((el) =>
    (el.localName === "input" && el.type === "password" && el.value !== "") ||
    (el.shadowRoot && holds(el.shadowRoot)) ||
    (el.localName === "iframe" && el.contentDocument && holds(el.contentDocument)));
  const boxes = (root) => [...root.querySelectorAll("*")].flatMap((el) =>
    el.localName === "input" && !["hidden", "submit", "button", "checkbox", "radio"].includes(el.type) ? [el.value.trim()]
      : el.shadowRoot ? boxes(el.shadowRoot) : el.localName === "iframe" && el.contentDocument ? boxes(el.contentDocument) : []);
  const typed = boxes(document);
  const code = typed.some((v) => /^(?=.*\\d)[A-Za-z0-9 -]{4,12}$/.test(v)) || typed.filter((v) => v.length === 1).length >= 4;
  return { code, marked: window[Symbol.for("agent-auth.guard")] === true, holds: holds(document), href: location.href };
}"""
_MARK = """() => { window[Symbol.for("agent-auth.guard")] = true; return true; }"""


class GuardError(Exception):
    """Something the guard had to be sure of and is not."""


def web_url(url: object) -> bool:
    """An ordinary web address. Not javascript: or data: (script), file:, chrome:, or an extension's own pages.

    Checked as text, with no control characters or spaces allowed anywhere: a
    browser drops those before it reads the scheme, and this must not disagree
    with it about what the scheme is.
    """
    return isinstance(url, str) and (url == "about:blank" or re.fullmatch(r"(?i)https?://[^\s\x00-\x20\x7f\\]+", url) is not None)


def origin_of(url: str) -> str:
    """The origin of an address, as agent-auth writes it everywhere; "" where there is none."""
    try:
        return engine.origin_of(url)
    except ValueError:
        return ""


def _text(message: str, error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=error)


class Guard:
    """The gate, and what happens around a fill. Knows nothing of processes: `call` reaches the server, `ask` the broker."""

    def __init__(self, call: Callable[..., Awaitable[types.CallToolResult]], ask: Callable[[str, dict], Awaitable[dict]]):
        self._call = call
        self._ask = ask
        self._shut = ""  # why the agent is cut off, in words for it; "" while the gate is open
        self._held: tuple[str, set[int]] | None = None  # the site and tabs still to be cleared, while shut between steps
        self._waits = Waits()
        self._asking: asyncio.Future | None = None  # the broker's answer, while it is awaited
        self._given_up = False  # the agent no longer waits for this sign-in
        self._busy = False  # a sign-in or a clear-up is running
        self._under_way: set[asyncio.Task] = set()  # the agent's calls, which a fill waits for
        self._own_work: set[asyncio.Task] = set()  # sign-ins and clear-ups; held here so that they are not dropped half way

    # -- the agent's calls

    async def use(self, name: str, arguments: dict, hold_s: float = HOLD_S) -> types.CallToolResult:
        if name == SIGN_IN.name:
            key = tuple(str(arguments.get(k) or "") for k in ("url", "fill", "account"))
            work = lambda: self._apart(self._sign_in(arguments), self._own_work)  # noqa: E731
            # An agent that gives up takes the request off the phone. The clear-up after it still runs to its end.
            return await self._waits.result(key, work, hold_s, stop=self._withdraw) or _text(still_waiting(name))
        if name == RESUME.name:
            return await self._apart(self._resume(), self._own_work)
        if name not in TOOLS:
            return _text(f"{name} is not available in this browser: it could be used to read a login.", error=True)
        if self._shut:
            return _text(self._shut, error=True)
        extra = set(arguments) - TOOLS[name]
        if extra:
            return _text(f"{name}: not available in this browser: {', '.join(sorted(extra))}", error=True)
        if arguments.get("url") is not None and not web_url(arguments["url"]):
            return _text("Only http and https addresses can be opened in this browser.", error=True)
        arguments = dict(arguments)
        if "timeout" in TOOLS[name] and isinstance(arguments.get("timeout"), (int, float)):
            # 0 would mean no limit.
            arguments["timeout"] = MAX_CALL_MS if arguments["timeout"] <= 0 else min(arguments["timeout"], MAX_CALL_MS)
        # No await between looking at the gate and joining the calls a fill waits for.
        return await self._apart(self._call(name, arguments, CALL_S), self._under_way)

    async def _apart(self, work, group: set) -> types.CallToolResult:
        """Run to the end even if the agent cancels its call: what it started in Chrome does not stop either."""
        task = asyncio.ensure_future(work)
        group.add(task)
        task.add_done_callback(group.discard)
        task.add_done_callback(lambda t: t.cancelled() or t.exception())
        try:
            return await asyncio.shield(task)
        except Exception as e:  # in words: an exception would reach the agent as an opaque failure
            said = str(e) if isinstance(e, GuardError) else type(e).__name__
            return _text(f"The browser did not answer: {said}. {self._shut}".strip(), error=True)

    # -- signing in

    def _withdraw(self) -> None:
        self._given_up, self._shut = True, WITHDRAWN
        if self._asking is not None:
            self._asking.cancel()  # drops the connection, at which the broker takes the request off the phone

    async def _sign_in(self, a: dict) -> types.CallToolResult:
        kind, url = a.get("fill") or "session", a.get("url")
        if kind not in KINDS:
            return _text(f"fill must be one of: {', '.join(KINDS)}", error=True)
        if not web_url(url) or not origin_of(url):
            return _text("url must be the sign-in page's http or https address.", error=True)
        if self._busy:
            return _text(WITHDRAWN if self._given_up else PAUSED, error=True)
        origin = origin_of(url)
        if self._held and (self._shut == STUCK or origin != self._held[0] or kind not in ("code", "phone_code", "step")):
            return _text(self._shut, error=True)
        self._busy, self._given_up = True, False
        carried, self._held = self._held, None
        self._shut = PAUSED
        tabs = set(carried[1]) if carried else set()
        try:
            return await self._sign_in_shut(kind, url, origin, a, tabs)
        except BaseException:
            # Whatever went wrong, it did not end with the tabs known to be clear.
            self._held, self._shut = self._held or (origin, tabs), STUCK
            raise
        finally:
            self._busy = self._given_up = False

    async def _sign_in_shut(self, kind: str, url: str, origin: str, a: dict, tabs: set[int]) -> types.CallToolResult:
        if self._under_way:
            _, late = await asyncio.wait(set(self._under_way), timeout=DRAIN_S)
            if late:
                if tabs:
                    self._held, self._shut = (origin, tabs), HELD
                else:
                    self._shut = ""
                return _text("failed: another call to this browser is still running. The phone was not asked. Try again.")
        secret = kind in PUTS_SECRET_IN_PAGE
        if secret:
            here = [p["id"] for p in await self._pages() if origin_of(p["url"]) == origin]
            if not here:
                await self._reopen(origin, tabs)
                return _text("wrong_tab: no tab in this browser is open on that site, so the phone was not asked. Open it first.")
            for page in here:
                # A tab that cannot be marked could not be told apart later.
                try:
                    marked = await self._run(page, _MARK) is True
                except GuardError:
                    marked = False
                if not marked:
                    await self._reopen(origin, tabs)
                    return _text("failed: a tab on that site is not answering; it may be showing a message box. The phone was not asked.")
                tabs.add(page)
        body = {"url": url, "account": a.get("account"), "reason": str(a.get("reason") or "")}
        path = "/browser/agent-session" if kind == "session" else "/browser/agent-fill"
        if kind != "session":
            body["fill"] = kind
            if a.get("fields"):
                body["fields"] = json.dumps(a["fields"], sort_keys=True)
        try:
            answer = await self._ask_unless_given_up(path, body)
            unsure = answer["status"] == "unavailable"
        except httpx.HTTPStatusError as e:
            answer, unsure = {"status": "failed", "detail": f"agent-auth refused the request ({e.response.status_code})."}, False
        except httpx.HTTPError:
            answer, unsure = {"status": "failed", "detail": "the agent-auth daemon did not answer."}, True
        said = f"{answer['status']}: {answer.get('detail', '')}".strip()
        if secret:
            if unsure:
                await asyncio.sleep(LINGER_S)
            if answer["status"] == "filled" and "now asks for a code" in said and await self._same_document(tabs):
                # Loading the page afresh would lose this step of the sign-in,
                # and the page may still hold the password. Neither: stay shut.
                self._held, self._shut = (origin, tabs), HELD
                return _text(
                    said + " The browser stays paused until then: call sign_in_here again with fill=code or "
                    "fill=phone_code, or resume_browser to give up."
                )
            # The code may have gone into a page that came after the one marked above.
            code_too = kind != "password" or unsure or "code" in said
            if await self._reopen(origin, tabs, code_too):
                said += " The page was loaded afresh afterwards, so take a new snapshot."
        self._shut = ""
        return _text(said)

    async def _ask_unless_given_up(self, path: str, body: dict) -> dict:
        if not self._given_up:
            self._asking = asyncio.ensure_future(self._ask(path, body))
            try:
                await asyncio.wait({self._asking})
                if not self._asking.cancelled():
                    return self._asking.result()
            finally:
                self._asking = None
        # "unavailable", because the extension may have been at work already: the page is given time and then cleared.
        return {"status": "unavailable", "detail": "the agent stopped waiting, so the request was taken back."}

    async def _resume(self) -> types.CallToolResult:
        if self._busy:
            return _text(WITHDRAWN if self._given_up else PAUSED, error=True)
        if not self._held:
            return _text("The browser is not paused.")
        self._busy = True
        try:
            await self._reopen(*self._held)
        except BaseException:
            self._shut = STUCK
            raise
        finally:
            self._busy = False
        return _text("The browser can be used again. Take a new snapshot.")

    # -- clearing up

    async def _same_document(self, tabs: set[int]) -> bool:
        for page in await self._pages():
            if page["id"] in tabs and ((await self._probe(page["id"])) or {}).get("marked", True):
                return True
        return False

    async def _reopen(self, origin: str, tabs: set[int], code_too: bool = True) -> bool:
        """Clear every tab the fill could have touched, then open the gate. True if a page was loaded afresh.

        `code_too`: a code may have been filled, so a page that shows what could be one is loaded afresh as well.
        """
        fresh = False
        for page in await self._pages():
            if page["id"] not in tabs and origin_of(page["url"]) != origin:
                continue
            seen = await self._probe(page["id"])
            if seen is not None and not seen["marked"] and not seen["holds"] and not (code_too and seen["code"]):
                continue  # the site has moved on to another document, and nothing typed is in it
            fresh = True
            await self._renew(page["id"], seen["href"] if seen else "")
        self._held, self._shut = None, ""
        return fresh

    async def _renew(self, page: int, href: str) -> None:
        # By way of an empty page. A reload would send a posted form again, and
        # an address that differs only after the # would not load at all.
        if web_url(href):
            try:
                for url in ("about:blank", href):
                    await self._own("navigate_page", {"pageId": page, "type": "url", "url": url, "timeout": 15_000})
                seen = await self._probe(page)
                if seen is not None and not seen["marked"] and not seen["holds"]:
                    return
            except GuardError:
                pass
        # The last tab cannot be closed, so there is one more first.
        await self._own("new_page", {"url": "about:blank"})
        await self._own("close_page", {"pageId": page})
        if any(p["id"] == page for p in await self._pages()):
            raise GuardError("a page that held a login could not be closed")

    # -- the guard's own calls

    async def _own(self, name: str, arguments: dict) -> types.CallToolResult:
        try:
            r = await self._call(name, arguments, OWN_CALL_S)
        except Exception as e:  # whatever the server or the connection did, the answer is not known
            raise GuardError(f"{name} failed") from e
        if r.is_error:
            raise GuardError(f"{name} failed")
        return r

    async def _pages(self) -> list[dict]:
        r = await self._own("list_pages", {})
        pages = (r.structured_content or {}).get("pages")
        if not isinstance(pages, list) or not all(isinstance(p.get("id"), int) and isinstance(p.get("url"), str) for p in pages):
            raise GuardError("the list of tabs could not be read")
        return pages

    async def _run(self, page: int, script: str):
        r = await self._own("evaluate_script", {"pageId": page, "function": script, "waitForStableDom": False, "dialogAction": "dismiss"})
        found = re.search(r"```json\s*(.*?)\s*```", "\n".join(getattr(c, "text", "") for c in r.content), re.S)
        try:
            return json.loads(found[1]) if found else None
        except ValueError:
            return None

    async def _probe(self, page: int) -> dict | None:
        """None when the page cannot be asked. A page between two documents gets a second chance."""
        for wait in (0.5, 0):
            try:
                seen = await self._run(page, _PROBE)
                if isinstance(seen, dict) and {"marked", "holds", "code", "href"} <= set(seen):
                    return seen
            except GuardError:
                pass
            try:
                await self._own("handle_dialog", {"pageId": page, "action": "dismiss"})  # a message box stops the page
            except GuardError:
                pass  # there was none
            await asyncio.sleep(wait)
        return None


# -- the processes -----------------------------------------------------------------


def prepare_profile(profile: Path) -> None:
    """The folder Chrome keeps this browser in: let the extension find agent-auth, and stop Chrome keeping passwords.

    Chrome's own password manager would save what is filled, and put it into
    the page again later with nobody asking the phone.
    """
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    launcher = native_host.write_launcher(ensure_home() / "chrome-native-host")
    ids = [origin.split("/")[2] for origin in sorted(native_host.allowed_origins())]
    native_host.write_manifest(profile / "NativeMessagingHosts", ids, launcher)
    path = profile / "Default" / "Preferences"
    try:
        prefs = json.loads(path.read_text())
    except (OSError, ValueError):
        prefs = {}
    prefs["credentials_enable_service"] = False
    prefs["credentials_enable_autosignin"] = False
    prefs.setdefault("profile", {})["password_manager_enabled"] = False
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps(prefs))


def server_command(
    profile: Path, scratch: Path, *, chrome: str | None = None, server: list[str] | None = None,
    allow: list[str] | None = None, headless: bool = False, chrome_args: list[str] | None = None,
) -> list[str]:
    """How the server is started. The guard decides this, not the agent's configuration: a debugging port would undo it."""
    for arg in chrome_args or []:
        if "remote-debugging" in arg or "user-data-dir" in arg:
            raise ValueError(f"{arg} would let the agent reach this Chrome without the guard")
    return [
        *(server or ["npx", "-y", SERVER_PACKAGE]),
        f"--userDataDir={profile}",
        *([f"--executablePath={chrome}"] if chrome else ["--channel=stable"]),
        *(["--headless"] if headless else []),
        *(f"--allowedUrlPattern={site.rstrip('/')}/*" for site in allow or []),
        # Script stays on in the server for the guard's own look at a page. The agent has no tool that reaches it.
        "--experimentalStructuredContent",
        "--fileNavigations=false",
        f"--filesystemRoot={scratch}",
        "--redactNetworkHeaders",
        "--no-usage-statistics",
        "--performanceCrux=false",
        # Or the agent-auth extension is not loaded.
        "--ignoreDefaultChromeArg=--disable-extensions",
        # Or this profile's cookies are not protected by the Mac's keychain.
        "--ignoreDefaultChromeArg=--use-mock-keychain",
        "--ignoreDefaultChromeArg=--password-store=basic",
        # Or "Back" could bring a page back as it was, with what was typed.
        "--chromeArg=--disable-back-forward-cache",
        *(f"--chromeArg={arg}" for arg in chrome_args or []),
    ]


async def _serve(command: list[str], guard_id: str) -> None:
    from agent_auth import auth_headers
    from agent_auth.ensure import AsyncDaemonClient

    env = {**os.environ, native_host.GUARD_ENV: guard_id}
    http = AsyncDaemonClient(auth_headers, timeout=LONGEST_S)
    async with (
        stdio_client(StdioServerParameters(command=command[0], args=command[1:], env=env)) as (read, write),
        ClientSession(read, write) as chrome,
    ):
        await chrome.initialize()

        async def call(name: str, arguments: dict, timeout: float) -> types.CallToolResult:
            return await chrome.call_tool(name, arguments, read_timeout_seconds=timeout)

        async def ask(path: str, body: dict) -> dict:
            r = await http.post(path, json={**body, "guard": guard_id})
            r.raise_for_status()
            return r.json()

        guard = Guard(call, ask)

        async def list_tools(_ctx, _params) -> types.ListToolsResult:
            return types.ListToolsResult(tools=[*map(narrowed, filter(lambda t: t.name in TOOLS, (await chrome.list_tools()).tools)), SIGN_IN, RESUME])

        async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
            result = await guard.use(params.name, params.arguments or {}, hold_for(client_name(ctx.session)))
            return types.CallToolResult(content=result.content, is_error=result.is_error)

        server = Server("agent-auth-chrome", on_list_tools=list_tools, on_call_tool=call_tool)
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())


def narrowed(tool: types.Tool) -> types.Tool:
    """The server's own description of a tool, without the parameters the agent may not use."""
    schema = dict(tool.input_schema)
    schema["properties"] = {k: v for k, v in (schema.get("properties") or {}).items() if k in TOOLS[tool.name]}
    return types.Tool(name=tool.name, description=tool.description, input_schema=schema)


def run(profile: Path, **options) -> None:
    from agent_auth.ensure import ensure_daemon

    with tempfile.TemporaryDirectory(prefix="agent-auth-guard-") as scratch:
        command = server_command(profile, Path(scratch), **options)
        ensure_daemon()
        prepare_profile(profile)
        asyncio.run(_serve(command, secrets.token_urlsafe(24)))

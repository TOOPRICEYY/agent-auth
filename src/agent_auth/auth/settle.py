"""Waiting for a page by what it is doing, instead of by the clock.

A login is a string of "do something, then see what the site made of it". A
fixed pause in between is wrong both ways: it wastes a second on a quick site,
and on a slow one it ends too soon, so the old page is read as the site's
answer. What tells the two apart is whether the page is still waiting for the
network, so that is what this module watches.

Only requests that can change what the page asks for are counted: documents,
scripts, styles and the page's own calls. Pictures, fonts and media are not,
nor is a call the page makes over and over (a heartbeat).
A call open for longer than BACKGROUND_S is taken for a long poll that a page
keeps open for ever, and stops counting; a page load never does.
"""

from __future__ import annotations

import asyncio
import time
import weakref
from typing import Any

from playwright.async_api import Error as PlaywrightError

from agent_auth.auth.send import send

BACKGROUND_S = 5.0
_COUNTED = {"document", "script", "stylesheet", "xhr", "fetch"}
OURS_S = 2.0  # a call started this soon after something was sent is the page's answer to it, and is waited for longer
REPEATED = 3  # the same call more often than this is a heartbeat
_POLL_S = 0.05

# After a submit: how long a page that shows no reaction at all is given, and
# how long one that is visibly waiting for its server is.
NO_REACTION_S = 1.5
SLOW_SITE_S = 20.0


class PageWatch:
    """What one page is waiting for, kept up to date by the browser's own events."""

    def __init__(self, page: Any):
        # Weakly: the page holds these handlers, and must not be kept alive by them.
        self._page = weakref.ref(page)
        self._open: dict[Any, tuple[float, bool]] = {}
        self.changed_at = time.monotonic()
        self.requests = 0  # counted requests ever started
        self.sent_at: float | None = None  # when something was last sent on this document
        self.loads = 0  # documents that arrived in the main frame
        self.loading = False
        self.told_later = False  # this document can hear more by a way that counting its answers does not show: a socket, an event stream, one address called twice
        self._called: set[str] = set()
        page.on("websocket", self._socket)
        self._times: dict[tuple[str, str, int], int] = {}  # how often this document has made each call
        page.on("request", self._started)
        page.on("requestfinished", self._ended)
        page.on("requestfailed", self._ended)
        page.on("framenavigated", self._navigated)

    def _is_load(self, request: Any) -> bool:
        try:
            page = self._page()
            return page is not None and request.is_navigation_request() and request.frame == page.main_frame
        except Exception:  # the frame does not exist yet, or no longer: a load in either case
            return True

    def _socket(self, _: Any) -> None:
        self.told_later = True

    def _started(self, request: Any) -> None:
        if request.resource_type == "eventsource":
            self.told_later = True
        if request.resource_type not in _COUNTED:
            return
        load = request.resource_type == "document" and self._is_load(request)
        if load:
            self.told_later = False
            self._called.clear()
        elif request.resource_type in ("xhr", "fetch"):
            address = request.url.split("?")[0]
            self.told_later = self.told_later or address in self._called
            self._called.add(address)
        if not load:
            what = (request.method, request.url.split("?")[0], hash(request.post_data_buffer or b""))  # one address may serve every call, as with GraphQL
            self._times[what] = self._times.get(what, 0) + 1
            if self._times[what] > REPEATED:
                return
        self.loading = self.loading or load
        self._open[request] = (time.monotonic(), load)
        self.requests += 1
        self.changed_at = time.monotonic()

    def _ended(self, request: Any) -> None:
        if self._open.pop(request, None) is not None:
            self.changed_at = time.monotonic()
            if not any(load for _, load in self._open.values()):
                self.loading = False  # it came to nothing: no answer, or a download

    def _navigated(self, frame: Any) -> None:
        page = self._page()
        if page is None or frame != page.main_frame:
            return
        if self.loading:
            # A new document, as opposed to a page changing its own address.
            # Whatever the old one was waiting for is of no interest now.
            self.loading = False
            self.loads += 1
            self._times.clear()
            self.sent_at = None
            self._open = {r: v for r, v in self._open.items() if v[1]}
        self.changed_at = time.monotonic()

    def busy(self) -> bool:
        now = time.monotonic()
        return any(load or now - at < (SLOW_SITE_S if self._ours(at) else BACKGROUND_S) for at, load in self._open.values())

    def asking(self) -> bool:
        """Is any call still open, a long one too? On a page that shows nothing yet, that is what it waits for."""
        return bool(self._open)

    def _ours(self, at: float) -> bool:
        return self.sent_at is not None and -0.1 <= at - self.sent_at < OURS_S

    def sent(self) -> None:
        """Something is about to be sent: what the page calls next is new, however often it called there before."""
        self.sent_at = time.monotonic()
        self._times.clear()

    def quiet_for(self) -> float:
        """Seconds since the page last started, finished or loaded anything; 0 while it is waiting."""
        return 0.0 if self.busy() else time.monotonic() - self.changed_at


_watches: "weakref.WeakKeyDictionary[Any, PageWatch]" = weakref.WeakKeyDictionary()


def watch(page: Any) -> PageWatch:
    """The page's watch. Made on first use: call it before navigating to see that navigation's requests."""
    found = _watches.get(page)
    if found is None:
        found = _watches[page] = PageWatch(page)
    return found


def check_open(page: Any) -> None:
    """Raise if the page is closed. Reading a closed page looks just like reading one that is navigating."""
    if page.is_closed():
        raise PlaywrightError("the page was closed")


async def quiet(page: Any, *, for_s: float = 0.2, within_s: float = 2.5) -> bool:
    """Wait until the page has loaded its code, run it, and stopped asking the network for more.

    False if it was still at it after `within_s`; the caller looks anyway, as
    a page that never rests has to be read some time.
    """
    w = watch(page)
    deadline = time.monotonic() + within_s
    while time.monotonic() < deadline:
        check_open(page)
        if w.quiet_for() >= for_s and await _idle(page):
            if w.quiet_for() >= for_s:  # running its code did not start anything new
                return True
        await asyncio.sleep(_POLL_S)
    return False


# Resolves once the document is parsed and the page's own code leaves the main
# thread a free moment, which is when a script-drawn form is drawn and wired up.
_IDLE = """() => new Promise((done) => {
  if (document.readyState === 'loading') return done(false);
  // A page that has nothing to draw gets its idle callback late, often only when the time is up. A background
  // task runs as soon as nothing else is waiting, drawn or not.
  if (window.scheduler?.postTask) scheduler.postTask(() => done(true), {priority: 'background'}).catch(() => done(true));
  if (!window.requestIdleCallback) return setTimeout(() => done(true), 50);
  requestIdleCallback(() => done(true), {timeout: 500});
})"""


async def _idle(page: Any) -> bool:
    try:
        return bool(await asyncio.wait_for(page.evaluate(_IDLE), 2.0))
    except Exception:  # mid-navigation, or a page too busy to answer: not idle
        return False


_SHOWN = "() => [location.href, document.body ? document.body.innerText.length : 0]"


async def drawn(page: Any, *, within_s: float = 8.0) -> None:
    """Wait until a page has something to read and has stopped adding to it, for `browse`."""
    w = watch(page)
    deadline = time.monotonic() + within_s
    last, same = None, 0
    while time.monotonic() < deadline:
        check_open(page)
        try:
            shown = await page.evaluate(_SHOWN)
        except PlaywrightError:  # mid-navigation
            shown = None
        still = shown is not None and shown == last and shown[1] > 0 and not w.busy()
        same = same + 1 if still else 0
        if same >= 4:
            return
        last = shown
        await asyncio.sleep(0.2)


async def _shows(page: Any, selector: str) -> bool:
    try:
        return await page.locator(selector).count() > 0
    except Exception:  # mid-navigation: there is no page to look at
        return True


async def type_in(box: Any, value: str) -> None:
    """Fill a box and make sure it stuck.

    A page drawn by script can show its form before the script has taken it
    over, and taking over empties the boxes. Submitting then sends nothing, or
    half. `value` may be a secret: it is compared here and goes nowhere else.
    """
    for _ in range(3):
        await box.fill(value)
        await asyncio.sleep(_POLL_S)
        if await box.input_value() == value:
            return
        await asyncio.sleep(0.2)


def mark(page: Any) -> tuple[int, int]:
    """Where the page is now, to tell `reaction` what counts as new."""
    w = watch(page)
    w.sent()
    return w.requests, w.loads


async def submit(page: Any, box: Any, selector: str) -> bool:
    """Send on the step `box` belongs to (auth/send.py) and wait for the site's reaction to it. False if there was none."""
    before = mark(page)
    await send(page, box)
    return await reaction(page, selector, before)


async def reaction(page: Any, selector: str, before: tuple[int, int]) -> bool:
    """Wait for what the site makes of something just sent. False if it did nothing at all.

    Done when the box is gone or a new document has arrived; when the page has
    not reacted at all for NO_REACTION_S; or at SLOW_SITE_S. A page waiting
    for its server is waited for with it. What the page then asks for is the
    caller's to look at.
    """
    w = watch(page)
    requests, loads = before
    started = time.monotonic()
    while (elapsed := time.monotonic() - started) < SLOW_SITE_S:
        check_open(page)
        if w.loads > loads and not w.busy():
            return True
        if not w.loading and not await _shows(page, selector):
            return True
        if not w.busy() and w.quiet_for() >= NO_REACTION_S and elapsed >= NO_REACTION_S:
            return w.requests > requests
        await asyncio.sleep(_POLL_S)
    return True


async def gone(page: Any, selector: str, within_s: float) -> bool:
    """True once nothing matches `selector`; False if something still does after `within_s`."""
    deadline = time.monotonic() + within_s
    while await _shows(page, selector):
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(_POLL_S * 2)
    return True

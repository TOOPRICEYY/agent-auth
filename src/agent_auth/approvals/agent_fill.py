"""The agent asking for a fill in your own Chrome.

Until now a fill started with a person clicking the extension. Here the agent
starts one: "fill the login on the page I am on". What keeps that from being a
way to pour secrets wherever the agent likes:

  * The agent names a site and nothing else. It does not choose a tab or a
    frame. The extension fills only a tab whose address, by Chrome's own record,
    is the site named (in front or not); with no such tab nothing happens.
  * Every one is approved on the phone, which says the agent asked and shows
    the agent's reason as the agent's (unverified) words.
  * One at a time, quiet for a minute after a Deny, and the owner can end it
    for a site from the phone ("never for this site"), which is remembered
    here until they allow it again.

What it does not keep: the agent drives that browser and can read the page.
A password filled at its request can be read by it before the form is sent.
Each form is submitted at once to make that window small; it cannot be closed.

This file holds the waiting request (a "wish") between the agent's call and
the extension collecting it. It never holds a secret.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from agent_auth.audit.log import AuditLog
from agent_auth.files import write_private

WISH_TTL_S = 200  # the phone's two minutes, the steps of the sign-in, and a look at how it went
COLLECT_S = 30  # an extension that is listening collects within its poll; longer means nobody is
# The extension asks again as soon as one poll ends, and Chrome wakes it every
# minute should it have stopped. Nothing heard for longer than that means it is
# not there, and a short wait is enough.
SILENT_S = 90
COLLECT_SILENT_S = 3
DENY_COOLDOWN_S = 60
PASS_ON_S = 3  # how long another linked Chrome, heard from lately, gets to take what the first could not
CHROME_CLOSED = (
    "Chrome, or the agent-auth extension in it, closed before this finished. A request still on the phone was taken "
    "down, and nothing more will come of it. Once Chrome is open again, look at the page, then ask again if needed."
)


@dataclass
class Wish:
    id: str
    origin: str
    url: str
    account: str
    methods: list[str]
    reason: str
    expires_at: float
    kind: str = "fill"  # "fill": put the secret in the page. "session": hand over a signed-in session instead.
    browser: str = ""  # which Chrome may carry it out: "" for the person's own, else a guarded one's id (chrome_guard.py)
    button: str = ""  # passkey: the site's own wording for its passkey button (policy passkey_button), if set
    collected: bool = False
    claimed: bool = False
    gone: asyncio.Event = field(default_factory=asyncio.Event)  # the browser that took it on is no longer there
    offered: set[tuple[str, str]] = field(default_factory=set)  # the listeners that have had it
    declined: list[tuple[str, str]] = field(default_factory=list)  # what those said who could do nothing with it
    outcome: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())

    def public(self) -> dict:
        out = {"id": self.id, "origin": self.origin, "url": self.url, "account": self.account, "methods": self.methods}
        if self.kind == "fill":
            return out
        return {**out, "kind": self.kind, **({"button": self.button} if self.button else {})}


class AgentFillRefused(Exception):
    pass


class AgentFills:
    def __init__(self, blocked_path: Path, audit: AuditLog, clock: Callable[[], float] = time.time):
        self._path = blocked_path
        self._audit = audit
        self._clock = clock
        self._wish: Wish | None = None
        self._arrived = asyncio.Event()
        self._cooldown: dict[str, float] = {}
        # When the extension was last heard from. Counted from the start, so
        # that a broker just restarted gives it time to come back.
        self._started_at = clock()
        self._heard_at: dict[str, float] = {}  # per browser
        self._polls: dict[str, int] = {}  # per browser: how many are waiting for a wish right now
        # Every linked Chrome that listens, by the browser it is and an id its native host makes up, and when it last did.
        self._listeners: dict[tuple[str, str], float] = {}

    # -- sites the owner closed from the phone

    def _blocked(self) -> list[str]:
        try:
            return list(json.loads(self._path.read_text()))
        except (OSError, ValueError):
            return []

    def blocked(self, origin: str) -> bool:
        return origin in self._blocked()

    def block(self, origin: str) -> None:
        sites = sorted({*self._blocked(), origin})
        write_private(self._path, json.dumps(sites, indent=2))
        self._audit.append("agent_fill.blocked", origin=origin)

    def unblock(self, origin: str) -> bool:
        sites = self._blocked()
        if origin not in sites:
            return False
        write_private(self._path, json.dumps([s for s in sites if s != origin], indent=2))
        self._audit.append("agent_fill.unblocked", origin=origin)
        return True

    def blocked_sites(self) -> list[str]:
        return self._blocked()

    # -- the agent's side

    async def ask(
        self, *, origin: str, url: str, account: str, methods: list[str], reason: str, kind: str = "fill",
        ttl_s: float = WISH_TTL_S, button: str = "", browser: str = "",
    ) -> dict:
        """Leave a wish for the extension and wait for how it ended. Never returns a secret."""
        now = self._clock()
        if self.blocked(origin):
            raise AgentFillRefused(
                f"the owner has said the agent may not ask for fills on {origin}. Do not ask again; tell them."
            )
        if now < self._cooldown.get(origin, 0):
            raise AgentFillRefused("a fill here was denied a moment ago. Do not retry; tell the user.")
        if self._wish is not None and not self._wish.outcome.done():
            raise AgentFillRefused("another fill is already waiting; one at a time")
        wish = Wish(secrets.token_urlsafe(12), origin, url, account, methods, reason[:200], now + ttl_s, kind, browser, button[:80])
        self._wish = wish
        self._arrived.set()
        self._audit.append("agent_fill.asked", wish=wish.id, origin=origin, account=account, methods=methods, kind=kind)
        try:
            try:
                # Nobody collecting it soon means no extension is connected;
                # say so now instead of after two minutes.
                waited = 0.0
                heard_at = self._heard_at.get(browser, self._started_at)
                silent = not self._polls.get(browser) and self._clock() - heard_at > SILENT_S
                while not (wish.collected or wish.declined) and waited < (COLLECT_SILENT_S if silent else COLLECT_S):
                    await asyncio.sleep(0.2)
                    waited += 0.2
                    if wish.outcome.done():
                        break
                if not (wish.collected or wish.declined) and not wish.outcome.done():
                    return self._end(wish, "unavailable", "the agent-auth extension in Chrome is not connected. "
                                     "The user must have it installed, linked to their phone, and Chrome open.")
                return self._end(wish, **await asyncio.wait_for(asyncio.shield(wish.outcome), ttl_s))
            except asyncio.TimeoutError:
                return self._end(wish, "unavailable", "nothing came back from the browser in time")
        finally:
            if not wish.outcome.done():
                wish.outcome.cancel()
            if self._wish is wish:
                self._wish = None

    def _end(self, wish: Wish, status: str, detail: str) -> dict:
        if status == "denied":
            self._cooldown[wish.origin] = self._clock() + DENY_COOLDOWN_S
        self._audit.append("agent_fill.ended", wish=wish.id, origin=wish.origin, status=status)
        return {"status": status, "detail": detail}

    # -- the extension's side

    async def next(self, wait_s: float, listener: str = "", browser: str = "") -> Wish | None:
        """The wish to act on, if one for this browser arrives within `wait_s`. Each is handed to a listener once.

        A request made outside a guard never reaches the guarded Chrome, where the
        agent could watch it being carried out, and the other way round.
        """
        me = (browser, listener)
        self._polls[browser] = self._polls.get(browser, 0) + 1
        self._listeners[me] = self._clock()
        try:
            return await self._next(wait_s, me)
        except asyncio.CancelledError:
            self._listeners.pop(me, None)  # that Chrome has closed
            raise
        finally:
            self._polls[browser] -= 1
            self._heard_at[browser] = self._clock()
            if me in self._listeners:
                self._listeners[me] = self._heard_at[browser]

    async def _next(self, wait_s: float, me: tuple[str, str]) -> Wish | None:
        deadline = self._clock() + wait_s
        while True:
            wish = self._wish
            if (
                wish
                and wish.browser == me[0]
                and not wish.collected
                and me not in wish.offered
                and not wish.outcome.done()
                and self._clock() < wish.expires_at
            ):
                wish.collected = True
                wish.offered.add(me)
                return wish
            remaining = deadline - self._clock()
            if remaining <= 0:
                return None
            self._arrived.clear()
            try:
                await asyncio.wait_for(self._arrived.wait(), remaining)
            except asyncio.TimeoutError:
                return None

    def claim(self, wish_id: str, origin: str, account: str, methods: list[str]) -> Wish:
        """The fill the extension is now asking for must be the one the agent wished: same site, account, kinds."""
        wish = self._wish
        if (
            wish is None
            or wish.id != wish_id
            or wish.claimed
            or wish.outcome.done()
            or self._clock() >= wish.expires_at
            or wish.kind != "fill"
            or (wish.origin, wish.account, sorted(wish.methods)) != (origin, account, sorted(methods))
        ):
            raise AgentFillRefused("no such request from the agent is waiting")
        wish.claimed = True
        return wish

    def claim_kind(self, wish_id: str, origin: str, kind: str) -> Wish:
        """For a hand-over or a passkey: the extension names the wish and the site its tab is on; the rest is the wish's."""
        wish = self._wish
        if (
            wish is None
            or wish.id != wish_id
            or wish.claimed
            or wish.outcome.done()
            or self._clock() >= wish.expires_at
            or wish.kind != kind
            or wish.origin != origin
        ):
            raise AgentFillRefused("no such request from the agent is waiting")
        wish.claimed = True
        return wish

    def claim_session(self, wish_id: str, origin: str) -> Wish:
        return self.claim_kind(wish_id, origin, "session")

    def waiting(self, wish_id: str) -> Wish | None:
        return self._wish if self._wish is not None and self._wish.id == wish_id else None

    def put_back(self, wish: Wish) -> None:
        """It was handed to a poll nobody was listening to any more: the next one may have it."""
        wish.collected = False
        self._arrived.set()

    def decline(self, wish_id: str, status: str, detail: str) -> bool:
        """A Chrome with no tab on that site, or no leave to touch it, can do nothing with the wish.

        With several Chromes linked another may well be the one meant, so each
        gets to look before the agent is told. Never after one has claimed it:
        by then the phone has been asked.
        """
        wish = self._wish
        if wish is None or wish.id != wish_id or wish.claimed or wish.outcome.done():
            return False
        wish.declined.append((status, detail))
        lately = self._clock() - SILENT_S
        self._listeners = {who: at for who, at in self._listeners.items() if at >= lately}
        if {me for me in self._listeners if me[0] == wish.browser} <= wish.offered:
            return self._all_declined(wish)
        wish.collected = False
        self._arrived.set()
        asyncio.get_running_loop().call_later(PASS_ON_S, lambda: None if wish.collected else self._all_declined(wish))
        return True

    def _all_declined(self, wish: Wish) -> bool:
        # A Chrome that may touch the site and only lacks the tab is the easier one to help along.
        status = "wrong_tab" if any(s == "wrong_tab" for s, _ in wish.declined) else wish.declined[-1][0]
        said = list(dict.fromkeys(d for _, d in wish.declined))
        detail = said[0] if len(said) == 1 else "Several Chromes are linked. " + " ".join(f"One says: {d}" for d in said)
        return self.finish(wish.id, status, detail)

    def lost(self, wish_id: str) -> bool:
        """The browser acting on this wish has closed. Ends it now, and whatever is under way for it."""
        wish = self._wish
        if wish is None or wish.id != wish_id:
            return False
        wish.gone.set()
        return self.finish(wish_id, "unavailable", CHROME_CLOSED)

    def finish(self, wish_id: str, status: str, detail: str) -> bool:
        wish = self._wish
        if wish is None or wish.id != wish_id or wish.outcome.done():
            return False
        wish.outcome.set_result({"status": status[:20], "detail": detail[:600]})
        return True

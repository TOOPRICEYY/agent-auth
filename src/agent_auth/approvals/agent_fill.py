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
import contextlib
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from agent_auth.approvals.accounts import AccountSwitched
from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.audit.log import AuditLog
from agent_auth.files import write_private
from agent_auth.policy.budget import ANSWER_WITHIN_S

WISH_ROOM_S = 100  # on top of the time to answer: finding the tab, the steps of the sign-in, and a look at how it went
COLLECT_S = 30  # an extension that is listening collects within its poll; longer means nobody is
# The extension asks again as soon as one poll ends, and Chrome wakes it every
# minute should it have stopped. Nothing heard for longer than that means it is
# not there, and a short wait is enough.
SILENT_S = 90
COLLECT_SILENT_S = 3
DENY_COOLDOWN_S = 60
REMEMBER_S = 7 * 86400  # a Chrome not heard from for a week is no longer one the agent might mean
MAX_BROWSERS = 20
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
    button: str = ""  # passkey: the site's own wording for its passkey button (policy passkey_button), if set
    collected: bool = False
    claimed: bool = False
    gone: asyncio.Event = field(default_factory=asyncio.Event)  # the browser that took it on is no longer there
    browser: str = ""  # the one Chrome it is for, by name; "" only while no Chrome has said its name
    login_origin: str = ""  # where the login is stored, when that is not `origin`
    sent_out: bool = False  # the agent says the site sent the code out, so it is not the authenticator's
    switched_to: str = ""  # the account the owner chose instead, on the phone
    follows: bool = False  # this is its second question: the code, after the password was approved
    step: bool = False  # the agent says that the page asks for something, whatever it is: the extension reads what
    on_its_way: bool = False  # the owner chose, on the phone, a way that has the site send a code
    to_text: bool = False  # the owner chose a texted code; the extension is choosing that on the page
    offer: dict | None = None  # the site's button for that and the words beside it, which the owner sees before it is pressed
    offers: int = 0  # how many of those the owner was shown in this request
    again: int = 0  # how often the page asked once more after it was given a code
    repeats: bool = False  # this question does: the last answer was turned down, or the page changed as it was given
    asks: int = 0  # how many steps in the page's own words the owner was shown in this request
    moves: int = 0  # how often the page went on by itself while the phone was asked
    ask: dict | None = None  # the one this question is about
    answered: bool = False  # that one was answered, or the page went on without: what it shows next may be asked about
    moved: asyncio.Event = field(default_factory=asyncio.Event)  # the page went on by itself: the question comes off the phone
    fields: dict | None = None  # what the agent pointed out on the page (approvals/fill.py, agents_fields)
    texted: bool = False  # it has: this question is for the texted code
    privately: bool = False  # it goes on in a window of the extension's own, which the agent cannot look into
    after_notice: list[str] | None = None  # set while the site's notice before its form is the question: what to ask for then
    form_at: str = ""  # the page with the form in the owner's tab, where another one was opened to get to it
    may_go_private: bool = False  # agent-auth's own browser was turned away, or its session may be
    for_sure: bool = False  # it answered that it does not want it, or did not take the session; not merely out of reach
    named: bool = False  # the agent said which Chrome; otherwise it is for the only one known when it was asked
    guard: str = ""  # set: only for the Chrome that this guard started (chrome_guard.py); "": never for a guarded one
    asked_on: str = ""  # "page": asked with a button on agent-auth's own page (ask_page.py), not through a tool
    taken_by: str = ""  # the name of the Chrome that took it
    outcome: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())

    @property
    def in_open_tab(self) -> bool:
        """Asked on agent-auth's page for a tab as it is. Nothing may be typed there: whoever asked can read it, and no guard is watching."""
        return bool(self.asked_on) and self.kind == "fill" and not self.privately

    def public(self) -> dict:
        out = {"id": self.id, "origin": self.origin, "url": self.url, "account": self.account, "methods": self.methods}
        if self.kind == "fill":
            return {**out, **({"step": True} if self.step else {}), **({"fields": self.fields} if self.fields else {})}
        from agent_auth.policy.same_site import registrable

        site = registrable(urlsplit(self.origin).hostname or "") if self.kind == "session" and not self.login_origin and not self.guard else None
        return {**out, "kind": self.kind, **({"button": self.button} if self.button else {}), **({"fields": self.fields} if self.fields else {}), **({"site": site} if site else {})}


MOST_OFFERS = 3
MOST_TRIES = 2
MOST_ASKS = 8
MOST_MOVES = 3  # how often a page may take its question back by itself; each time the phone may ring again. After that it is only taken off the phone
MOST_WORDS = 1200  # of an answer to the agent


class AgentFillRefused(Exception):
    status = "refused"


class WhichBrowser(AgentFillRefused):
    """Several Chromes could be meant. Not guessed at: the wrong one would be signed in."""

    status = "needs_choice"


def mark(name: str) -> str:
    """The end of a Chrome's name, taken from its key by the extension. It stays when the owner renames it."""
    return name.rsplit(" ", 1)[-1]


def key_mark(enc_public_key: str) -> str:
    return b64u_encode(b64u_decode(enc_public_key)[1:4])


class AgentFills:
    def __init__(self, blocked_path: Path, audit: AuditLog, clock: Callable[[], float] = time.time,
                 answer_within_s: Callable[[], int] = lambda: ANSWER_WITHIN_S):
        self._answer_within_s = answer_within_s
        self._path = blocked_path
        self._audit = audit
        self._clock = clock
        self._wish: Wish | None = None
        self._arrived = asyncio.Event()
        self._cooldown: dict[str, float] = {}
        self.denied_at: tuple[str, ...] = ()  # the addresses that the owner's last no was about
        # When the extension was last heard from. Counted from the start, so
        # that a broker just restarted gives it time to come back.
        self._heard_at = clock()
        self._took = ""  # the listener that has the wish
        self._polls = 0  # how many are waiting for a wish right now
        # Who is listening now: an id its native host makes up, to its name and when it was last heard.
        self._listeners: dict[str, tuple[str, float]] = {}
        # Chromes that a guard started, by the guard's id: name and when last heard. Kept apart from all the
        # others, so that no request made outside the guard can be for one, by name or by default.
        self._guarded: dict[str, tuple[str, float]] = {}
        # Every Chrome heard from lately, listening or not: its mark to its name and when. Kept in a file, since
        # which Chrome is meant must not depend on which one happens to be open after a restart.
        self._known_path = blocked_path.with_name("agent-browsers.json")
        # Which version of the extension each Chrome runs, as it last said: its mark to name, version, Developer mode and when.
        self._versions: dict[str, tuple[str, str, str, float]] = {}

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

    # -- which version of the extension runs where. For showing only: it is the extension's own word.

    def heard_version(self, name: str, version: str, developer: str = "") -> None:
        name, version = ("".join(c for c in s if c.isprintable())[:60] for s in (name, version))
        if name:
            self._versions[mark(name)] = (name, version, developer if developer in ("on", "off") else "", self._clock())
            self._versions = dict(sorted(self._versions.items(), key=lambda kv: -kv[1][3])[:MAX_BROWSERS])

    def extension_versions(self) -> list[tuple[str, str, str]]:
        since = self._clock() - SILENT_S
        return sorted((name, version, developer) for name, version, developer, at in self._versions.values() if at >= since)

    # -- which Chrome

    def _known(self) -> dict[str, tuple[str, float]]:
        try:
            found = json.loads(self._known_path.read_text())
            since = self._clock() - REMEMBER_S
            return {str(m): (str(name), float(at)) for m, (name, at) in found.items() if float(at) >= since}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}

    def _remember(self, name: str) -> None:
        known, now = self._known(), self._clock()
        old = known.get(mark(name))
        if old and old[0] == name and now - old[1] < 3600:
            return
        known[mark(name)] = (name, now)
        latest = sorted(known.items(), key=lambda kv: -kv[1][1])[:MAX_BROWSERS]
        write_private(self._known_path, json.dumps(dict(latest), indent=2))

    def _drop(self, chrome: str) -> None:
        known = self._known()
        if known.pop(chrome, None):
            write_private(self._known_path, json.dumps(known, indent=2))

    def _called(self, asked: str) -> list[str]:
        """The known Chromes that `asked` can mean: the one of that name, or else those whose name starts so."""
        names, want = [name for name, _ in self._known().values()], asked.strip().lower()
        return [n for n in names if n.lower() == want] or [n for n in names if want and n.lower().startswith(want)]

    def forget(self, asked: str) -> str | None:
        """For the owner: a Chrome that is no longer used. One that still is comes back at its next poll."""
        hits = self._called(asked)
        if len(hits) != 1:
            return None
        self._drop(mark(hits[0]))
        self._audit.append("agent_fill.browser_forgotten", browser=hits[0])
        return hits[0]

    def _another_came(self, name: str) -> None:
        """A Chrome is heard from. If a request is under way for another, picked only because it was the only one
        known, that pick is in doubt now: stop it, and take it off the phone, before the wrong one is signed in."""
        wish = self._wish
        if wish is None or wish.guard or wish.named or wish.outcome.done() or not (wish.browser or wish.collected):
            return
        meant = wish.browser or wish.taken_by
        if mark(name) == mark(meant):
            return
        self.finish(
            wish.id, "needs_choice",
            f"Another linked Chrome, “{name or 'one that does not say its name'}”, showed up while this request was under way in "
            f"“{meant or 'Chrome'}”, so it was stopped unless it had just finished there. Ask again with `browser`, the name of "
            "the one you are driving. If you do not know which that is, ask the user. Do not guess",
        )
        wish.gone.set()

    def _listening(self) -> list[str]:
        since = self._clock() - SILENT_S
        self._listeners = {who: v for who, v in self._listeners.items() if v[1] >= since}
        return [name for name, _ in self._listeners.values()]

    def browsers(self) -> list[tuple[str, bool]]:
        """The Chromes that may be meant, and whether each is open now."""
        here = {mark(n) for n in self._listening()}
        return sorted((name, m in here) for m, (name, _) in self._known().items())

    def _for(self, asked: str | None) -> str:
        """The one Chrome a request is for. Raises unless that is beyond doubt."""
        known = self.browsers()
        listed = ", ".join(f"“{name}”" + ("" if here else " (not open now)") for name, here in known)
        if asked:
            hits = self._called(asked)
            if len(hits) == 1:
                return hits[0]
            raise WhichBrowser(f"no one linked Chrome is called “{asked[:60]}”. Linked: {listed or 'none has been heard from yet'}")
        if len(known) > 1:
            raise WhichBrowser(
                f"several Chromes are linked: {listed}. Give `browser`, the name of the one you are driving, so that the "
                "right one is signed in. If you do not know which that is, ask the user: each shows its name on the "
                "options page of its agent-auth extension. Do not guess. One that is no longer used, the user can remove "
                "with `agent-auth chrome forget NAME`"
            )
        nameless = self._listening().count("")
        if nameless > 1 or (nameless and known):
            raise WhichBrowser("several Chromes are linked, and one has an older agent-auth extension that does not say "
                               "its name. The user must reload the extension there, on chrome://extensions")
        return known[0][0] if known else ""

    # -- the agent's side

    async def ask(
        self, *, origin: str, url: str, account: str, methods: list[str], reason: str, kind: str = "fill",
        room_s: float = WISH_ROOM_S, button: str = "", browser: str | None = None, guard: str = "",
        login_origin: str = "", sent_out: bool = False, asked_on: str = "", step: bool = False, fields: dict | None = None,
    ) -> dict:
        """Leave a wish for the extension and wait for how it ended. Never returns a secret."""
        now, ttl_s = self._clock(), self._answer_within_s() + room_s
        if self.blocked(origin):
            raise AgentFillRefused(
                f"the owner has said the agent may not ask for fills on {origin}. Do not ask again; tell them."
            )
        if now < max(self._cooldown.get(origin, 0), self._cooldown.get(login_origin, 0)):
            raise AgentFillRefused("a fill here was denied a moment ago. Do not retry; tell the user.")
        if self._wish is not None and not self._wish.outcome.done():
            raise AgentFillRefused("another fill is already waiting; one at a time")
        wish = Wish(secrets.token_urlsafe(12), origin, url, account, methods, reason[:200], now + ttl_s, kind, button[:80], login_origin=login_origin, sent_out=sent_out)
        wish.guard = guard
        wish.asked_on, wish.step, wish.fields = asked_on, step, fields
        wish.browser = self._guarded.get(guard, ("", 0))[0] if guard else self._for(browser)
        wish.named = bool(browser)
        self._wish = wish
        self._arrived.set()
        self._audit.append("agent_fill.asked", wish=wish.id, origin=origin, account=account, methods=methods, kind=kind, browser=wish.browser,
                           **({"asked_on": asked_on} if asked_on else {}))
        try:
            try:
                # Nobody collecting it soon means no extension is connected;
                # say so now instead of after the whole wait.
                waited = 0.0
                here = mark(wish.browser) in map(mark, self._listening()) if wish.browser else bool(self._polls)
                silent = not guard and not here and self._clock() - self._heard_at > SILENT_S
                while not wish.collected and waited < (COLLECT_SILENT_S if silent else COLLECT_S):
                    await asyncio.sleep(0.2)
                    waited += 0.2
                    if wish.outcome.done():
                        break
                if not wish.collected and not wish.outcome.done():
                    return self._end(wish, "unavailable", f"the agent-auth extension in {f'“{wish.browser}”' if wish.browser else 'Chrome'} is not connected. "
                                     "The user must have it installed, linked to their phone, and Chrome open. If agent-auth was just installed or "
                                     "updated, they must also reload the extension by hand in chrome://extensions. Tell them; do not reload it for them.")
                while (left := wish.expires_at - self._clock()) > 0:  # a second question makes it later
                    with contextlib.suppress(asyncio.TimeoutError):
                        how = await asyncio.wait_for(asyncio.shield(wish.outcome), left)
                        ended = self._end(wish, **how)
                        if wish.switched_to:
                            raise AccountSwitched(wish.switched_to)
                        return ended
                return self._end(wish, "unavailable", "nothing came back from the browser in time")
            except asyncio.CancelledError:
                # The agent has gone. A request still on the phone comes off it (daemon/callers.py, _while_chrome_waits).
                wish.gone.set()
                self._end(wish, "withdrawn", "")
                raise
        finally:
            if not wish.outcome.done():
                wish.outcome.cancel()
            if self._wish is wish:
                self._wish = None

    def _end(self, wish: Wish, status: str, detail: str) -> dict:
        if status == "denied":
            # Also where the login is stored: the same question must not come back through the other address.
            self.denied_at = tuple(filter(None, (wish.origin, wish.login_origin)))
            self._cooldown |= dict.fromkeys(self.denied_at, self._clock() + DENY_COOLDOWN_S)
        self._audit.append("agent_fill.ended", wish=wish.id, origin=wish.origin, status=status)
        if wish.taken_by:
            detail = f"{detail} (In “{wish.taken_by}”.)"  # which Chrome this is about: the agent may be driving another
        return {"status": status, "detail": detail}

    # -- the extension's side

    async def next(self, wait_s: float, listener: str = "", name: str = "", guard: str = "") -> Wish | None:
        """The wish to act on, if one for this Chrome arrives within `wait_s`. Each is handed out once."""
        name = " ".join("".join(c for c in name if c.isprintable()).split())[:60]
        self._polls += 1
        if guard:
            self._guarded = {guard: (name, self._clock())} | {g: v for g, v in self._guarded.items() if g != guard and v[1] >= self._clock() - SILENT_S}
            self._drop(mark(name))  # it may have been opened without the guard before
        else:
            before = self._listeners.get(listener, ("", 0))[0]
            if name and before and mark(before) != mark(name):
                self._drop(mark(before))  # the same Chrome with a new key: its old name is nobody's now
            self._listeners[listener] = (name, self._clock())
            if name:
                self._remember(name)
            self._another_came(name)
        try:
            return await self._next(wait_s, listener, name, guard)
        except asyncio.CancelledError:
            self._listeners.pop(listener, None)  # that Chrome has closed
            raise
        finally:
            self._polls -= 1
            self._heard_at = self._clock()
            if listener in self._listeners:
                self._listeners[listener] = (name, self._heard_at)

    async def _next(self, wait_s: float, listener: str, name: str, guard: str) -> Wish | None:
        deadline = self._clock() + wait_s
        while True:
            wish = self._wish
            if (
                wish
                and wish.guard == guard
                and not wish.collected
                and (not wish.browser or mark(wish.browser) == mark(name))
                and not wish.outcome.done()
                and self._clock() < wish.expires_at
            ):
                wish.collected = True
                wish.taken_by, self._took = name, listener
                if guard:
                    wish.browser = name  # its key is checked against this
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

    def next_step(self, wish_id: str, origin: str, methods: list[str], login_origin: str, offer: dict | None = None, again: bool = False,
                  ask: dict | None = None, sent_out: bool = False) -> Wish:
        """The password was approved and filled, and the site now asks for a code. The same request goes on with that.

        Also when the owner answered a question for a code with "text me instead": with `offer`, to show them what
        the site says about that; without, when it has been told to. A page that begins by asking how to send a code
        comes with `offer` at once, also when all the agent asked for was the code that such a page sends.
        A page may have more than one thing to press before it sends one, or change while the owner decides: each is
        an offer of its own, up to MOST_OFFERS.
        With `again`, the page did not take the code it was given, up to MOST_TRIES more times.
        With `ask`, the page wants something else, in its own words, up to MOST_ASKS; and once such a one is answered,
        whatever the page shows next. `sent_out`: the way that was chosen has the site send the code.
        The rest once: whatever the page asks for after this, the agent has to ask for again.
        """
        wish = self._wish
        if (
            wish is None
            or wish.id != wish_id
            or wish.outcome.done()
            or self._clock() >= wish.expires_at
            or wish.kind != "fill"
            or (offer is not None and wish.offers >= MOST_OFFERS)
            or (ask is not None and wish.asks >= MOST_ASKS)
            or not (
                (again and offer is None and wish.claimed and not wish.to_text and wish.again < MOST_TRIES and {"otp", "totp"} & set(wish.methods))
                or (not again and wish.claimed and (wish.to_text or (not wish.follows and "password" in wish.methods)))
                or (not again and not wish.claimed and wish.collected and (offer or ask) is not None and wish.methods == ["otp"])
                or (wish.claimed and wish.answered and (ask is not None or not again))
                or (not again and wish.claimed and ask is not None and wish.ask is None)
            )
        ):
            raise AgentFillRefused("no such request from the agent is waiting")
        wish.follows, wish.claimed = wish.follows or "password" in wish.methods, False
        wish.origin, wish.methods, wish.login_origin = origin, methods, login_origin
        wish.texted, wish.to_text = (wish.texted if again else wish.to_text and offer is None), False
        wish.again, wish.repeats = wish.again + again, again
        # A step in the page's own words, and what follows one, says for itself whether a text is on offer.
        plain_step = ask is not None or wish.answered
        wish.offer, wish.offers = offer if plain_step else offer or wish.offer, wish.offers + (offer is not None)
        wish.ask, wish.asks, wish.answered = ask, wish.asks + (ask is not None), False
        wish.sent_out = wish.sent_out or sent_out
        wish.on_its_way = wish.on_its_way or sent_out
        wish.moved = asyncio.Event()
        wish.expires_at = self._clock() + self._answer_within_s() + WISH_ROOM_S
        self._audit.append("agent_fill.next_step", wish=wish.id, origin=origin, methods=methods)
        return wish

    def longer(self, wish: Wish) -> None:
        """The owner is asked for one more step of a hand-over: time for that answer, and for finishing after it."""
        wish.expires_at = max(wish.expires_at, self._clock() + self._answer_within_s() + WISH_ROOM_S)

    def in_private(self, wish_id: str, methods: list[str]) -> Wish:
        """A hand-over that agent-auth's own browser cannot do goes on as a fill in the extension's private window, once.

        The owner is asked for it by itself, whatever they answered before: now the password enters their Chrome.
        """
        wish = self._wish
        if wish is None or wish.id != wish_id or not wish.claimed or wish.outcome.done() or wish.kind != "session" or wish.guard or not wish.may_go_private:
            raise AgentFillRefused("no such request from the agent is waiting")
        wish.kind, wish.methods, wish.privately = "fill", methods, True
        wish.claimed = wish.follows = False
        wish.expires_at = self._clock() + self._answer_within_s() + WISH_ROOM_S
        self._audit.append("agent_fill.privately", wish=wish.id, origin=wish.origin, methods=methods)
        return wish

    def form_is_at(self, wish_id: str, origin: str, url: str, methods: list[str]) -> Wish:
        """The site has its sign-in form on another of its addresses than the login is stored for: go on there.

        Before the phone was asked for anything there. It will name both addresses, and ask to link them.
        """
        wish = self._wish
        if (
            wish is None
            or wish.id != wish_id
            or wish.kind != "session"
            or wish.login_origin
            or wish.origin == origin
            or (wish.claimed and not wish.may_go_private)  # our own browser is at it, and the phone may be ringing
            or wish.outcome.done()
            or self._clock() >= wish.expires_at
            or self.blocked(origin)
        ):
            raise AgentFillRefused("no such request from the agent is waiting")
        self._audit.append("agent_fill.form_elsewhere", wish=wish.id, origin=wish.origin, address=origin)
        wish.login_origin, wish.origin, wish.url, wish.methods = wish.origin, origin, url, methods
        return wish

    def notice(self, wish_id: str, ask: dict | None) -> Wish:
        """In the private window the site wants a yes before it shows its form: put that to the owner, in its words.

        Before any login was asked for, so nothing has been released. Without `ask`: it was answered and the form is
        there, so the request is for the login again.
        """
        wish = self._wish
        answered = wish is not None and wish.after_notice is not None and wish.claimed and wish.answered
        if (
            wish is None
            or wish.id != wish_id
            or wish.outcome.done()
            or self._clock() >= wish.expires_at
            or not wish.privately
            or wish.follows
            or not (answered or (ask is not None and wish.after_notice is None and not wish.claimed))
            or (ask is not None and (ask["inputs"] or wish.asks >= MOST_ASKS))
        ):
            raise AgentFillRefused("no such request from the agent is waiting")
        login = wish.after_notice or wish.methods
        wish.after_notice, wish.methods = (login, ["otp"]) if ask else (None, login)
        wish.ask, wish.asks = ask, wish.asks + (ask is not None)
        wish.claimed = wish.answered = False
        wish.moved = asyncio.Event()
        wish.expires_at = self._clock() + self._answer_within_s() + WISH_ROOM_S
        self._audit.append("agent_fill.notice", wish=wish.id, origin=wish.origin, asked=ask is not None)
        return wish

    def goes_on(self, wish: Wish) -> None:
        """A hand-over was approved. The site may still want a code, so the phone may be asked up to three times more."""
        wish.follows = True  # too late for another account
        wish.expires_at = self._clock() + 3 * self._answer_within_s() + (wish.expires_at - self._clock())

    def moved_on(self, wish_id: str) -> bool:
        """The page went on while the phone was asked, as when the owner approved in the site's own app."""
        wish = self._wish
        if wish is None or wish.id != wish_id or wish.ask is None or not wish.claimed or wish.outcome.done():
            return False
        wish.moves += 1
        wish.answered = True
        wish.moved.set()
        return True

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

    def check_key(self, wish: Wish, enc_public_key: str) -> None:
        """The key the result will be sealed to must be that of the Chrome the wish is for."""
        try:
            same = not wish.browser or key_mark(enc_public_key) == mark(wish.browser)
        except (ValueError, TypeError):
            same = False
        if not same:
            self.finish(wish.id, "failed", "Another Chrome than the one meant took the request. The phone was not asked. Ask again.")
            raise AgentFillRefused("that request is for another Chrome")

    def claim_session(self, wish_id: str, origin: str) -> Wish:
        return self.claim_kind(wish_id, origin, "session")

    def waiting(self, wish_id: str) -> Wish | None:
        return self._wish if self._wish is not None and self._wish.id == wish_id else None

    def put_back(self, wish: Wish) -> None:
        """It was handed to a poll nobody was listening to any more: the next one may have it."""
        wish.collected, wish.taken_by = False, ""
        self._arrived.set()

    def lost(self, wish_id: str) -> bool:
        """The browser acting on this wish has closed. Ends it now, and whatever is under way for it."""
        wish = self._wish
        if wish is None or wish.id != wish_id:
            return False
        wish.gone.set()
        self._listeners.pop(self._took, None)
        return self.finish(wish_id, "unavailable", CHROME_CLOSED)

    def under_way(self) -> Wish | None:
        """The request the extension has taken on, while it is not finished."""
        wish = self._wish
        return wish if wish is not None and wish.claimed and not wish.outcome.done() else None

    def switch(self, account: str) -> bool:
        """End what is under way, for the caller of `ask` to ask again for this account (approvals/accounts.py)."""
        wish = self.under_way()
        if wish is None:
            return False
        wish.switched_to = account
        self.finish(wish.id, "switched", "")
        wish.gone.set()  # takes the request off the phone
        self._heard_at = self._clock()  # the extension is there: it was busy with this one
        return True

    def finish(self, wish_id: str, status: str, detail: str) -> bool:
        wish = self._wish
        if wish is None or wish.id != wish_id or wish.outcome.done():
            return False
        wish.outcome.set_result({"status": status[:20], "detail": detail[:MOST_WORDS]})
        return True

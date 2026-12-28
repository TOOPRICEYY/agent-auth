"""A step of a sign-in in the page's own words, in the broker's own browser.

After the password a site may want anything: an answer to a security question,
which of two numbers to use, a number matched in an app, a link opened, new
terms. The extension reads such a page and puts it to the owner's phone
without knowing what it means (chrome_extension/page.js, step "ask"). This does
the same where the broker signs in by itself, with the same page function, so
there is one set of rules for what is shown and what may be pressed.

The rules that matter are the page function's: it reads the page again before
each press or answer and does nothing if it no longer says what the owner saw.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from agent_auth.auth import settle
from agent_auth.auth.on_page import origin_frames, run
from agent_auth.policy.engine import origin_of

MOST_ASKS = 8  # in one sign-in
MOST_ANSWERS = 4  # typed ones, whatever the page calls each question
MOST_MOVES = 3  # how often a page may take its question back by itself
SLOW_S = 15.0  # longer, while the page still waits for its server
MOVED_S = 15.0  # how long a page gets to go on after a choice or an answer,
DONE_S = 45.0  # and after the owner said that it is done elsewhere
NEXT_S = 10.0  # how long a page that shows neither a question nor a signed-in visitor is watched for its next question,
NEXT_STEP_S = 20.0  # and after a step of its own, such as a yes in the site's app: more often follows then
SURE_LOOKS = 1  # looks at which a page has to seem signed in for that watch to end early (detect_settled has seen it settle),
SURE_STEP_LOOKS = 25  # and after a step of its own
HOLD_S = 3600.0
LOOK_S = 0.2
WAITING_LOOK_S = 0.4  # while the owner is asked, which can take many minutes
EMPTIED_S = 8.0
_TURNED_DOWN = re.compile(
    r"\b(wrong|incorrect|invalid|try again|mistake|falsch|ung[üu]ltig|erneut|incorrecte?|invalide|erron[ée]e?|r[ée]essaye[rz]|incorrect[oa]|inv[áa]lid[oa]"
    r"|int[ée]ntalo|errat[oa]|non valid[oa]|riprova|onjuist|ongeldig|opnieuw|felaktig|fel svar|forkert|nieprawid[łl]ow\w*|b[łl][ęe]dn\w*|nespr[áa]vn\w*)\b"
    r"|\b(not|n.t) (match|recogni[sz]ed?|correct|valid|right)|正しくありません|間違|错误|錯誤|틀|неверн",
    re.I,
)
_FROM_AN_APP = re.compile(r"\bapp\b|authenticat", re.I)


@dataclass
class Found:
    """What the page asks, and how to know it again."""

    frame: Any
    document: str
    at: str  # the address (origin) of the page it is on
    read: dict

    @property
    def ask(self) -> dict:
        return self.read["ask"]


@dataclass
class Said:
    """The owner's answer. Exactly one of these."""

    picked: str = ""
    answers: dict[str, str] | None = None
    done: bool = False  # done elsewhere: just go on
    texted: bool = False  # the site's text option, by its own older question: that was worked, and a code is on its way


class KeptChanging(Exception):
    """The page took its question back more often than the phone may ring for that."""


class NotAsked(Exception):
    """This page is not one the phone may be asked about. Nothing rang."""


@dataclass
class Went:
    """How the step ended."""

    on: bool = False  # the page shows something else now: look again
    sent: bool = False  # and what was chosen has the site send a code
    stuck: str = ""  # it cannot be finished; why, in our words, for the agent


async def read(page: Any) -> Found | None:
    """What the page wants at this step, if it is something to put to its owner. Of several frames, one plainly about signing in."""
    at, first = origin_of(page.url), None
    for frame in origin_frames(page, at):
        try:
            found = await run(frame, at, "ask", name=True)
        except Exception:  # between two pages, or not answering
            continue
        if not found or not found[1]:
            continue
        found = Found(frame, found[0], at, found[1])
        if found.read.get("likely"):
            return found
        first = first or found
    return first


async def hides_an_answer(page: Any) -> bool:
    """Is every box that hides what is typed one for an answer ("First pet?"), and none for a password?"""
    at = origin_of(page.url)
    asked = False
    for frame in origin_frames(page, at):
        try:
            if not await frame.locator('input[type="password"]:visible').count():
                continue
            seen = await run(frame, at, "look")
        except Exception:  # between two pages, or not answering: taken for a password, as before
            return False
        if seen["password"] or seen["signUp"] or seen["code"]:
            return False
        asked = True
    return asked


async def is_step(page: Any, found: Found) -> bool:
    """Is it the sign-in that asks this, right after the login was sent? As isStep in the extension (background.js)."""
    from agent_auth.auth.detect import _standing

    if found.read.get("likely"):
        return True
    try:
        at = await page.evaluate(_standing())
    except Exception:  # between two pages
        return False
    inputs, choices = bool(found.ask["inputs"]), bool(found.ask["choices"])
    if found.ask["kind"] == "wait" and not (at["barred"] or at["full"] or at["leaves"]):
        return True
    return at["second"] or (at["shut"] and not at["barred"] and (not at["full"] or at["notice"]) and (inputs or (at["notice"] and choices)))


async def asks_more(page: Any, after_step: bool) -> bool:
    """Does the page, which asks for nothing now, ask for something after all? Waits for that.

    Between two steps many sites show a page that asks for nothing ("Thanks", "Signing you in", a spinner), or pass
    through another address, so nothing to see there is no end yet. Only a page that seems signed in ends the watch
    before its time. nextQuestion in the extension (background.js) does the same.
    """
    from agent_auth.auth.base import Challenge
    from agent_auth.auth.detect import asks_for_a_code, detect, looks_signed_in

    until, asked, sure = time.monotonic() + (NEXT_STEP_S if after_step else NEXT_S), 0, 0
    while True:
        settle.check_open(page)
        more = await detect(page, entered=True) not in (Challenge.NONE, Challenge.UNKNOWN) or await asks_for_a_code(page)
        if not more:
            found = await read(page)
            more = found is not None and await is_step(page, found)
        asked = asked + 1 if more else 0
        if asked >= 2:  # twice: not a page on its way out
            return True
        sure = sure + 1 if not more and await looks_signed_in(page) else 0
        if sure >= (SURE_STEP_LOOKS if after_step else SURE_LOOKS) or time.monotonic() >= until:
            return False
        await asyncio.sleep(LOOK_S)


def _still(text: str) -> str:
    """Without what runs down by itself: a clock, "send again in 30 seconds"."""
    return re.sub(r"\d+(:\d\d|\W{0,3}(?=(s|sec|seconds?|min|minutes?)\b))", "#", text, flags=re.I)


def same_question(a: Found | None, b: Found | None) -> bool:
    """By what it asks for and what there is to choose, not by all its words."""
    if a is None or b is None:
        return False
    boxes = lambda f: (f.ask["show"], [i["label"] for i in f.ask["inputs"]])  # noqa: E731
    one, two = ([_still(c["label"]) for c in f.ask["choices"]] for f in (a, b))
    return (
        boxes(a) == boxes(b)
        and (a.ask["kind"] == b.ask["kind"] or bool(one))
        and (set(one) <= set(two) or set(two) <= set(one))
        and bool(one) >= (bool(two) and a.ask["kind"] != "wait")
    )


def new_words(old: Found, new: Found) -> bool:
    """A box of the same name under another question ("Answer"), and nothing says that the last answer was wrong."""
    was, now = ([_still(w) for w in f.read["seen"]["words"]] for f in (old, new))
    return any(w not in now for w in was) and any(w not in was for w in now) and not any(_TURNED_DOWN.search(w) and w not in was for w in now)


async def went_on(page: Any, found: Found, within_s: float, answered: bool = False, look_s: float | None = None) -> bool:
    """Wait for the page to show something other than `found`, and to have settled on it."""
    look_s = look_s or LOOK_S
    until, gone, back = time.monotonic() + within_s, 0, 0
    waiting = settle.watch(page)
    while (now_s := time.monotonic()) < until or (now_s < until + SLOW_S and waiting.busy()):
        now = await read(page)
        same = now is not None and now.document == found.document and same_question(now, found)
        gone = 0 if same else gone + 1
        if gone >= 3:
            return True
        # The same question, and the page says that it was wrong: no need to wait for more. A box that is only empty
        # may be a slow page at work, so that takes longer: a right answer given twice can lock an account.
        told = answered and same and any(_TURNED_DOWN.search(w) and w not in found.read["seen"]["words"] for w in now.read["seen"]["words"])
        back = back + 1 if told or (answered and same and not now.read.get("holds")) else 0
        if back >= (3 if told else EMPTIED_S / look_s):
            return False
        await asyncio.sleep(look_s)
    return False


async def _pick(page: Any, found: Found, chosen: str) -> str:
    """Press the choice as the owner saw it. "pressed", "changed" (nothing was sent on), or "stuck"."""
    label = next((c["label"] for c in found.ask["choices"] if c["id"] == chosen), None)
    if label is None:
        return "changed"
    for tried in range(12):
        if origin_of(page.url) != found.at:
            return "pressed" if tried else "changed"
        what = {"sum": found.read["sum"], "body": found.read["body"], "id": chosen, "label": label, "tried": min(tried, 4)}
        settle.watch(page).sent()
        try:
            result = await run(found.frame, found.at, "pick", what)
        except Exception:
            return "pressed" if tried else "changed"  # choosing it was enough: that page is gone
        if not result or result.get("changed"):
            return "changed"
        if result.get("did") == "pressed":
            return "pressed"
        if result.get("blocked"):
            return "stuck"
        await asyncio.sleep(0.4 if tried else 1.0)  # what comes up with the choice may take a moment
    return "stuck"


MOST_CHANGED = 3  # answers in one sign-in that found the page other than it was shown
NEVER_STILL = "the user answered, but the page never says the same for long, so it was never as they had seen it, and nothing was sent on"
NOT_SENT = {
    "address": "the form would have put the answer into the page's address, so it was stopped",
    "changed": "the page changed as the answer was typed, so its button was not pressed",
    "incomplete": "the page's own check stopped it: something else is missing or has to be ticked",
    "asleep": "the page kept its button switched off",
    "not_that": "the page has a list or a date there, and the answer is not one of its entries",
}


async def _answer(page: Any, found: Found, answers: dict[str, str]) -> str:
    """Type the owner's answers and send them on, if the page still says what they saw. Why not, or ""."""
    if origin_of(page.url) != found.at:
        return "changed"
    try:
        result = await run(found.frame, found.at, "fill", {"answers": answers, "sum": found.read["sum"]}, {"submit": True})
    except Exception:
        return "changed"
    if not result or not result.get("filled"):
        return "not_that" if (result or {}).get("refused") == "not_that" else "changed"
    if result.get("auto") and await went_on(page, found, 4.0):  # boxes for one digit each nearly always send it by themselves
        return ""
    await asyncio.sleep(0.6)  # what comes up with the typing may take a moment
    for _ in range(10):
        await asyncio.sleep(0.4)
        settle.watch(page).sent()
        try:
            did = await run(found.frame, found.at, "send", {"seen": found.read["seen"], "button": found.read["button"], "to": found.read["to"]})
        except Exception:
            return ""  # that page is gone: it has sent it on
        if not did or did.get("gone") or did.get("sent"):
            return ""
        if did.get("changed"):
            return "changed"
        if did.get("blocked"):
            return did["blocked"]
    return "asleep"


class Steps:
    """The steps of one sign-in that are put to the owner. `put` asks the phone; it raises ApprovalError on a no."""

    def __init__(self, put: Callable[[Found, bool], Awaitable[Said]]):
        self._put = put
        self._asks = self._answers = self._moves = self._down = self._changed = 0
        self._told: Found | None = None

    async def take(self, page: Any, unsure: bool = False) -> Went | None:
        """Put what the page asks now to the owner and do what they say. None if there is nothing to ask. `unsure`: it may be where a signed-in visitor lands."""
        found, again = await read(page), False
        if found is None or (unsure and not await is_step(page, found)):
            return None
        while True:
            if self._asks >= MOST_ASKS:
                return Went(stuck="the site kept asking for more, and no more was put to the user")
            typed = bool(found.ask["inputs"])
            repeated = typed and same_question(found, self._told) and not new_words(self._told, found)
            if (repeated and self._down >= 1) or (typed and self._answers >= MOST_ANSWERS):
                return Went(stuck="the site asked the same again, so it most likely turned the user's answers down. Sites lock accounts after a few wrong ones, so do not ask again by yourself")
            self._down += repeated
            self._asks += 1
            try:
                said = await self._ask(page, found, again or repeated)
            except NotAsked:
                return None
            except KeptChanging:
                return Went(stuck="what the site showed kept changing before the user could answer, and the phone was not asked once more")
            if said is None:
                return Went(on=True)
            if said.texted:
                return Went(on=True, sent=True)
            if said.picked:
                label = next((c["label"] for c in found.ask["choices"] if c["id"] == said.picked), "")
                did = await _pick(page, found, said.picked)
                if did == "changed":
                    now = await read(page)
                    if now is None or now.document != found.document:
                        return Went(on=True)  # another page: choosing it was enough to send it, or it moved on by itself. Look afresh
                    # Something else shows now, perhaps because of the choice itself: terms, a price. The owner has not seen that.
                    self._changed += 1
                    if self._changed >= MOST_CHANGED:
                        return Went(stuck=NEVER_STILL)
                    found, again = now, True
                    continue
                if did != "pressed":
                    return Went(stuck="the user chose how to go on, but the page did not take it")
                if not await went_on(page, found, MOVED_S) and found.ask["kind"] != "wait":
                    return Went(stuck="the user chose how to go on, and that was pressed, but the page still showed the same")
                return Went(on=True, sent=not _FROM_AN_APP.search(label))
            if said.answers is None:
                if await went_on(page, found, DONE_S):
                    return Went(on=True)
                return Went(stuck="the user said that it is done, but the page still waited for it. It may need the link opened, or the yes given, once more, or its link only works on the device it is opened on")
            why = await _answer(page, found, said.answers)
            self._answers += 1
            moved = not why and await went_on(page, found, MOVED_S, answered=True)
            if moved:
                self._told = found
                return Went(on=True)
            await self._wipe(found)
            now = await read(page)
            if why == "changed" and now is not None:
                self._changed += 1
                if self._changed >= MOST_CHANGED:
                    return Went(stuck=NEVER_STILL)
                found, again = now, True
                continue
            if why:
                return Went(stuck=f"the user answered, but it was not sent on: {NOT_SENT.get(why, NOT_SENT['changed'])}")
            self._told = found
            if now is None:
                return Went(on=True)
            found = now

    async def _ask(self, page: Any, found: Found, again: bool) -> Said | None:
        """The phone's answer, or None if the page went on by itself, as when the owner approves in the site's own app."""
        asked = asyncio.create_task(self._put(found, again))
        moved = asyncio.create_task(went_on(page, found, HOLD_S, look_s=WAITING_LOOK_S))
        try:
            await asyncio.wait({asked, moved}, return_when=asyncio.FIRST_COMPLETED)
            if asked.done():
                return asked.result()
            self._moves += 1
            if not moved.result():
                return await asked
            if self._moves > MOST_MOVES and await read(page) is not None:
                raise KeptChanging
            return None
        finally:
            for task in (asked, moved):
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            if asked.done() and not asked.cancelled():
                asked.exception()

    @staticmethod
    async def _wipe(found: Found) -> None:
        try:
            await run(found.frame, found.at, "wipe")
        except Exception:
            pass  # that page is gone, and the answer with it

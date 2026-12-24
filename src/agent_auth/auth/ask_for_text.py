"""Having a site text its code, in the broker's own browser.

Some sites take the password and then ask how to send a code. In the person's
Chrome the extension works such a page; this does the same where the broker
signs in by itself, with the extension's own page function
(chrome_extension/page.js, step "text"), so there is one set of rules for what
may be pressed and what is shown to the owner first.

Nothing is sent before the owner has seen the site's words for it and said yes.
No secret is involved: this only presses buttons.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from agent_auth.auth import detect, settle
from agent_auth.auth.on_page import origin_frames, run
from agent_auth.policy.engine import origin_of

GIVE_UP_S = 25.0
IDLE_S = 8.0  # since the last thing that could be pressed
PRESSED_S = 0.3  # at least, after a press; then until the page has stopped working on it


@dataclass
class Way:
    """What was pressed so far. Carried from "what does it say?" to "go ahead"."""

    pressed: list[str] = field(default_factory=list)
    sent: bool = False
    agreed: dict | None = None  # the offer the owner said yes to, whole: only that is pressed
    idle: int = 0  # looks in a row that led to nothing


async def _look(page: Any, origin: str, way: Way) -> list[dict]:
    """One look at each document of the site, stopping at the first where something was pressed or has to be asked."""
    seen = []
    for frame in origin_frames(page, origin):
        what = {"pressed": way.pressed, "sent": way.sent, "agreed": way.agreed, "idle": way.idle}
        try:
            result = await run(frame, origin, "text", what)
        except Exception:  # between two pages
            break
        if result:
            seen.append(result)
            if result.get("did") or result.get("several") or result.get("offer"):
                break
    return seen


async def offered(page: Any, origin: str) -> dict | None:
    """The site's offer to text a code, if the page shows one now. Presses nothing."""
    seen = await _look(page, origin, Way())
    return seen[-1].get("offer") if seen else None


async def work(page: Any, origin: str, way: Way) -> dict | None:
    """Go as far as may be gone. The site's offer, if the owner has to see it first; {} once a code was sent; None if it cannot be done."""
    calm, started = 0, time.monotonic()
    changed = started
    while time.monotonic() - started < GIVE_UP_S and time.monotonic() - changed < IDLE_S:
        seen = await _look(page, origin, way)
        last = seen[-1] if seen else {}
        if last.get("several"):
            return None  # two numbers to choose from
        if last.get("offer"):
            return last["offer"]
        way.idle = 0 if last.get("did") else way.idle + 1
        if last.get("did"):
            way.pressed.append(last["did"])
            way.sent = way.sent or bool(last.get("sends"))
            changed, calm = time.monotonic(), 0
            await asyncio.sleep(PRESSED_S)
            await settle.quiet(page)
            continue
        calm = calm + 1 if way.sent and await detect.asks_for_a_code(page) else 0
        if calm >= 2:
            return {}
        await asyncio.sleep(0.15)
    return None


async def broken(page: Any) -> bool:
    """Whether the page is an error page, by the extension's own rule."""
    try:
        return bool((await run(page, origin_of(page.url), "look")).get("broken"))
    except Exception:  # between two pages, or closed
        return False

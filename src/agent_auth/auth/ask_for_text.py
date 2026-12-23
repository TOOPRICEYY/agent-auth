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
from functools import cache
from importlib.resources import files
from typing import Any

from agent_auth.auth import detect
from agent_auth.policy.engine import origin_of

GIVE_UP_S = 25.0
IDLE_S = 8.0  # since the last thing that could be pressed
PRESSED_S = 1.0


@dataclass
class Way:
    """What was pressed so far. Carried from "what does it say?" to "go ahead"."""

    pressed: list[str] = field(default_factory=list)
    sent: bool = False
    agreed: dict | None = None  # the offer the owner said yes to, whole: only that is pressed
    idle: int = 0  # looks in a row that led to nothing


@cache
def _on_page() -> str:
    source = files("agent_auth").joinpath("chrome_extension/page.js").read_text(encoding="utf-8")
    start = source.index("export function onPage")
    return source[start + len("export ") : source.index("\n}\n", start) + 2]


async def _look(page: Any, origin: str, way: Way) -> list[dict]:
    """One look at each document of the site, stopping at the first where something was pressed or has to be asked."""
    seen = []
    for frame in page.frames:
        if origin_of(frame.url) != origin:
            continue
        what = {"pressed": way.pressed, "sent": way.sent, "agreed": way.agreed, "idle": way.idle}
        try:
            result = await frame.evaluate(f"([origin, what]) => {{ {_on_page()}; return onPage(origin, 'text', what); }}", [origin, what])
        except Exception:  # between two pages
            break
        if result:
            seen.append(result)
            if result.get("did") or result.get("several") or result.get("offer"):
                break
    return seen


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
            continue
        calm = calm + 1 if way.sent and await detect.asks_for_a_code(page) else 0
        if calm >= 2:
            return {}
        await asyncio.sleep(0.3)
    return None


async def broken(page: Any) -> bool:
    """Whether the page is an error page, by the extension's own rule."""
    try:
        return bool((await page.evaluate(f"(o) => {{ {_on_page()}; return onPage(o, 'look'); }}", origin_of(page.url))).get("broken"))
    except Exception:  # between two pages, or closed
        return False

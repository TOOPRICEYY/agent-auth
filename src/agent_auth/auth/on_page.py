"""The extension's own page function (chrome_extension/page.js, onPage), run in the broker's own browser.

So that both browsers go by one set of rules for what a page is asking and
what may be pressed on it.
"""

from __future__ import annotations

import asyncio
from functools import cache
from importlib.resources import files
from typing import Any

from agent_auth.policy.engine import origin_of

ANSWER_S = 5.0  # a page that answers nothing for this long is not waited for

# A document's name, to tell it from the next one in the same frame.
_NAME = '(globalThis[Symbol.for("agent-auth.document")] ??= Math.random().toString(36).slice(2))'


@cache
def source() -> str:
    text = files("agent_auth").joinpath("chrome_extension/page.js").read_text(encoding="utf-8")
    start = text.index("export function onPage")
    return text[start + len("export ") : text.index("\n}\n", start) + 2]


async def run(frame: Any, origin: str, step: str, what: dict | None = None, how: dict | None = None, *, name: bool = False) -> Any:
    """One call of onPage in one frame. With `name`, [the document's name, the result]. Raises where the page has gone."""
    result = "onPage(origin, step, what ?? undefined, how ?? undefined)"
    body = f"([origin, step, what, how]) => {{ {source()}; return {f'[{_NAME}, {result}]' if name else result}; }}"
    return await asyncio.wait_for(frame.evaluate(body, [origin, step, what, how]), ANSWER_S)


def origin_frames(page: Any, origin: str) -> list[Any]:
    """The documents of the page that are the site's own, the page itself first."""
    return [f for f in page.frames if origin_of(f.url) == origin]

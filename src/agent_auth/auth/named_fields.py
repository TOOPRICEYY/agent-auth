"""The boxes and the button the agent pointed out, in the broker's own browser.

An agent has looked at the sign-in page in the person's Chrome and says which
boxes it means (approvals/fill.py, agents_fields). The extension checked that
there, and told the broker what the page calls each. The broker's browser opens
the same page, so the names count here too, if they come to parts with the
same labels and the page function finds nothing wrong with them: the password
only goes into a box that hides it, the button may not pay, delete or send
elsewhere, and so on (chrome_extension/page.js, unfit).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

from agent_auth.auth.on_page import origin_frames, run

DRAW_S = 6.0  # how long a page gets to draw them
GO_ON_S = 6.0  # how long it gets to react to the button


@dataclass
class NamedFields:
    origin: str
    fields: dict  # as the agent gave them: a selector or a visible name for each
    parts: list[dict]  # what the page in the person's Chrome calls them: [{what, label}]

    def _fits(self, look: dict | None) -> bool:
        at = (look or {}).get("pointed")
        if (look or {}).get("away"):  # its form sends to another address, and the question for a hand-over names none
            return False
        if not at or not at["any"] or any(why and why != "none" for why in at["wrong"].values()) or ("button" in self.fields and at["wrong"].get("button")):
            return False
        return [(p["what"], p["label"]) for p in at["parts"]] == [(p["what"], p["label"]) for p in self.parts]

    async def found(self, page: Any) -> Any | None:
        """The one frame of the page where they are, once it has drawn them."""
        until = time.monotonic() + DRAW_S
        while True:
            fit = []
            for frame in origin_frames(page, self.origin):
                try:
                    if self._fits(await run(frame, self.origin, "look", None, {"fields": self.fields})):
                        fit.append(frame)
                except Exception:  # between two pages, or not answering
                    continue
            if fit or time.monotonic() > until:
                return fit[0] if len(fit) == 1 else None
            await asyncio.sleep(0.3)

    async def fill(self, page: Any, username: str, password: str) -> list[str] | None:
        """Fill and send. What was entered, or None if nothing was. The page function reads the names once more as it types."""
        frame = await self.found(page)
        if frame is None:
            return None
        before = page.url
        # On a page that asks for the name alone, its scripts get no password to see.
        what = {"username": username, **({"password": password} if any(p["what"] == "password" for p in self.parts) else {})}
        result = await run(frame, self.origin, "fill", what, {"submit": True, "fields": self.fields, "pointed": self.parts})
        if not result or not result.get("filled"):
            return None
        until = time.monotonic() + GO_ON_S
        while time.monotonic() < until:  # the button is pressed once the function has returned
            await asyncio.sleep(0.3)
            try:
                if page.url != before or not self._fits(await run(frame, self.origin, "look", None, {"fields": self.fields})):
                    break
            except Exception:
                break
        return result["filled"]

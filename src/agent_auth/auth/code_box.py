"""Typing a one-time code where the page wants it: in one field, or a digit at a time in a row of boxes."""

from __future__ import annotations

import asyncio
from typing import Any

from agent_auth.auth import detect, settle

WAKE_S = 1.0  # how long a box that is switched off gets to come to life after the digit before it


# Takes the tick out of "Trust this device" where the site put it in: whether later sign-ins need no code is the
# owner's to decide, and nobody has asked them. (chrome_extension/page.js does the same.)
UNTRUST = """() => {
  const TRUST = /trust|remember|recogni[sz]e|don.?t ask|do not ask|keep me|this (device|browser|computer)/i;
  for (const el of document.querySelectorAll("input[type=checkbox]")) {
    const near = (el.parentElement?.innerText ?? "").length <= 160 ? el.parentElement?.innerText : "";
    const said = [el.name, el.id, el.getAttribute("aria-label"), ...[...(el.labels ?? [])].map((l) => l.textContent), near].join(" ");
    if (el.checked && TRUST.test(said)) el.click();
  }
}"""


async def enter(page: Any, code: str) -> None:
    """Put the code in and send it on, once."""
    await page.evaluate(UNTRUST)
    box = page.locator(detect.ONE_TIME_CODE).first
    row = page.locator("[data-agent-auth-digit]")
    if await page.evaluate(detect.MARK_DIGITS) != len(code):
        if await box.get_attribute("maxlength") != "1":
            await box.fill(code)
            await settle.submit(page, box, detect.ONE_TIME_CODE)
            return
        row = None  # as many boxes as this code has digits were not found: type, and trust the page to move along
    # Such rows nearly always send themselves on the last digit, and pressing the button too would send the code twice.
    typed = settle.mark(page)
    if row is None:
        await box.press_sequentially(code)
    else:
        for i, digit in enumerate(code):
            one = row.nth(i)
            for _ in range(int(WAKE_S / 0.05)):
                if await one.is_enabled():
                    break
                await asyncio.sleep(0.05)
            await one.press_sequentially(digit)
    if not await settle.reaction(page, detect.ONE_TIME_CODE, typed):
        await settle.submit(page, box, detect.ONE_TIME_CODE)

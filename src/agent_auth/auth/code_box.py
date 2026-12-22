"""Typing a one-time code where the page wants it: in one field, or a digit at a time in a row of boxes."""

from __future__ import annotations

import asyncio
from typing import Any

from agent_auth.auth import detect, settle

WAKE_S = 1.0  # how long a box that is switched off gets to come to life after the digit before it


async def enter(page: Any, code: str) -> None:
    """Put the code in and send it on, once."""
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

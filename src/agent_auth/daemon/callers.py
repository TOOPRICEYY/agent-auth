"""Who asked for a piece of work: it ends when they have gone, and what agent-auth's own page may ask for is limited."""

from __future__ import annotations

import asyncio

from fastapi import Request

from agent_auth.daemon import core


async def _hung_up(request: Request) -> None:
    """Returns once the caller has dropped the connection.

    Not `request.is_disconnected()`: behind a middleware such as _guard that
    always says no. The body has been read, so the next message is the end.
    """
    while (await request.receive())["type"] != "http.disconnect":
        pass


async def _while_agent_waits(request: Request, work):
    """Run `work` for as long as the agent that asked is there to hear how it ended.

    An agent can stop, or be stopped, while the phone is asked. The request
    then comes off the phone at once: with minutes to answer it, it would
    otherwise be approved for nobody.
    """
    task, end = asyncio.create_task(work), asyncio.create_task(_hung_up(request))
    try:
        await asyncio.wait({task, end}, return_when=asyncio.FIRST_COMPLETED)
        return task.result() if task.done() else {"status": "unavailable", "detail": "the agent that asked has gone"}
    finally:
        end.cancel()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def _while_chrome_waits(request: Request, wish_id: str | None, work, late=None):
    """Run `work` for as long as the Chrome that asked is there to receive the result.

    Chrome can close, or restart, while the phone is asked. Cancelling the
    work takes the request off the phone and stops a sign-in in the broker's
    own browser; the agent is told at once instead of at the end of its wait.
    `late` gets a result that came in the same moment as the end.
    """
    wish = core._broker().agent_fills.waiting(wish_id) if wish_id else None
    task = asyncio.create_task(work)
    ends = [asyncio.create_task(_hung_up(request))]
    if wish is not None:
        ends.append(asyncio.create_task(wish.gone.wait()))
    try:
        await asyncio.wait({task, *ends}, return_when=asyncio.FIRST_COMPLETED)
        if not any(e.done() for e in ends):
            return task.result()
        if wish is not None:
            core._broker().agent_fills.lost(wish.id)
        if task.done() and late is not None:
            late(task.result())
        return {"status": "unavailable", "detail": "the browser that asked has closed, or the agent stopped waiting"}
    finally:
        for end in ends:
            end.cancel()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def _page_budget(wish):
    """The page's own limit, for a request that came from it. Spent only when the phone is about to ring."""
    return core._broker().page_budget if wish.asked_on else None


NOT_IN_AN_OPEN_TAB = (
    "The page wants something typed. From agent-auth's own page nothing is typed into an open tab, where the agent could read it. "
    "Use the button that signs in instead: it signs in out of sight, and the user answers this on their phone. Nothing was typed"
)

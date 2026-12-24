"""The agent's own browser sessions: signing in by hand or by phone, browsing, and closing them."""

from __future__ import annotations

import asyncio
import re
import shutil
import time
from functools import partial
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from pydantic import BaseModel

from agent_auth import HOME
from agent_auth.daemon import browsing, callers, core, logins


class SignInIn(BaseModel):
    url: str
    reason: str = ""
    client: str = "unknown"


# Hand-offs streamed to the approver app, by session name (agent_auth/handoff.py).
handoffs: dict[str, asyncio.Task] = {}
# After a decline, the same site cannot ask again for this long (after no
# answer, for the shorter wait that policy/budget.py keeps):
# an agent must not be able to ring the phone until someone taps Approve.
HANDOFF_COOLDOWN_S = 600
_handoff_quiet: dict[str, float] = {}
# Sessions whose hand-off is being set up (page opening) and is not in `handoffs` yet.
_handoff_starting: set[str] = set()


def _relay_channel():
    from agent_auth import state
    from agent_auth.approvals.channels.relay import RelayChannel

    relay = state.load_relay_config(HOME)
    return RelayChannel(relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"], kept=HOME / "on-the-phone.json") if relay else None


async def _start_handoff(name: str, body: SignInIn) -> dict:
    """Sign in by hand through the approver app: the browser has no window here."""
    from agent_auth.policy.engine import origin_of

    channel = _relay_channel()
    if channel is None:
        return {"ok": False, "message": f"{browsing._windows_unavailable()} No approver app is paired either. Tell the user."}
    if name in handoffs and not handoffs[name].done():
        return {"ok": True, "message": f"A hand-off for '{name}' is already on the user's approver app."}
    if _handoff_starting or any(not t.done() for t in handoffs.values()):
        return {"ok": False, "message": "The user is already signing in to something else on their phone. Try again after."}
    origin = origin_of(browsing._web_url(body.url))
    if _handoff_quiet.get(origin, 0) > time.time():
        return {"ok": False, "message": f"The user declined a sign-in to {origin} just now. Do not ask again yet."}
    broker = core._broker()
    budget = getattr(broker, "budget", None)
    if budget is not None and (why := budget.refusal(origin)):
        return {"ok": False, "message": f"{why[0].upper()}{why[1:]}. Do not retry; tell the user."}
    # Taken before the first await. Opening the page can take most of a
    # minute, and a second request arriving meanwhile must find the slot
    # occupied, or both would ring the phone.
    _handoff_starting.add(name)
    try:
        ctx = await browsing._ctx_for(name, headless=True)
        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        try:
            await browsing._goto(page, body.url)
        except browsing.PageUnavailable as e:
            return {"ok": False, "message": e.detail}
        except HTTPException:
            raise
        except Exception as e:  # nothing to show, so do not ring the phone
            return {"ok": False, "message": f"Could not open {body.url}: {str(e).splitlines()[0]}"}
        browsing._touch(name, body.url)
        return _run_handoff(name, body, origin, page, channel)
    finally:
        _handoff_starting.discard(name)


def _run_handoff(name: str, body: SignInIn, origin: str, page, channel) -> dict:
    """Ring the phone and start the stream. No awaits: the slot passes from "starting" to "live" in one step."""
    from agent_auth import handoff
    from agent_auth.approvals.models import AgentInfo

    broker = core._broker()
    budget = getattr(broker, "budget", None)
    if budget is not None and (why := budget.spend(origin)):
        return {"ok": False, "message": f"{why[0].upper()}{why[1:]}. Do not retry; tell the user."}
    signed, stream_private = handoff.build_request(
        broker_id=broker.broker_id,
        key=broker.key,
        origin=origin,
        session=name,
        reason=body.reason or "The agent needs you to sign in.",
        agent=AgentInfo(client=browsing._who(body.client), session=name),
        answer_within_s=broker.policy.answer_within_s,
    )

    async def go() -> str:
        try:
            outcome = await handoff.run(
                signed=signed,
                stream_private=stream_private,
                channel=channel,
                devices=broker.devices,
                screen=handoff.PageScreen(page),
                may_approve=broker.policy.may_approve,
                audit=broker.audit,
            )
            if outcome in ("denied", "rejected"):
                _handoff_quiet[origin] = time.time() + HANDOFF_COOLDOWN_S
            if outcome == "timeout" and budget is not None:
                budget.unanswered(origin)
            return outcome
        except Exception as e:  # the relay went away, the page closed: end quietly
            broker.audit.append("handoff.failed", request_id=signed.request.id, error=type(e).__name__)
            return "failed"

    handoffs[name] = asyncio.create_task(go())
    return {
        "ok": True,
        "message": (
            f"Sent '{name}' at {body.url} to the user's approver app. They approve there, then sign in by "
            "hand on their phone. When they say they are done, call complete_sign_in. Never ask for their password."
        ),
    }


def _handoff_live(name: str) -> bool:
    task = handoffs.get(name)
    return task is not None and not task.done()


class BrowseIn(BaseModel):
    url: str | None = None


class LoginIn(BaseModel):
    url: str
    account: str | None = None
    reason: str = ""
    client: str = "unknown"


@core.app.get("/grants")
async def grants():
    """Approvals still standing: what the agent may do without a new prompt."""
    return {"grants": core._broker().approvals.standing() if core._broker_state is not None else []}


@core.app.post("/grants/revoke")
async def revoke_grants():
    """End every standing approval now, instead of waiting for it to run out."""
    return {"revoked": core._broker().approvals.revoke_all() if core._broker_state is not None else 0}


@core.app.get("/sessions")
async def list_sessions():
    data = browsing._meta()
    return {
        "sessions": [
            {
                "name": n,
                **row,
                "open": n in browsing.live,
                "signing_in": n in browsing.headed,
            }
            for n, row in data.items()
        ]
    }


@core.app.post("/sessions/{name}/sign-in")
async def sign_in(name: str, body: SignInIn):
    name = browsing._check_name(name)
    body.url = browsing._web_url(body.url)
    core._refuse_blocked(body.url)
    with browsing._holding(name, "opening a sign-in"):
        if browsing._windows_unavailable():
            return await _start_handoff(name, body)
        ctx = await browsing._ctx_for(name, headless=False)
        page = await browsing._page_for(ctx)
        await browsing._goto(page, body.url)
        browsing._touch(name, body.url)
    which = browsing.active_channel
    extra = "" if browsing.ISOLATED else " This is the browser you attached with AGENT_AUTH_CDP."
    return {
        "ok": True,
        "message": (
            f"Opened {which} for '{name}' at {body.url}.{extra} "
            "When the page is signed in, call complete_sign_in. Never ask for their password."
        ),
    }


@core.app.post("/sessions/{name}/complete")
async def complete(name: str):
    name = browsing._check_name(name)
    browsing._refuse_busy(name)
    if _handoff_live(name):
        handoffs.pop(name).cancel()  # whatever was signed in so far is what counts
    if name not in browsing.live and browsing.system_ctx is None:
        raise HTTPException(400, "no browser is open for this session; call sign_in first")
    ctx = browsing.live.get(name) or browsing.system_ctx
    if ctx is None:
        raise HTTPException(400, "no browser is open for this session; call sign_in first")
    cookies = await ctx.cookies()
    if browsing.ISOLATED:
        await browsing._close(name)
        reuse = "The window is closed; browse will reopen this isolated profile."
    else:
        browsing.headed.discard(name)
        reuse = "Your browser stays open so follow-up browse uses the same logged-in profile."
    browsing._touch(name)
    hosts = sorted({c.get("domain", "") for c in cookies})
    return {
        "ok": True,
        "cookie_count": len(cookies),
        "domains": hosts,
        "message": f"Session '{name}' ready ({len(cookies)} cookies). {reuse}",
    }


@core.app.post("/sessions/{name}/browse")
async def browse(name: str, body: BrowseIn):
    name = browsing._check_name(name)
    if _handoff_live(name):
        # The user is typing into this page on their phone. The agent reads it afterwards, not during.
        return {"ok": False, "message": f"The user is signing in to '{name}' on their approver app. Wait, then call complete_sign_in."}
    meta = browsing._meta()
    url = body.url or (meta.get(name) or {}).get("url")
    if not url:
        raise HTTPException(400, "pass url, or sign_in first so a default url is stored")
    url = browsing._web_url(url)
    if core._broker_state is not None or (HOME / "policy.toml").exists():
        core._refuse_blocked(url)
    with browsing._holding(name, "another page load"):
        if name in browsing.live:
            ctx = browsing.live[name]
        elif browsing.system_ctx is not None:
            ctx = browsing.system_ctx
        else:
            ctx = await browsing._ctx_for(name, headless=browsing.ISOLATED)
        page = await browsing._page_for(ctx)
        from agent_auth.auth import settle

        await browsing._goto(page, url)
        await settle.drawn(page)
        await browsing._still_web(page)
        browsing._touch(name, url)
        return await _read_page(name, page)


_LOGIN_PATH = re.compile(r"/(sign-in|login)(/|$|\.)", re.I)


async def _read_page(name: str, page) -> dict:
    # The path only: `?next=/login` on an ordinary page is not a login wall.
    if _LOGIN_PATH.search(urlsplit(page.url).path):
        return {
            "ok": False,
            "login_required": True,
            "url": page.url,
            "text": (
                f"LOGIN_REQUIRED at {page.url}. Call sign_in for '{name}', "
                "wait for the user to finish, then complete_sign_in."
            ),
        }
    text = await page.inner_text("body")
    return {"ok": True, "url": page.url, "text": text[:12000]}


@core.app.delete("/sessions/{name}")
async def revoke(name: str):
    name = browsing._check_name(name)
    # The agent may not pull a session out from under a login. The owner can:
    # the approver apps' revoke goes to _revoke directly.
    browsing._refuse_busy(name)
    return await _revoke(name)


async def _revoke(name: str) -> dict:
    if _handoff_live(name):
        handoffs.pop(name).cancel()
    await browsing._close(name)
    data = browsing._meta()
    data.pop(name, None)
    browsing._save_meta(data)
    if browsing.ISOLATED:
        shutil.rmtree(browsing._profile(name), ignore_errors=True)
    return {"ok": True, "message": f"revoked '{name}'"}


@core.app.post("/sessions/{name}/login")
async def login(name: str, body: LoginIn, request: Request):
    return await callers._while_agent_waits(request, logins._for_the_account_chosen(partial(_login, name), body))


async def _login(name: str, body: LoginIn):
    """Open the page and get past its login wall without the agent seeing a secret.

    Falls back to the human hand-off (sign_in / complete_sign_in) whenever the
    broker has nothing stored, policy forbids automation, or the phone says no.
    """
    from agent_auth.approvals.models import AgentInfo
    from agent_auth.policy.engine import origin_of
    from agent_auth.vault.base import Account

    name = browsing._check_name(name)
    body.url = browsing._web_url(body.url)
    core._refuse_blocked(body.url)
    if _handoff_live(name):
        return {"status": "needs_human", "detail": f"The user is signing in to '{name}' on their approver app. Wait for them."}
    origin = origin_of(body.url)

    broker = core._broker()
    candidates = broker.vault.accounts(origin)
    if body.account:
        candidates = [a for a in candidates if a.label == body.account]
    several = len(candidates) > 1
    if several:
        chosen = logins._one_of(candidates, None)
        if chosen is None:
            labels = ", ".join(a.label for a in candidates)
            return {"status": "needs_choice", "detail": f"several accounts for {origin}: {labels}. {logins.CHOOSE}."}
        candidates = [chosen]
    # No stored account still gets a pass through the orchestrator: it may
    # already be signed in, and if not the answer is a clean human hand-off.
    account = candidates[0] if candidates else Account(origin=origin, label=body.account or "default")

    with browsing._holding(name, "a sign-in", secret=True):
        ctx = await browsing._ctx_for(name, headless=browsing._login_headless())
        page = await browsing._page_for(ctx, fresh=True)
        await browsing._goto(page, logins._sign_in_page(origin, body.url))
        browsing._touch(name, body.url)

        outcome = await broker.orchestrator.login(
            session=name,
            page=page,
            account=account,
            agent=AgentInfo(client=browsing._who(body.client), session=name),
            reason=logins._page_note(origin, body.url, body.reason),
        )
        if outcome.status == "signed_in":
            browsing.headed.discard(name)
            # Remember where the login ended up, not the login page it started on,
            # so the next `browse` without a URL does not walk back into the wall.
            if urlsplit(page.url).scheme in ("https", "http"):
                browsing._touch(name, page.url)
    result = outcome.as_dict()
    if outcome.steps or outcome.status != "signed_in":
        result.update(account=account.label, by_default=several)
    elif len(broker.vault.accounts(origin)) > 1:
        # Nothing was asked and nothing used, so which account it is is not known here.
        result["detail"] = (f"{outcome.detail}, perhaps with another account than “{account.label}”: this session was signed in before. "
                            "To be sure of the account, use a new session name")
    if outcome.status != "signed_in" and not candidates and (near := logins._stored_nearby(origin)):
        result["detail"] = f"{(result.get('detail') or 'nothing is stored for this address').rstrip('.')}{near}."
    if outcome.status == "needs_human" and browsing._windows_unavailable():
        # sign_in will not open a window here; it sends the page to the approver app.
        result["detail"] = (
            f"{result.get('detail') or ''} Call sign_in: the page will open on the user's approver app, "
            "where they can sign in by hand."
        ).strip()
    return result

"""Signing in with agent-auth's own browser and handing the session, sealed, to the extension."""

from __future__ import annotations

import asyncio
import shutil
import time
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from fastapi import HTTPException, Request
from pydantic import BaseModel

from agent_auth.daemon import browsing, callers, core, logins


class SessionIn(BaseModel):
    url: str
    browser: dict
    agent_request: str
    tab_title: str = ""
    fields: dict | None = None  # what the page in the tab calls the boxes the agent pointed out
    private_window: bool = False  # this extension can go on in a window of its own where our browser is turned away
    window_open: bool = False  # and the owner has allowed that window in Chrome


@core.app.post("/browser/session")
async def browser_session(body: SessionIn, request: Request):
    return await callers._while_chrome_waits(request, body.agent_request, _browser_session(body))


async def _browser_session(body: SessionIn):
    """The extension collecting a hand-over: phone approval, sign-in in the broker's own browser, sealed session back."""
    import secrets as _secrets

    from pydantic import ValidationError

    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import FillBrowser

    origin, site = logins._fill_site(body.url)
    if not site.fill_in_browser or not site.agent_session:
        return {"status": "off", "detail": f"signing in your Chrome is off for {origin}"}
    try:
        browser = FillBrowser.model_validate(body.browser)
    except ValidationError as e:
        raise HTTPException(400, "malformed request") from e
    broker = core._broker()
    try:
        wish = broker.agent_fills.claim_session(body.agent_request, origin)
        broker.agent_fills.check_key(wish, browser.enc_public_key)
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        broker.agent_fills.finish(wish.id, status, detail)
        return {"status": status, "detail": detail}

    if wish.login_origin:
        return _turned_away(body, wish, f"The login is stored for {wish.login_origin}, and the sign-in form is on {origin}. agent-auth's own "
                            "browser signs in only at the address a login is stored for. The phone was not asked. fill_in_my_browser "
                            "can use it on that page: the user's phone then asks whether to link the two addresses.", ended)
    account = next((a for a in broker.vault.accounts(origin) if a.label == wish.account), None)
    methods = logins._session_methods(site, account) if account else []
    if not methods:
        return ended("refused", f"nothing agent-auth can sign in with is stored for {origin} [{wish.account}]")
    from agent_auth.approvals.models import Method

    window = body.private_window and body.window_open and not wish.guard and site.agent_fill and Method.PASSWORD in methods and Method.PASSKEY not in methods
    if window and origin in broker.turned_away:
        # Asking for this first would cost the owner an approval, or everyone a wait, and end in the same place. Only with
        # the window to go on in: without it this is the one way that keeps the password out of the agent's Chrome.
        return _turned_away(body, wish, "Lately this site did not take a sign-in made in agent-auth's own browser, so that was not tried again. The phone "
                            'was not asked. Use fill_in_my_browser with fill="login" on the page that shows the form.', ended)
    # Sign in inside a profile made for this and thrown away after, so the
    # session ends up in one place: the Chrome it was approved for.
    name = "handover-" + _secrets.token_hex(6)
    starting = asyncio.create_task(browsing._ctx_for(name, headless=True))
    try:
        return await _hand_over(body, broker, wish, origin, account, methods, browser, name, starting, ended)
    finally:
        # Not awaited here: after a Deny nobody should wait for a browser to start.
        task = asyncio.create_task(_throw_away(name, starting))
        _tidying.add(task)
        task.add_done_callback(_tidying.discard)


_tidying: set[asyncio.Task] = set()
STALE_FORM_S = 120  # a sign-in page older than this is loaded again: its form's token may have run out
REFUSALS = (401, 403, 429, 503)  # what sites answer a browser they do not want
LASTING = (401, 403)  # and of these, what is not over in a moment
REFUSED = ("The site seems to turn agent-auth's own browser away, which it does not try to get around. Do not retry; use ")


def _what_it_saw(status: int | None) -> str:
    """How the server answered agent-auth's own browser, for an error message. Not the page's title: this is also shown
    on agent-auth's own page, where an agent may take it for ours."""
    return f" (the site answered HTTP {status})" if status else ""


async def _throw_away(name: str, starting: asyncio.Task) -> None:
    await asyncio.wait([starting])
    if not starting.cancelled():
        starting.exception()  # reported already, if anyone was still waiting for it
    await browsing._close(name)
    await asyncio.to_thread(shutil.rmtree, browsing._profile(name), ignore_errors=True)


async def _hand_over(body: SessionIn, broker, wish, origin: str, account, methods, browser, name: str, starting, ended) -> dict:
    # Look first, ring second: an approval for a page that cannot be signed in on is wasted. But a browser that
    # is slow to start (the first time after an install) starts while the person answers.
    named = _named(origin, wish, body.fields)
    looking = asyncio.create_task(_look_at_sign_in(broker, origin, account, logins._sign_in_page(origin, wish.url), starting, named))
    try:
        await asyncio.wait({looking}, timeout=LOOK_FIRST_S)
        if looking.done() and (trouble := looking.result().trouble):
            wish.for_sure = looking.result().status in LASTING
            return _turned_away(body, wish, f"{trouble} The phone was not asked.", ended)
        return await _hand_over_after_look(body, broker, wish, origin, account, methods, browser, name, looking, ended)
    finally:
        looking.cancel()
        await asyncio.gather(looking, return_exceptions=True)


def _turned_away(body: SessionIn, wish, detail: str, ended) -> dict:
    """Our own browser cannot do it. An extension that can still try (background.js, signInPrivately) is told, and the
    request stays open for that; otherwise it ends here. Not in a guarded Chrome: its agent can look into every window."""
    if body.private_window and not wish.guard:
        wish.may_go_private = True
        return {"status": "turned_away", "detail": detail}
    return ended("failed", detail)


LOOK_FIRST_S = 15  # how long the phone waits for that look


@dataclass
class _Look:
    """The sign-in page as agent-auth's own browser got it, or why it is no use."""

    ctx: Any = None
    page: Any = None
    url: str = ""
    status: int | None = None
    trouble: str = ""
    named: Any = None  # the boxes the agent pointed out, found fit here too
    at: float = field(default_factory=time.monotonic)


def _named(origin: str, wish, told: dict | None):
    """The boxes the agent pointed out, with what the page in the tab calls them; None if it named none."""
    from agent_auth.approvals.fill import page_fields
    from agent_auth.auth.named_fields import NamedFields

    if not wish.fields or page_fields(told) is None:
        return None
    return NamedFields(origin, wish.fields, [{"what": str(p.get("what")), "label": str(p.get("label"))} for p in told["parts"] if isinstance(p, dict)])


def _named_note(wish, told: dict | None) -> str:
    """For the reason on the phone, where a hand-over has no other place for it: other boxes than the rules would take."""
    from agent_auth.approvals.fill import page_fields

    told = page_fields(told) if wish.fields else None
    if told is None or not told.differs:
        return ""
    parts = ", ".join(f"{p.what} “{logins._no_note(logins._short(p.label, 24))}”" for p in told.parts)
    return f"[NOT the boxes agent-auth would use: {parts}]"


async def _look_at_sign_in(broker, origin: str, account, url: str, starting, named=None) -> _Look:
    """Open the page where the sign-in would start, in the empty profile made for it, and see that it can.

    Done before the phone has said yes, as `login` does. It gives an agent
    nothing it could not have: one page of a site with a stored login, with
    nobody signed in and nothing typed, which it can open itself.
    """
    try:
        ctx = await asyncio.shield(starting)
        page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        status = await browsing._goto(page, url)
        if named is not None and account.has_password and await named.found(page) is not None:
            return _Look(ctx, page, url, status, named=named)
        obstacle = await broker.orchestrator.obstacle(page, account)
        if obstacle is None:
            return _Look(ctx, page, url, status)
        saw = _what_it_saw(status)
        broker.audit.append("handover.no_form", origin=origin, account=account.label, why=obstacle, http=status)
        advice = REFUSED if status in REFUSALS else "Give the address of the sign-in page itself, or use "
        return _Look(status=status, trouble=f"agent-auth cannot sign in at that address in its own browser: {obstacle}{saw}. {advice}"
                     "fill_in_my_browser on the page that shows the form.")
    except HTTPException as e:  # also: no browser to sign in with
        why = "" if not getattr(e, "dropped", False) else (
            " The site broke the connection off twice. Some sites do that to agent-auth's own browser, which it does not try to get around.")
        return _Look(trouble=f"agent-auth could not open that page in its own browser: {str(e.detail).rstrip('.')}.{why}")
    except Exception as e:  # the browser, the network, the site
        return _Look(trouble=f"agent-auth could not open that page in its own browser ({type(e).__name__}).")


async def _put_step(broker, wish, origin: str, account, browser, tab_title: str, page, found, again: bool):
    """Put one step of a hand-over to the owner's phone, as the page in agent-auth's own browser words it.

    What they type is sealed to a key made here for this one question, so it is opened in this process and goes into
    that browser: neither the person's Chrome nor an agent that drives it sees it.
    """
    import secrets as _secrets

    from cryptography.hazmat.primitives.asymmetric import ec

    from agent_auth import sealed
    from agent_auth.approvals.canonical import b64u_encode
    from agent_auth.approvals.fill import FillDenied, FillError, FillPicked, FillTextInstead, page_ask
    from agent_auth.approvals.models import FillBrowser, Method, PageAsk, TextOffer
    from agent_auth.approvals.service import ApprovalDenied, ApprovalUnavailable
    from agent_auth.auth import ask_for_text
    from agent_auth.auth.page_step import NotAsked, Said

    at, ask = found.at, page_ask(found.ask)
    if ask is None:
        raise NotAsked("more than a request may hold")
    if logins._refused_for(at) or not all(broker.policy.for_origin(o).allows(Method.OTP) for o in (origin, at)):
        raise NotAsked(f"the owner's rules keep {at} from asking for anything typed")
    link = None
    if at != origin:
        ready = broker.links is not None and broker.links.covers(origin, at, password=False)
        link = broker.links.scope(origin, at) if ready else "ask"
    key = ec.generate_private_key(ec.SECP256R1())
    ours = FillBrowser(enc_public_key=sealed.public_key(key), nonce=b64u_encode(_secrets.token_bytes(16)), code=browser.code)
    # The text option goes along by itself as well: an app from before it could show a page's own words asks for that.
    offer = await ask_for_text.offered(page, origin) if at == origin and ask["choices"] and not ask["inputs"] else None
    broker.agent_fills.longer(wish)
    try:
        signed, decision = await broker.fills.fill(
            origin=at, account=account.label, methods=[Method.OTP], browser=ours, keys=[], asked_by="agent",
            reason=f"[in agent-auth's own browser] {logins._no_note(wish.reason)}", tab_title=await _title(page), follows=True,
            login_origin=origin if link else None, link=link, again=again, ask=PageAsk(**ask), own_browser=True,
            can_text=bool(offer), text_offer=TextOffer(button=offer["button"][:80], says=offer["says"][:500]) if offer else None,
        )
    except FillTextInstead:
        way = ask_for_text.Way(agreed=offer)
        if await _have_it_texted(broker, wish, origin, account, browser, tab_title, page, way):
            return Said(texted=True)
        raise ApprovalUnavailable("the site's text option could not be used")
    except FillPicked as e:
        return Said(picked=e.picked)
    except FillDenied as e:
        raise ApprovalDenied(str(e)) from e
    except FillError as e:
        raise ApprovalUnavailable(str(e)) from e
    if link == "ask" and decision.link:
        broker.links.add(origin, at, decision.link, decision.device_id)
    if not ask["inputs"]:
        return Said(done=True)
    info = sealed.fill_otp_info(signed.request.id)
    try:
        boxes = {a.id: a.box for a in decision.answers} if decision.answers else {ask["inputs"][0]["id"]: decision.otp}
        return Said(answers={i: sealed.open_box(key, sealed.SealedBox(epk=b.epk, ct=b.ct), info).decode() for i, b in boxes.items()})
    except (sealed.OpenError, UnicodeDecodeError) as e:
        raise ApprovalUnavailable("the answer from the phone could not be opened") from e


async def _title(page) -> str:
    try:
        return (await asyncio.wait_for(page.title(), 3))[:120]
    except Exception:
        return ""


async def _have_it_texted(broker, wish, origin: str, account, browser, tab_title: str, page, way=None) -> bool:
    """The site asks how to send a code. Show the owner what it offers and, if they say so, have it texted.

    All of it happens in agent-auth's own browser, and so does typing the code later: nothing that drives the
    person's Chrome can see it. The question is the one a fill in Chrome asks ("text me instead"), so the phone
    shows the site's own words, and nothing is released with the answer.
    """
    from agent_auth.approvals.fill import FillDenied, FillError, FillTextInstead
    from agent_auth.approvals.models import Method, TextOffer
    from agent_auth.approvals.service import ApprovalDenied, ApprovalUnavailable
    from agent_auth.approvals.agent_fill import MOST_OFFERS
    from agent_auth.auth import ask_for_text

    if not broker.policy.for_origin(origin).allows(Method.OTP):
        return False
    way = way or ask_for_text.Way()
    for _ in range(MOST_OFFERS):  # a page may want more than one thing pressed, and the owner sees each
        offer = await ask_for_text.work(page, origin, way)
        if not offer:
            return offer is not None and way.sent
        try:
            await broker.fills.fill(
                origin=origin, account=account.label, methods=[Method.OTP], browser=browser, keys=[], asked_by="agent",
                reason=wish.reason, tab_title=tab_title, follows=True, can_text=True,
                text_offer=TextOffer(button=offer["button"][:80], says=offer["says"][:500]),
            )
            return False  # answered with something else than "have it texted": there is no code yet
        except FillTextInstead:
            way.agreed = offer
        except FillDenied as e:
            raise ApprovalDenied(str(e)) from e
        except FillError as e:
            raise ApprovalUnavailable(str(e)) from e
    return await ask_for_text.work(page, origin, way) == {}


async def _hand_over_after_look(
    body: SessionIn, broker, wish, origin: str, account, methods, browser, name: str, looking: asyncio.Task, ended
) -> dict:
    from agent_auth.approvals import handover
    from agent_auth.approvals.fill import FillDenied, FillError, FillRejected
    from agent_auth.approvals.models import AgentInfo, Method
    from agent_auth.auth import ask_for_text
    from agent_auth.auth.detect import calls_answered, looks_signed_in
    from agent_auth.auth.page_step import Steps

    try:
        pending, decision, grant = await broker.handovers.approve(
            origin=origin,
            account=account.label,
            methods=methods,
            browser=browser,
            keys=broker.vault.key_requests(origin, account.label, methods),
            asked_by="agent",
            asked_on=wish.asked_on,
            reason=" ".join(x for x in (logins._page_note(origin, wish.url, ""), _named_note(wish, body.fields), logins._no_note(wish.reason)) if x),
            tab_title=body.tab_title,
            also_from=callers._page_budget(wish),
        )
    except FillDenied as e:
        return ended("denied", str(e))
    except FillRejected as e:
        return ended("rejected", str(e))
    except FillError as e:
        return ended("unavailable", str(e))

    broker.agent_fills.goes_on(wish)
    if wish.gone.is_set():
        # Closed in the last moment before the answer: nobody could receive the session.
        grant.keys.clear()
        return {"status": "unavailable", "detail": "the browser that asked has closed"}

    try:
        look = await looking
        if look.trouble:
            wish.for_sure = look.status in LASTING
            return _turned_away(body, wish, look.trouble, ended)
        ctx, page, status = look.ctx, look.page, look.status
        if time.monotonic() - look.at > STALE_FORM_S:
            status = await browsing._goto(page, look.url)  # its form may no longer be accepted
        outcome = await broker.orchestrator.login(
            session=name,
            page=page,
            account=account,
            agent=AgentInfo(client="chrome-extension", session=name),
            reason=wish.reason,
            grants=[grant],
            have_it_texted=partial(_have_it_texted, broker, wish, origin, account, browser, body.tab_title),
            ask_owner=Steps(partial(_put_step, broker, wish, origin, account, browser, body.tab_title, page)),
            named=look.named,
        )
        if outcome.status == "signed_in" and not outcome.steps:
            # A profile made a moment ago is signed in nowhere. "Nothing asks for a login" means the
            # form was not found (in a frame, or at another address), and there is no session to give.
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="no_form")
            saw = _what_it_saw(status)
            return _turned_away(body, wish, f"agent-auth found no sign-in form at that address in its own browser{saw}. Give the "
                                "address of the sign-in page itself, or use fill_in_my_browser on the page that shows the form.", ended)
        # In front of a second step there is a half-finished session, and it is handed over: the person can then
        # finish in their own tab. It is not called signed in; the extension looks at the page and says what it asks.
        if outcome.status in ("denied", "no_answer", "unavailable"):
            # The owner's answer to a later question of this sign-in, or none.
            from agent_auth.policy.budget import cut_off

            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why=outcome.status)
            return ended(outcome.status, f"The site took the login and then wanted {'something more' if outcome.asked else 'a code'}, but {cut_off(outcome.detail).rstrip('.')}. It is not signed in.")
        half = outcome.second_step and any(step.endswith(":advanced") for step in outcome.steps)
        if outcome.status != "signed_in" and not half:
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why=outcome.status)
            if outcome.wants:
                return ended("failed", f"Not signed in: in agent-auth's own browser the site wants {outcome.wants}. Tell the user. Trying again will most likely end the same way")
            return ended("failed", f"agent-auth could not sign in in its own browser ({outcome.status}): {outcome.detail}")
        if await ask_for_text.broken(page):
            broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="error_page")
            return ended("failed", "The login was sent, and the site then showed an error page, so it is most likely not signed in. "
                         "The login itself may be right. Do not try again by yourself: tell the user, and ask")
        from agent_auth.policy.engine import origin_of

        # Not where the sign-in ended on another address: the tab then opens a page that our browser never saw.
        calls = await calls_answered(page) if not half and origin_of(page.url) == origin and await looks_signed_in(page) else None

        landed = page.url if origin_of(page.url) == origin else origin + "/"
        # What that browser would send to the approved origin, and nothing it holds for anywhere else.
        cookies = handover.pick_cookies(await ctx.cookies([origin + "/", landed]))
        # Some sites keep the session in localStorage instead. Read only while the page is the approved site's.
        storage = []
        if origin_of(page.url) == origin:
            # Asked inside the page too: it may have moved on since the line above.
            storage = handover.pick_storage(await page.evaluate("(o) => location.origin === o ? Object.entries(localStorage) : []", origin))
        if not cookies and not storage:
            return ended("failed", "the sign-in left no session to hand over; this site needs the fill instead")
        if Method.PASSWORD in methods:
            login = broker.vault.unlock(origin, account.label, [Method.PASSWORD], grant.keys).password
            if login and handover.carries([landed, *(c["value"] for c in cookies), *(x for pair in storage for x in pair)], login.password.reveal()):
                broker.audit.append("handover.failed", request_id=grant.request_id, origin=origin, why="keeps_password")
                return ended("failed", "The sign-in worked, but this site keeps the password itself in what would be handed over, where the agent "
                             "could read it, so it was thrown away. Nothing is signed in. Tell the user")
        try:
            box = handover.seal_session(pending, cookies, landed, storage)
        except FillRejected as e:
            return ended("failed", str(e))
    except HTTPException as e:  # e.g. no browser to sign in with
        return ended("failed", f"agent-auth could not sign in in its own browser: {e.detail}")
    except Exception as e:  # the browser, the network, the site
        return ended("failed", f"the sign-in in agent-auth's own browser did not complete: {type(e).__name__}")
    finally:
        grant.keys.clear()
    broker.audit.append("handover.sealed", request_id=grant.request_id, origin=origin, cookies=len(cookies), second_step=half)
    wish.may_go_private = wish.for_sure = True  # if it comes to that: the site did not take this session from another browser
    # The agent hears the end from the extension, once the session is in Chrome.
    return {
        "status": "approved",
        "request": pending.signed.request.model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
        "session": box.model_dump(),
        "second_step": half,
        "signed_in_after_calls": calls,  # our own browser saw the page finish: once the tab has had as many answers, it need not be watched as long
        "wants": outcome.wants if half else "",
        "site": logins._site_name(origin),
    }

"""The extension's side of what the agent asked for: it picks the request up, says how far it got, and how it ended."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from pydantic import BaseModel

from agent_auth.daemon import callers, core, logins

_AGENT_DONE = {"filled", "nothing_filled", "wrong_tab", "not_allowed", "failed", "signed_in", "not_accepted", "text_me", "second_step_needed", "unconfirmed"}


@core.app.get("/browser/agent-fill/next")
async def browser_agent_fill_next(request: Request, wait: float = 25.0, listener: str = "", name: str = "", guard: str = "", version: str | None = None, developer: str = ""):
    """The extension's long poll: the agent's request to act on, if one arrives. Labels only.

    `extension` in the answer is the version of its files on this computer, so
    that it can reload itself after an update.
    """
    from agent_auth import updates

    fills = core._broker().agent_fills
    if version is not None:
        fills.heard_version(name, version, developer)
    wish = await callers._while_chrome_waits(
        request, None, fills.next(max(0.0, min(wait, 25.0)), listener[:64], name, guard), late=lambda w: w and fills.put_back(w)
    )
    if isinstance(wish, dict):
        wish = None  # that Chrome has closed; whatever this answers, nobody reads it
    return {"status": "ok", "wish": wish.public() if wish else None, "extension": updates.extension_version()}


class AgentFillStep(BaseModel):
    id: str
    url: str
    again: bool = False  # the page did not take the code, or wants a second one
    ask: dict | None = None  # what the page wants at this step, in its own words
    sent: bool = False  # the way the owner just chose has the site send a code
    offer: dict | None = None  # the site can text a code: its button for that, and what it says beside it
    notice: bool = False  # private window, before the login: `ask` is what stands before the form; without `ask`, it is gone


@core.app.post("/browser/agent-fill/step")
async def browser_agent_fill_step(body: AgentFillStep):
    """The password is in and the page, maybe on another address of the site, asks for a code: go on with that.

    So that the person is asked at once, and the agent does not have to look
    at the page in between and ask again. Answers with what to ask the phone
    for: the stored authenticator code, or one typed there (a texted one).
    Called again once the site was told to text a code, if that was the owner's answer.
    """
    from agent_auth.approvals.agent_fill import MOST_MOVES, AgentFillRefused
    from agent_auth.approvals.fill import page_ask, plain
    from agent_auth.approvals.models import Method
    from agent_auth.policy.same_site import same_site

    core._refuse_blocked(body.url)
    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None:
        return {"status": "refused", "detail": "no such request from the agent is waiting"}
    stored_for = wish.login_origin or wish.origin
    if origin != wish.origin and not same_site(stored_for, origin):
        return {"status": "refused", "detail": f"{origin} is another site than the login's"}
    if logins._refused_for(origin):
        return {"status": "off", "detail": f"the agent may not ask for fills on {origin}"}
    login = next((a for a in broker.vault.accounts(stored_for) if a.label == wish.account), None)
    offer = None
    if body.offer is not None:
        offer = {k: plain(str(body.offer.get(k) or ""))[:most] for k, most in (("button", 80), ("says", 500))}
    ask = None
    if body.ask is not None and (ask := page_ask(body.ask)) is None:
        return {"status": "refused", "detail": "nothing on that page can be put to the owner"}
    if wish.in_open_tab and (ask is None or ask["inputs"]):
        return {"status": "refused", "detail": callers.NOT_IN_AN_OPEN_TAB, "final": True}
    if body.notice:
        if origin != wish.origin or not site.allows(Method.OTP):
            return {"status": "off", "detail": f"the owner's rules keep {origin} from asking for anything but the login"}
        try:
            return {"status": "ok", "methods": broker.agent_fills.notice(body.id, ask).methods}
        except AgentFillRefused as e:
            return {"status": e.status, "detail": str(e)}
    if wish.moves > MOST_MOVES:
        return {"status": "refused", "detail": "What the site shows kept changing before the user could answer, and the phone was not asked once more", "final": True}
    home = broker.policy.for_origin(stored_for)
    # A second try is typed, or worked out by the phone: the stored code was just turned down.
    has_seed = not body.again and not wish.to_text and offer is None and ask is None and not body.sent and login is not None and login.has_totp
    method = next((m for m, able in ((Method.TOTP, has_seed), (Method.OTP, True)) if able and site.allows(m) and home.allows(m)), None)
    if method is None and not wish.to_text and offer is None and logins._phone_answers(site, login) and logins._phone_answers(home, login):
        method = Method.OTP  # texted codes are off here, but this one is the authenticator's
    if method is None or (origin != stored_for and broker.links is None):
        return {"status": "refused", "detail": f"policy does not allow codes on {origin}"}
    try:
        broker.agent_fills.next_step(body.id, origin, [method.value], stored_for if origin != stored_for else "", offer, body.again, ask, body.sent)
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    return {"status": "ok", "methods": [method.value]}


class AgentFillWindow(BaseModel):
    id: str
    url: str  # the page of the site that is open in Chrome and has the form
    allowed: bool = False  # Chrome lets the extension do it: go ahead, and not only "may I?"
    instead: bool = False  # begun already, but that address shows a new visitor no form: this one, which leads there


@core.app.post("/browser/agent-fill/window")
async def browser_agent_fill_window(body: AgentFillWindow):
    """A hand-over that our own browser cannot do. May the extension sign in in its private window instead?

    The password then enters the owner's Chrome, so what they allow of fills counts, and the phone is asked for it.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method

    core._refuse_blocked(body.url)
    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None or wish.origin != origin or wish.guard or not wish.may_go_private:
        return {"status": "refused", "detail": "no such request from the agent is waiting"}
    if body.instead:
        if not wish.privately or wish.claimed or site.login_url:
            return {"status": "refused", "detail": "that page cannot be opened instead"}
        wish.form_at = wish.form_at or wish.url
        wish.url = body.url[:2048]  # the phone names the page that was opened, and where that led
        return {"status": "ok"}
    stored_for = wish.login_origin or origin
    home = broker.policy.for_origin(stored_for)
    account = next((a for a in broker.vault.accounts(stored_for) if a.label == wish.account), None)
    closed = logins._refused_for(origin) or logins._refused_for(stored_for) or not home.agent_session or not (site.allows(Method.PASSWORD) and home.allows(Method.PASSWORD))
    if closed or account is None or not account.has_password:
        return {"status": "off", "detail": f"the owner's rules keep the password for {origin} out of this Chrome"}
    if not body.allowed:
        return {"status": "ok", "site": logins._site_name(origin)}  # nothing begins yet: the extension looks whether it can
    if not wish.follows and (budget := callers._page_budget(wish)) and (why := budget.spend(origin)):
        return {"status": "refused", "detail": why}  # the page's own limit, not spent yet if the phone has not rung
    methods = [Method.PASSWORD] + [Method.TOTP] * (account.has_totp and site.allows(Method.TOTP) and home.allows(Method.TOTP))
    page = logins._sign_in_page(origin, body.url)[:2048]
    # The agent names the address our browser looked at. Another one than the tab's says nothing about signing in. With a
    # login stored elsewhere our browser was never there at all.
    same_page = not wish.login_origin and urlsplit(logins._sign_in_page(origin, wish.url)).path == urlsplit(page).path
    wish.url = page
    try:
        broker.agent_fills.in_private(body.id, [m.value for m in methods])
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    # The tab does show the form (background.js, signInPrivately), so it is our browser that the site does not want.
    if same_page:
        broker.turned_away.note(origin, wish.for_sure)
    return {"status": "ok", "methods": [m.value for m in methods], "url": wish.url, "site": logins._site_name(origin)}


class AgentFillFormAt(BaseModel):
    id: str
    url: str  # the page in Chrome that has the form


@core.app.post("/browser/agent-fill/form-at")
async def browser_agent_fill_form_at(body: AgentFillFormAt):
    """The tab with the site's sign-in form is on another of its addresses than the agent named. May it go on there?

    Nothing is linked by this. The phone is asked for that, with both addresses on it, before anything is filled.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method
    from agent_auth.policy.same_site import same_site

    core._refuse_blocked(body.url)
    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    wish = broker.agent_fills.waiting(body.id)
    if wish is None or wish.guard or broker.links is None or not same_site(wish.origin, origin):
        return {"status": "refused", "detail": "that is not another address of the site the agent asked for"}
    account = next((a for a in broker.vault.accounts(wish.origin) if a.label == wish.account), None)
    if account is None or not account.has_password or logins._refused_for(wish.origin) or logins._refused_for(origin) or not site.agent_session or not site.allows(Method.PASSWORD):
        return {"status": "off", "detail": f"the owner's rules keep the password for {wish.origin} from {origin}"}
    try:
        broker.agent_fills.form_is_at(body.id, origin, body.url[:2048], logins._login_methods(site, account))
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}
    return {"status": "ok"}


class AgentFillOpen(BaseModel):
    id: str


@core.app.post("/browser/agent-fill/open")
async def browser_agent_fill_open(body: AgentFillOpen):
    """Whether anybody still waits for this request. Asked just before a session is put into the owner's tab."""
    wish = core._broker().agent_fills.waiting(body.id)
    return {"status": "ok", "open": wish is not None and not wish.outcome.done() and not wish.gone.is_set()}


class AgentFillMoved(BaseModel):
    id: str


@core.app.post("/browser/agent-fill/moved")
async def browser_agent_fill_moved(body: AgentFillMoved):
    """The page went on while the phone was asked about it."""
    return {"status": "ok", "known": core._broker().agent_fills.moved_on(body.id)}


class AgentFillLost(BaseModel):
    id: str


@core.app.post("/browser/agent-fill/lost")
async def browser_agent_fill_lost(body: AgentFillLost):
    """The native host saying that the Chrome which took on this request has closed."""
    return {"status": "ok", "known": core._broker().agent_fills.lost(body.id)}


class AgentFillDone(BaseModel):
    id: str
    status: str
    detail: str = ""


@core.app.post("/browser/agent-fill/done")
async def browser_agent_fill_done(body: AgentFillDone):
    """The extension saying how an agent's request ended. Words for the agent; nothing depends on them."""
    if body.status not in _AGENT_DONE:
        raise HTTPException(400, "unknown status")
    fills = core._broker().agent_fills
    wish = fills.waiting(body.id)
    known = fills.finish(body.id, body.status, body.detail)
    if known and wish is not None:
        wish.gone.set()  # whatever is still being asked or signed in for it stops, and comes off the phone
    if known and wish is not None and wish.kind == "session" and not wish.privately and body.status in ("signed_in", "not_accepted"):
        if body.status == "signed_in":
            core._broker().turned_away.forget(wish.origin)
        else:
            core._broker().turned_away.note(wish.origin, True)
    if known and wish is not None and wish.privately and body.status != "signed_in":
        core._broker().turned_away.forget(wish.origin)  # the other way did not work either: both are tried the next time
    if known and wish is not None and (wish.kind == "session" or wish.privately) and body.status == "signed_in":
        for page in filter(None, (wish.url, wish.form_at)):
            logins._page_worked("{0.scheme}://{0.netloc}".format(urlsplit(page)), page)
    return {"status": "ok", "known": known}

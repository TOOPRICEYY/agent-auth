"""The agent asks for a sign-in in the user's Chrome, by its tool or from agent-auth's own page. The extension does the rest."""

from __future__ import annotations

from typing import ClassVar

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from agent_auth.approvals import ask_page
from agent_auth.daemon import browsing, callers, core, logins

_AGENT_FILL_KINDS = {"password": "password", "login": "password", "code": "totp", "phone_code": "otp", "step": "otp"}


class AgentFillIn(BaseModel):
    asked_on: ClassVar[str] = ""
    url: str
    account: str | None = None
    fill: str = "password"
    reason: str = ""
    browser: str | None = None  # the name of the Chrome the agent is driving; needed where several are linked
    guard: str = ""  # instead of a name: the Chrome this guard started. Only the guard and that Chrome know it
    fields: str = ""  # JSON: the boxes and buttons the agent means, by selector or visible name (approvals/fill.py, agents_fields)


@core.app.post("/browser/agent-fill")
async def browser_agent_fill(body: AgentFillIn, request: Request):
    return await callers._while_agent_waits(request, logins._for_the_account_chosen(_browser_agent_fill, body))


async def _browser_agent_fill(body: AgentFillIn):
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields
    from agent_auth.approvals.models import Method

    try:
        fields = agents_fields(body.fields, body.fill == "step") if body.fields else None
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    core._refuse_blocked(body.url)
    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    where = f'[site."{origin}"] in the agent-auth policy file'
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"The owner turned off filling in Chrome for {origin} (fill_in_browser = false; "
                f"a site is set under {where}). Do not retry; tell the user."}
    if not site.agent_fill:
        return {"status": "off", "detail": f"The owner set agent_fill = false under {where}: the agent may not ask "
                "for fills on this site. Do not retry; tell the user."}
    if body.fill == "passkey":
        return await _agent_passkey(origin, site, body)
    if body.fill not in _AGENT_FILL_KINDS:
        raise HTTPException(400, "fill must be one of: password, login, code, phone_code, step, passkey")
    method = Method(_AGENT_FILL_KINDS[body.fill])
    if not site.allows(method):
        return {"status": "refused", "detail": f"policy does not allow {method.value} on {origin}"}
    sent_out = method is Method.OTP
    login_origin = ""
    if method is Method.OTP and logins._code_may_be_asked(origin):
        stored = broker.vault.accounts(origin)
        one = logins._one_of(stored, None)
        # The phone shows this name as a fact, so it cannot be any words the agent likes.
        labels = [a.label for a in stored]
        if body.account and stored and body.account not in labels:
            return {"status": "refused", "detail": f"no account of that name is stored for {origin}. Stored: {', '.join(labels)}"}
        account = (body.account if stored else None) or (one.label if one else "code only")
        by_default = bool(one) and len(stored) > 1
    else:
        login = logins._login_for(origin, {Method.PASSWORD: "has_password", Method.TOTP: "has_code", Method.OTP: "has_password"}[method], body.account,
                           password=method is Method.PASSWORD)
        if isinstance(login, str):
            return {"status": "refused", "detail": login}
        account, login_origin, by_default = login.account, login.origin, login.by_default
    if method is Method.TOTP and any(a.label == account and not a.has_totp for a in broker.vault.accounts(login_origin or origin)):
        method = Method.OTP  # the seed is on the phone, which answers with the code
    methods = [method.value]
    if body.fill == "login" and site.allows(Method.TOTP) and any(
        a.label == account and a.has_totp for a in broker.vault.accounts(login_origin or origin)
    ):
        methods.append(Method.TOTP.value)  # one approval for both; the phone names both
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=account, methods=methods, reason=body.reason, browser=body.browser, guard=body.guard,
            login_origin=login_origin, sent_out=sent_out, step=body.fill == "step", fields=fields,
        )
        return {**out, "account": account, "by_default": by_default}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


# Session hand-over: the agent asks for the person's Chrome to be signed in,
# and what crosses to that Chrome is a session, never the password. See
# approvals/handover.py.

SESSION_ROOM_S = 210  # on top of the time to answer: the sign-in itself, and the extension applying it


class AgentSessionIn(BaseModel):
    asked_on: ClassVar[str] = ""  # not a field: no caller can set it
    url: str
    account: str | None = None
    reason: str = ""
    browser: str | None = None
    guard: str = ""
    fields: str = ""  # as in AgentFillIn: username, password and button


@core.app.post("/browser/agent-session")
async def browser_agent_session(body: AgentSessionIn, request: Request):
    return await callers._while_agent_waits(request, logins._for_the_account_chosen(_browser_agent_session, body))


async def _session_for_neighbour(origin: str, site, login: logins._Login, body: AgentSessionIn, fields) -> dict:
    """A hand-over with a login that is stored for another address of the site than the one with the form.

    Only through the extension's private window: what the phone is asked there names both addresses, and asks the
    owner to link them if they are not. Our own browser signs in at the address a login is stored for and nowhere else.
    """
    from agent_auth.approvals.agent_fill import AgentFillRefused

    broker = core._broker()
    account = next(a for a in broker.vault.accounts(login.origin) if a.label == login.account)
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=login.account, methods=logins._login_methods(site, account), reason=body.reason,
            kind="session", room_s=SESSION_ROOM_S, browser=body.browser, asked_on=body.asked_on, fields=fields, login_origin=login.origin,
        )
        return {**out, "account": login.account, "by_default": login.by_default}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


async def _browser_agent_session(body: AgentSessionIn):
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields
    from agent_auth.approvals.models import Method

    try:
        fields = agents_fields(body.fields, False) if body.fields else None
        if fields and "code" in fields:
            raise ValueError("`fields` takes username, password and button here; a code is asked for by itself")
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    core._refuse_blocked(body.url)
    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    where = f'[site."{origin}"] in the agent-auth policy file'
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"The owner turned off signing in their Chrome for {origin} (fill_in_browser = false; "
                f"a site is set under {where}). Do not retry; tell the user."}
    if not site.agent_session:
        return {"status": "off", "detail": f"The owner set agent_session = false under {where}. Do not retry; tell the user."}
    if not browsing.ISOLATED:
        return {"status": "unavailable", "detail": "not available while agent-auth is attached to a browser of your own"}
    candidates = [a for a in broker.vault.accounts(origin) if logins._session_methods(site, a)]
    if body.account is not None:
        # With its address: as the phone names it once the request had moved to a neighbouring address.
        candidates = [a for a in candidates if body.account in (a.label, f"{a.label} ({a.origin})")]
    account, several = logins._one_of(candidates, None), len(candidates) > 1
    if not broker.vault.accounts(origin) and not body.guard and site.agent_fill and site.allows(Method.PASSWORD):
        login = logins._login_for(origin, "has_password", body.account, password=True)
        if isinstance(login, logins._Login):
            if not broker.policy.for_origin(login.origin).agent_session:
                return {"status": "off", "detail": f'The login is stored for {login.origin}, and the owner set agent_session = false under '
                        f'[site."{login.origin}"] in the agent-auth policy file. Do not retry; tell the user.'}
            return await _session_for_neighbour(origin, site, login, body, fields)
        if "several logins" in login:
            return {"status": "refused", "detail": login}
    if account is None:
        return {
            "status": "refused",
            "detail": f"nothing agent-auth can sign in with is stored for {origin}"
            + (f" [{body.account}]" if body.account else "")
            + logins._stored_nearby(origin)
            if not candidates
            else f"several accounts are stored for {origin}: {', '.join(a.label for a in candidates)}. {logins.CHOOSE}",
        }
    try:
        out = await broker.agent_fills.ask(
            origin=origin,
            url=body.url,
            account=account.label,
            methods=[m.value for m in logins._session_methods(site, account)],
            reason=body.reason,
            kind="session",
            room_s=SESSION_ROOM_S,
            browser=body.browser, guard=body.guard, asked_on=body.asked_on, fields=fields,
        )
        return {**out, "account": account.label, "by_default": several}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


# A passkey for a page in the person's own Chrome. The page asks
# navigator.credentials.get(); the extension catches that question and brings
# it here; the phone approves an ordinary sign-in (origin, account, passkey);
# the broker signs and hands back the assertion. The private key never leaves
# this process. See auth/webauthn.py.

PASSKEY_ROOM_S = 120


async def _agent_passkey(origin: str, site, body) -> dict:
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import Method

    broker = core._broker()
    if not site.allows(Method.PASSKEY):
        return {"status": "refused", "detail": f"policy does not allow passkeys on {origin}"}
    holding = [a for a in broker.vault.accounts(origin) if a.passkey_rp_ids and body.account in (None, a.label)]
    account, labels = logins._one_of(holding, None), [a.label for a in holding]
    if account is None:
        return {
            "status": "refused",
            "detail": f"no agent passkey is stored for {origin}" + (f" [{body.account}]" if body.account else "")
            + ". Enrol one with `agent-auth passkey add`."
            if not labels
            else f"several accounts have a passkey for {origin}: {', '.join(labels)}. {logins.CHOOSE}",
        }
    try:
        out = await broker.agent_fills.ask(
            origin=origin, url=body.url[:2048], account=account.label, methods=["passkey"], reason=body.reason,
            kind="passkey", room_s=PASSKEY_ROOM_S, button=site.passkey_button, browser=body.browser, guard=body.guard,
            asked_on=body.asked_on,
        )
        return {**out, "account": account.label, "by_default": len(holding) > 1}
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


# The page an agent with nothing but a browser asks from. See approvals/ask_page.py.


@core.app.get(ask_page.PATH)
async def sign_in_page():
    return HTMLResponse(ask_page.HTML, headers=ask_page.HEADERS)


IN_A_GUARDED_CHROME = "This Chrome belongs to a guard: the agent signs in there with the guard's own tool, sign_in_here."


def _page_ways(origin: str) -> list[dict]:
    """The logins that can be used on this site without a secret going into a page, and how. Labels only."""
    from agent_auth.approvals.models import Method

    broker = core._broker()
    site = broker.policy.for_origin(origin)
    if site.blocked or not site.fill_in_browser or broker.agent_fills.blocked(origin):
        return []
    default = broker.defaults.all().get(origin, {}).get("label") if broker.defaults is not None else None
    out = []
    for account in broker.vault.accounts(origin):
        passkey = bool(account.passkey_rp_ids) and site.allows(Method.PASSKEY)
        how = []
        if site.agent_session and browsing.ISOLATED and logins._session_methods(site, account):
            how.append("session")
        if site.agent_fill and passkey:
            how.append("passkey")
        if how and site.agent_fill and site.allows(Method.OTP):
            how.append("step")  # nothing of the login: a choice the page offers, or a yes given elsewhere
        if how:
            out.append({"label": account.label, "how": how})
    if not out and broker.links is not None and site.agent_session and site.agent_fill and browsing.ISOLATED and site.allows(Method.PASSWORD) and not broker.vault.accounts(origin):
        from agent_auth.policy.same_site import same_site

        # Stored for another address of this site. Named with that, as _login_for takes it.
        out = [{"label": f"{a.label} ({a.origin})", "how": ["session"]} for a in broker.vault.accounts()
               if a.has_password and same_site(a.origin, origin) and not logins._refused_for(a.origin) and broker.policy.for_origin(a.origin).agent_session][:8]
    return sorted(out, key=lambda a: a["label"] != default)


class PageSitesIn(BaseModel):
    urls: list[str]
    guard: str = ""


@core.app.post("/browser/page/sites")
async def browser_page_sites(body: PageSitesIn):
    """Of the sites open in that Chrome's tabs, those the page can offer. Never a list of everything stored."""
    if body.guard:
        return {"status": "refused", "detail": IN_A_GUARDED_CHROME}
    sites = {}
    for url in body.urls[:100]:
        try:
            origin, _ = logins._fill_site(url)
        except HTTPException:
            continue  # not an address anything is stored for
        if origin not in sites and (accounts := _page_ways(origin)):
            sites[origin] = accounts
    return {"status": "ok", "sites": [{"origin": o, "accounts": a} for o, a in sites.items()]}


class PageAskIn(AgentSessionIn):
    """A press. The account and the way are named: there is nothing to guess on a page that lists them."""

    asked_on: ClassVar[str] = ask_page.ASKED_ON
    account: str
    browser: str
    how: str


@core.app.post("/browser/page/ask")
async def browser_page_ask(body: PageAskIn, request: Request):
    if body.guard:
        return {"status": "refused", "detail": IN_A_GUARDED_CHROME}
    core._refuse_blocked(body.url)
    origin, _ = logins._fill_site(body.url)
    if body.how not in next((a["how"] for a in _page_ways(origin) if a["label"] == body.account), []):
        return {"status": "refused", "detail": f"that login cannot be used on {origin} from this page"}
    budget = core._broker().page_budget
    if why := budget.refusal(origin):
        return {"status": "unavailable", "detail": f"From this page, {why}. Do not retry; tell the user."}
    out = await callers._while_agent_waits(request, logins._for_the_account_chosen(_browser_page_ask, body))
    if out["status"] == "denied":
        for address in {origin, *core._broker().agent_fills.denied_at}:
            budget.unanswered(address)
    return {"status": out["status"], "detail": ask_page.for_the_page(out.get("detail", ""))}


async def _page_step(origin: str, body: PageAskIn) -> dict:
    """What the tab asks now, put to the owner in its own words. Choices and things done elsewhere only (Wish.in_open_tab)."""
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.fill import agents_fields

    try:
        fields = agents_fields(body.fields, True) if body.fields else None
    except ValueError as e:
        return {"status": "refused", "detail": f"{e}. The phone was not asked."}
    if fields and "boxes" in fields:
        return {"status": "refused", "detail": f"{callers.NOT_IN_AN_OPEN_TAB}. The phone was not asked."}
    try:
        return await core._broker().agent_fills.ask(
            origin=origin, url=body.url[:2048], account=body.account, methods=["otp"], reason=body.reason, browser=body.browser,
            asked_on=body.asked_on, step=True, fields=fields,
        )
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}


async def _browser_page_ask(body: PageAskIn) -> dict:
    if body.how == "session":
        return await _browser_agent_session(body)
    origin, site = logins._fill_site(body.url)
    if body.how == "step":
        return await _page_step(origin, body)
    return await _agent_passkey(origin, site, body)

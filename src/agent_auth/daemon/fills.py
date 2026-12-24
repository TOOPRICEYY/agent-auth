"""The Chrome extension asks for a login to type into its page: it goes to the phone, and comes back sealed.

This and the other files for the extension are reached through `agent-auth native-host`, which Chrome starts for it.
Nothing here returns a secret: an approved fill comes back as boxes sealed to the extension's key and ciphertext that only
that key's holder, given those boxes, can read. See agent_auth/approvals/fill.py.
"""

from __future__ import annotations

import asyncio

from fastapi import HTTPException, Request
from pydantic import BaseModel

from agent_auth.daemon import callers, core, logins


@core.app.get("/browser/accounts")
async def browser_accounts(url: str):
    """What the extension may offer on this page. Labels only."""
    from agent_auth.approvals.models import Method

    origin, site = logins._fill_site(url)
    if not site.fill_in_browser:
        return {
            "origin": origin,
            "enabled": False,
            "detail": f"You turned this off for {origin}. To allow it, open the agent-auth app on your phone: the computer, "
            f"then Sites, find {origin}, and turn on Use in Chrome. (Or change fill_in_browser under "
            f'[site."{origin}"] in the policy file.)',
            "accounts": [],
        }
    # Only what policy allows here is offered: the extension asks for what it
    # is shown, and a request naming a method the site forbids is refused whole.
    stored = ((Method.PASSWORD, "has_password"), (Method.TOTP, "has_totp"))
    otp = ["otp"] if site.allows(Method.OTP) else []
    defaults = getattr(core._broker(), "defaults", None)
    default = defaults.all().get(origin, {}).get("label") if defaults is not None else None
    accounts = [
        {"label": a.label, "methods": [m.value for m, have in stored if getattr(a, have) and site.allows(m)]
         + (["otp"] if logins._phone_answers(site, a) else otp)}
        for a in core._broker().vault.accounts(origin)
    ]
    accounts = [a for a in accounts if a["methods"]]
    accounts.sort(key=lambda a: a["label"] != default)  # the default first
    if not accounts and otp and logins._code_may_be_asked(origin):
        # A code typed on the phone needs nothing from the vault, so it can be
        # offered on a site with no stored login, if the owner gave it rules.
        accounts = [{"label": "code only", "methods": otp}]
    return {"origin": origin, "enabled": True, "accounts": accounts}


class FillIn(BaseModel):
    url: str
    account: str
    methods: list[str]
    browser: dict
    # Set when the extension is acting on a request the agent left (see
    # /browser/agent-fill). The reason shown on the phone is the one the broker
    # holds for that request, never one sent here.
    agent_request: str | None = None
    page: str = ""  # the path of the page in the tab, for the phone
    tab_title: str = ""
    guard: str = ""  # set by the native host when it runs in a guarded Chrome
    fields: dict | None = None  # what the page calls the fields the agent pointed out
    sends_to: str = ""  # the other address that the page's form sends to


@core.app.post("/browser/fill")
async def browser_fill(body: FillIn, request: Request):
    return await callers._while_chrome_waits(request, body.agent_request, _until_moved_on(body))


async def _until_moved_on(body: FillIn):
    """The fill, unless the page goes on without an answer while the phone is asked: then the request comes off it."""
    wish = core._broker().agent_fills.waiting(body.agent_request) if body.agent_request else None
    if wish is None or wish.ask is None:
        return await _browser_fill(body)
    work, moved = asyncio.create_task(_browser_fill(body)), asyncio.create_task(wish.moved.wait())
    try:
        await asyncio.wait({work, moved}, return_when=asyncio.FIRST_COMPLETED)
        return work.result() if work.done() else {"status": "moved_on"}
    finally:
        moved.cancel()
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)


def _other_origin(url: str, origin: str) -> str | None:
    """Where a page's form sends to, as the extension read it, if that is not the page's own address."""
    from agent_auth.policy.engine import origin_of

    return (other if (other := origin_of(url)) != origin else None) if url else None


async def _browser_fill(body: FillIn):
    from pydantic import ValidationError

    from agent_auth.approvals.fill import FILL_METHODS, FillDenied, FillError, FillPicked, FillRejected, FillTextInstead, page_fields, wire
    from agent_auth.approvals.models import FillBrowser, Method, PageAsk, TextOffer

    origin, site = logins._fill_site(body.url)
    if not site.fill_in_browser:
        return {"status": "off", "detail": f"filling is off for {origin}"}
    if body.agent_request is None and body.guard:
        # A fill from the menu does not go through the guard, so the agent would be watching.
        return {"status": "off", "detail": "this Chrome is driven by an agent, so fills are not started from its menu"}
    if body.agent_request is None and not site.manual_fill:
        # Nothing tells the broker that a person, and not a program driving
        # this Chrome, opened the extension's menu. Where the owner turned
        # menu-started fills off, only the agent's own requests go to the
        # phone, and those say the agent asked.
        return {"status": "off", "detail": f"fills started from the extension's menu are off for {origin} (manual_fill = false)"}
    try:
        methods = sorted({Method(m) for m in body.methods}, key=lambda m: m.value)
        browser = FillBrowser.model_validate(body.browser)
    except (ValueError, ValidationError) as e:
        raise HTTPException(400, "malformed fill request") from e
    broker = core._broker()
    vault = broker.vault
    if not hasattr(vault, "ciphertexts"):
        return {"status": "refused", "detail": "this vault cannot be read from the browser"}
    # A login stored for another address of this site: only as the broker itself noted it with the agent's request.
    asked = broker.agent_fills.waiting(body.agent_request) if body.agent_request is not None else None
    # Not with a notice before the form: nothing of the login goes there, so there is nothing to link for yet.
    notice = asked is not None and asked.after_notice is not None
    login_origin = asked.login_origin if asked is not None and not notice else ""
    if login_origin and logins._refused_for(login_origin):
        return {"status": "off", "detail": f"the agent may not use what is stored for {login_origin}"}
    labels = {a.label: a for a in vault.accounts(login_origin or origin)}
    account = labels.get(body.account)
    # A code the site sends out cannot come from the seed on the phone.
    sent_out = asked is not None and (asked.sent_out or asked.texted or bool(asked.offer))
    both = (site, broker.policy.for_origin(login_origin or origin))
    for rules in both:
        allowed = [m for m in methods if rules.allows(m) or (m is Method.OTP and not sent_out and logins._phone_answers(rules, account))]
        if not methods or set(methods) - FILL_METHODS or allowed != methods:
            return {"status": "refused", "detail": "policy does not allow filling that here"}
    # The seed goes along, sealed to the phone, unless policy keeps such codes from here.
    # Nor does it go where the page asks for anything but one code.
    odd = asked is not None and asked.ask is not None and (asked.ask["kind"] != "code" or len(asked.ask["inputs"]) != 1)
    ours = not sent_out and not odd and all(logins._phone_answers(rules, account) for rules in both)
    codes = vault.phone_codes(login_origin or origin, body.account) if ours and Method.OTP in methods else []
    stored = [m for m in methods if m in (Method.PASSWORD, Method.TOTP)]
    if not stored and not login_origin and not notice and not logins._code_may_be_asked(origin):
        return {"status": "refused", "detail": f"nothing is stored for {origin}"}
    if stored and (
        account is None
        or (Method.PASSWORD in stored and not account.has_password)
        or (Method.TOTP in stored and not account.has_totp)
    ):
        return {"status": "refused", "detail": f"nothing of that kind is stored for {origin} [{body.account}]"}
    wish = None
    if body.agent_request is not None:
        from agent_auth.approvals.agent_fill import AgentFillRefused

        if not site.agent_fill:
            return {"status": "off", "detail": f"the agent may not ask for fills on {origin}"}
        try:
            wish = broker.agent_fills.claim(body.agent_request, origin, body.account, [m.value for m in methods])
            broker.agent_fills.check_key(wish, browser.enc_public_key)
        except AgentFillRefused as e:
            return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        # The agent hears how its request ended from here when the phone said
        # no; after an approval, from the extension once it has filled.
        if wish is not None:
            wants = "something else before it goes on" if wish.ask and wish.ask["kind"] != "code" else "a code"
            before = (f"In agent-auth's private window the site took the password and then wanted {wants}. The tab is not signed in:"
                      if wish.privately else f"The password was filled and the page now asks for {wants}, but")
            said = f"{before} {detail}. Do not send the login again" if wish.follows else detail
            broker.agent_fills.finish(wish.id, status, said)
        return {"status": status, "detail": detail}

    if wish is not None and wish.in_open_tab and (not wish.ask or wish.ask["inputs"]):
        return ended("refused", f"{callers.NOT_IN_AN_OPEN_TAB}. The phone was not asked.")
    keys = vault.key_requests(login_origin or origin, body.account, stored) if stored else []
    items = vault.ciphertexts(login_origin or origin, body.account, stored) if stored else []
    link = code_origins = None
    if login_origin:
        ready = broker.links.covers(login_origin, origin, password=Method.PASSWORD in methods)
        link = broker.links.scope(login_origin, origin) if ready else "ask"
    if wish is not None and Method.PASSWORD in methods and Method.TOTP in methods:
        # The code goes to these without another question, so what the owner's rules say of each now counts here.
        code_origins = [
            o for o in broker.links.code_addresses(login_origin or origin)
            if o != origin and not logins._refused_for(o) and broker.policy.for_origin(o).allows(Method.TOTP)
        ][:5] if broker.links else None
    try:
        signed, decision = await broker.fills.fill(
            origin=origin,
            account=body.account,
            methods=methods,
            browser=browser,
            keys=keys,
            asked_by="agent" if wish else "person",
            # The page Chrome has in that tab, which need not be the one the agent named.
            reason="" if not wish else logins._private_note(wish, body.page) if wish.privately
            else logins._page_note(origin, origin + body.page if body.page else wish.url, wish.reason, in_a_tab=True),
            tab_title=body.tab_title if wish else "",
            login_origin=login_origin or None,
            link=link,
            code_origins=code_origins,
            follows=bool(wish and wish.follows),
            codes=codes,
            can_text=bool(wish and methods == [Method.OTP] and not wish.texted and not wish.on_its_way and (not wish.ask or wish.offer or wish.ask["kind"] == "code") and all(rules.allows(Method.OTP) for rules in both)),
            text_offer=TextOffer(**wish.offer) if wish and wish.offer and not wish.texted else None,
            texted=bool(wish and wish.texted),
            again=bool(wish and wish.repeats),
            ask=PageAsk(**wish.ask) if wish and wish.ask else None,
            sends_to=_other_origin(body.sends_to, origin) if wish and not wish.ask else None,
            fields=page_fields(body.fields) if wish and wish.fields and not wish.ask else None,
            also_from=callers._page_budget(wish) if wish is not None and wish.in_open_tab and wish.asks <= 1 else None,
        )
        if wish is not None and wish.ask:
            wish.answered = True
        if link == "ask" and decision.link:
            broker.links.add(login_origin, origin, decision.link, decision.device_id)
    except FillPicked as e:
        wish.answered = True  # the request goes on: the extension presses it, then asks about what follows
        return {"status": "picked", "picked": e.picked}
    except FillTextInstead:
        wish.to_text = True  # the request goes on: the extension tells the site, then asks for the texted code
        return {"status": "text_instead"}
    except FillDenied as e:
        return ended("denied", str(e))
    except FillRejected as e:
        return ended("rejected", str(e))
    except FillError as e:
        from agent_auth.policy.budget import cut_off

        return ended("unavailable", cut_off(str(e)) if wish is not None and wish.follows else str(e))
    return {
        "status": "approved",
        "request": signed.request.model_dump(mode="json"),
        # As the phone sent it: the extension checks a MAC over these bytes.
        "decision": wire(decision),
        "items": items,
    }

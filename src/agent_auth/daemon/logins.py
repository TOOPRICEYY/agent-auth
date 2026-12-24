"""Which stored login a request is for, and what the phone and the agent are told about it."""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel

from agent_auth import HOME
from agent_auth.daemon import core


def _sign_in_page(origin: str, asked: str) -> str:
    """Where the broker goes to sign in: the page the owner named for the site, when they named one.

    An approval names a site, and the agent names the address. On a site that
    also hosts other people's pages, "any page on this site" includes pages
    with a password box that are not the site's login. `login_url` in the
    policy file takes the choice away from the agent.
    """
    return core._broker().policy.for_origin(origin).login_url or asked


def _page_note(origin: str, url: str, reason: str, in_a_tab: bool = False) -> str:
    """The reason shown on the phone, with the page named first when it is not the site's front page or the one the owner named.

    `in_a_tab`: the login goes into a page that is open in Chrome, so the
    address the owner named for the site does not decide where.
    """
    reason = _no_note(reason)
    named = core._broker().policy.for_origin(origin).login_url
    parts = urlsplit(url)
    path = parts.path or "/"
    if named and (not in_a_tab or path == (urlsplit(named).path or "/")):
        return reason
    known = _pages_used().get(origin, [])
    if path == "/" and not parts.query and "/" in (known or ["/"]):
        return reason
    new = ", NOT the page used before" if known and path not in known else ""
    return f"[page {_short(path)}{'?…' if parts.query else ''}{new}] {reason}".strip()


def _private_note(wish, now_at: str) -> str:
    """The same for the extension's private window: the page that agent-auth opened there, and where it is now if that differs.

    A page can give itself another address without being another page, so what the tab says it is on is not enough.
    """
    opened = urlsplit(wish.url)
    path, origin = opened.path or "/", f"{opened.scheme}://{opened.netloc}"
    known = _pages_used().get(origin, [])
    new = ", NOT the page used before" if known and path not in known else ""
    moved = f", now at {_short(now_at, 40)}" if now_at and now_at != path else ""
    return f"[in a private window, page {_short(path, 40 if moved else 78)}{'?…' if opened.query else ''}{new}{moved}] {_no_note(wish.reason)}".strip()


def _no_note(reason: str) -> str:
    """What the agent wrote, unable to pass for one of the notes above."""
    return reason.translate(str.maketrans("[]［］【】", "()()()"))


def _short(path: str, most: int = 78) -> str:
    """Both ends of a long one: whose page it is can stand at either."""
    return path if len(path) <= most else f"{path[: most * 3 // 5]}…{path[-(most * 2 // 5):]}"


def _pages_used() -> dict[str, list[str]]:
    """The pages on which a sign-in worked, by site: where the next one is expected. Paths only."""
    try:
        found = json.loads((HOME / "sign-in-pages.json").read_text())
        return {str(o): [str(p) for p in paths] for o, paths in found.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def _page_worked(origin: str, url: str) -> None:
    from agent_auth.files import write_private

    pages, path = _pages_used(), urlsplit(url).path or "/"
    if path in pages.get(origin, []):
        return
    pages[origin] = [*pages.get(origin, []), path][-5:]
    try:
        write_private(HOME / "sign-in-pages.json", json.dumps(pages))
    except OSError as e:
        core.log.warning("could not note a sign-in page: %s", e)


@core.app.get("/accounts")
async def accounts(url: str | None = None):
    """Labels only. Nothing returned here is secret."""
    from agent_auth.policy.engine import origin_of

    origin = origin_of(url) if url else None
    return {
        "accounts": [
            {
                "origin": a.origin,
                "label": a.label,
                "methods": [
                    m
                    for m, have in (
                        ("password", a.has_password),
                        ("totp", a.has_code),
                        ("passkey", bool(a.passkey_rp_ids)),
                    )
                    if have
                ],
                "default": _is_default(a),
            }
            for a in core._broker().vault.accounts(origin)
        ]
    }


def _is_default(account) -> bool:
    defaults = getattr(core._broker(), "defaults", None)
    return defaults is not None and defaults.is_default(account.origin, account.label)


def _one_of(accounts: list, asked: str | None):
    """The account a request is for: the one named, the only one, or the default (approvals/accounts.py). None if unclear."""
    fits = accounts if asked is None else [a for a in accounts if a.label == asked]
    if len(fits) == 1:
        return fits[0]
    defaults = getattr(core._broker(), "defaults", None)
    return defaults.pick(fits) if defaults is not None and fits else None


CHOOSE = "Ask the user which one, and give it as `account`; set_default_account makes one the site's default"


async def _for_the_account_chosen(work, body):
    """Run `work(body)`; again for another account each time the owner picks one on the phone. Says which was used."""
    from agent_auth.approvals.accounts import AccountSwitched

    chosen = False
    while True:
        try:
            out = await work(body)
            break
        except AccountSwitched as e:
            body, chosen = body.model_copy(update={"account": e.account}), True
    used, by_default = out.pop("account", None), out.pop("by_default", False)
    if used and chosen:
        out["detail"] = f"{out.get('detail', '')} (The user chose the account “{used}” for this on their phone.)".strip()
    elif used and by_default:
        out["detail"] = f"{out.get('detail', '')} (With the default account, “{used}”.)".strip()
    return out


class DefaultIn(BaseModel):
    url: str
    account: str


@core.app.post("/accounts/default")
async def set_default_account(body: DefaultIn):
    """The agent changing which account a site uses when none is named. Kept as the agent's doing, and shown to the owner."""
    from agent_auth.approvals.accounts import UnknownAccount
    from agent_auth.policy.engine import origin_of
    from agent_auth.policy.same_site import same_site

    core._refuse_blocked(body.url)
    broker = core._broker()
    if broker.lockout is not None and broker.lockout.locked():
        return {"status": "refused", "detail": "agent-auth is locked from an approver app"}
    origin, account = origin_of(body.url), body.account
    if not broker.vault.accounts(origin):
        # The login may be stored for a neighbouring address; the default belongs there.
        near = [a for a in broker.vault.accounts() if same_site(a.origin, origin) and body.account in (a.label, f"{a.label} ({a.origin})")]
        if len(near) == 1:
            origin, account = near[0].origin, near[0].label
            core._refuse_blocked(origin)
    try:
        changed = broker.defaults.set(origin, account, by="agent")
    except UnknownAccount as e:
        return {"status": "refused", "detail": f"{e}. list_accounts shows what is"}
    if not changed:
        return {"status": "unchanged", "detail": f"“{account}” already is the default for {origin}"}
    return {"status": "changed", "detail": f"“{account}” is now the default for {origin}. The user can see that you changed it. "
            "A request already on their phone keeps the account it was made for"}


def _fill_site(url: str):
    from agent_auth.policy.engine import is_secure_origin, origin_of

    try:
        origin = origin_of(url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not is_secure_origin(origin):
        raise HTTPException(400, f"{origin} is not HTTPS; nothing is filled there")
    return origin, core._broker().policy.for_origin(origin)


def _phone_answers(site, account) -> bool:
    """Whether the phone can answer with this login's authenticator code: it has the seed, and policy allows such codes.

    To the extension that is a code from the phone ("otp"), like a texted one. To the owner's policy it is a "totp".
    """
    from agent_auth.approvals.models import Method

    return account is not None and account.has_phone_code and site.allows(Method.TOTP)


def _code_may_be_asked(origin: str) -> bool:
    """Whether the phone may be asked to type a code for this site: one with a stored login, or with rules of its own.

    A password request needs something stored for the site, so it can only ever
    be about a site of the owner's. A code request needs nothing. Without this
    any page the agent opens could have the phone ask for a code, and a person
    can be talked into typing one meant for somewhere else.
    """
    broker = core._broker()
    return origin in broker.policy.sites or bool(broker.vault.accounts(origin))


# The agent asking for a fill in the person's own Chrome. The agent names a
# site; the extension, which is listening, fills a tab Chrome says is on that
# site (in front or not), after the phone approves. What the
# agent gets back is how it ended, in words. See approvals/agent_fill.py.

@dataclass
class _Login:
    """Which stored login a fill on some address uses."""

    account: str
    origin: str = ""  # where it is stored, when that is another address of the site
    by_default: bool = False  # several fitted, and this one is the default


def _login_for(origin: str, have: str, asked: str | None, *, password: bool) -> _Login | str:
    """The one login to use on `origin`, or why there is none, in words for the agent.

    First one stored for that very address. Failing that, one stored for
    another address of the same site: a linked one, or else one the phone will
    ask the owner to link. `have` is what it must hold ("has_password", …);
    `password` is whether its password is what will be filled.
    """
    from agent_auth.policy.same_site import same_site

    broker = core._broker()
    holding = [a for a in broker.vault.accounts() if getattr(a, have)]
    here = [a for a in holding if a.origin == origin]
    if here:
        labels = [a.label for a in here]
        if asked is None and len(labels) == 1:
            return _Login(labels[0])
        if asked in labels:
            return _Login(asked)
        if asked is None:
            if (default := _one_of(here, None)) is not None:
                return _Login(default.label, by_default=True)
            return f"several accounts are stored for {origin}: {', '.join(labels)}. {CHOOSE}"
    if broker.links is None:
        return f"nothing of that kind is stored for {origin}" + (f" [{asked}]" if asked else "")
    near = [a for a in holding if a.origin != origin and same_site(a.origin, origin) and not _refused_for(a.origin)]
    linked = [a for a in near if broker.links.covers(a.origin, origin, password=password)]
    full = lambda a: f"{a.label} ({a.origin})"  # noqa: E731
    for some in (linked, near):
        fits = [a for a in some if asked is None or asked in (a.label, full(a))]
        if len(fits) == 1:
            return _Login(fits[0].label, fits[0].origin)
        if fits and asked is None and (default := _one_of(fits, None)) is not None:
            return _Login(default.label, default.origin, by_default=True)
        if fits:
            return (f"nothing is stored for {origin} itself, but several logins are for other addresses of that site. "
                    f"Ask the user which one, and give it as `account`: {'; '.join(full(a) for a in fits[:8])}")
    return f"nothing of that kind is stored for {origin}" + (f" [{asked}]" if asked else "")


def _refused_for(origin: str) -> bool:
    """Whether the owner keeps logins of this address from the agent or from Chrome. A link does not get around that."""
    broker = core._broker()
    site = broker.policy.for_origin(origin)
    return site.blocked or not site.fill_in_browser or not site.agent_fill or broker.agent_fills.blocked(origin)

def _stored_nearby(origin: str) -> str:
    """For "nothing is stored here": whether a login is stored for a neighbouring address of the same site.

    Password managers record www.shop.example while the sign-in page is on
    signin.shop.example. A login is pinned to one exact address and is not
    used on another, so nothing is loosened here; the agent (which may list
    these addresses anyway) and the user are told where it is.
    """
    tail = origin.split("://")[1].split(":")[0].split(".")[-2:]
    if len(tail) < 2 or len(tail[0]) < 4:  # an address like 127.0.0.1, or a shared ending like co.uk
        return ""
    near = sorted({a.origin for a in core._broker().vault.accounts() if a.origin.split("://")[1].split(":")[0].split(".")[-2:] == tail} - {origin})
    if not near:
        return ""
    return (f". A login is stored for {', '.join(near[:3])}. On the page that shows the form in the user's Chrome, "
            "fill_in_my_browser can use it: their phone then asks whether to link the two addresses")


def _session_methods(site, account) -> list:
    from agent_auth.approvals.models import Method

    have = (
        (Method.PASSWORD, account.has_password),
        (Method.TOTP, account.has_totp),
        (Method.PASSKEY, bool(account.passkey_rp_ids)),
    )
    return [m for m, stored in have if stored and site.allows(m)]


def _login_methods(site, account) -> list[str]:
    """What a fill of this login asks the phone for: the password, and the code with it if one is stored."""
    from agent_auth.approvals.models import Method

    return [Method.PASSWORD.value] + [Method.TOTP.value] * (account.has_totp and site.allows(Method.TOTP))


def _site_name(origin: str) -> str:
    """What somebody registered ("ebay.com"), for the extension to know the site's other addresses by. "" if nothing."""
    from agent_auth.policy.same_site import registrable

    return registrable(urlsplit(origin).hostname or "") or ""

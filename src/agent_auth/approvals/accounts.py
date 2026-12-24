"""Which of a site's stored accounts is meant, when a request does not say.

A site may have several logins. One can be its default: the one a sign-in uses
unless the agent names another. The owner sets it from an app or the command
line, and the agent may set it too. That gives the agent nothing new, since it
could always name any account it can list; every sign-in is still approved on
the phone, which shows the account. What it could do is change it unnoticed,
so who changed it, when, and what it was before are kept and shown.

A default belongs to the address a login is stored for. On another address of
the site that the owner linked (links.py) it applies through that login.

It is only read when a request is made. One already on the phone keeps the
account it was made for. To change that one, the owner picks another account
there: the request is taken back and a new one is made (`switch`).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from agent_auth.audit.log import AuditLog
from agent_auth.files import locked, write_private
from agent_auth.vault.base import Account

BY = ("agent", "app", "computer")


class AccountSwitched(Exception):
    """The owner chose another account for this request on their phone. Whoever made it makes a new one with that.

    `account` is what to ask for; not an ApprovalError, so that nothing on the way takes it for an answer.
    """

    def __init__(self, account: str):
        super().__init__("another account was chosen on the phone")
        self.account = account


class UnknownAccount(ValueError):
    pass


class DefaultAccounts:
    def __init__(self, path: Path, accounts: Callable[[str | None], list[Account]], audit: AuditLog, clock: Callable[[], float] = time.time):
        self._path = path
        self._accounts = accounts
        self._audit = audit
        self._clock = clock

    def all(self) -> dict[str, dict]:
        """By address: label, by, device_id, at, before. A label may since have been deleted from the vault."""
        try:
            rows = json.loads(self._path.read_text())
        except (OSError, ValueError):
            return {}
        good = lambda r: isinstance(r, dict) and isinstance(r.get("label"), str) and r.get("by") in BY  # noqa: E731
        return {str(o): r for o, r in rows.items() if good(r)} if isinstance(rows, dict) else {}

    def pick(self, accounts: list[Account]) -> Account | None:
        """The one to use out of several: the only one that is a default."""
        rows = self.all()
        found = [a for a in accounts if rows.get(a.origin, {}).get("label") == a.label]
        return found[0] if len(found) == 1 else None

    def is_default(self, origin: str, label: str) -> bool:
        return self.all().get(origin, {}).get("label") == label

    def set(self, origin: str, label: str | None, *, by: str, device_id: str = "") -> bool:
        """Make `label` the default for `origin`, or with None have none. False if the default was that already.

        The owner choosing what the agent had set makes it the owner's choice: the row then says so, and since
        when. The agent repeating a choice changes nothing, so it cannot put its name on one of the owner's.
        """
        if label is not None and label not in [a.label for a in self._accounts(origin)]:
            raise UnknownAccount(f"no account called {label!r} is stored for {origin}")
        with locked(self._path):
            rows = self.all()
            before = rows.get(origin, {}).get("label")
            if before == label:
                if label is None or by == "agent" or rows[origin]["by"] != "agent":
                    return False
                rows[origin].update(by=by, device_id=device_id, at=int(self._clock()))
                write_private(self._path, json.dumps(rows, indent=2))
                self._audit.append("account.default_kept", origin=origin, account=label, by=by, device_id=device_id)
                return False
            if label is None:
                del rows[origin]
            else:
                rows[origin] = {"label": label, "by": by, "device_id": device_id, "at": int(self._clock()), "before": before}
            write_private(self._path, json.dumps(rows, indent=2))
        self._audit.append("account.default_changed", origin=origin, account=label, before=before, by=by, device_id=device_id)
        return True


# -- another account for a request that is on the phone now --------------------


def _waiting(broker, request_id: str):
    """The request, and the part of the broker that is waiting for its answer."""
    for desk in (broker.approvals, broker.fills, broker.handovers):
        request = desk.unanswered(request_id)
        if request is not None:
            return request, desk
    return None, None


def alternatives(broker, request_id: str) -> tuple[object, list[Account]]:
    """The request, and the accounts it could be made for instead. None and nothing if it no longer waits."""
    from agent_auth.approvals.models import Method, WebAuthnOp

    request, desk = _waiting(broker, request_id)
    if request is None:
        return None, []
    stored_for = getattr(request, "login_origin", None) or request.origin
    site = broker.policy.for_origin(stored_for)
    ceremony = getattr(request, "webauthn", None)
    if ceremony is not None and ceremony.op is WebAuthnOp.CREATE:
        return request, []  # a passkey being made for this very account
    holds = {
        Method.PASSWORD: lambda a: a.has_password,
        Method.TOTP: lambda a: a.has_totp,
        Method.PASSKEY: lambda a: bool(a.passkey_rp_ids),
    }
    if _through_chrome(broker, request, desk):
        wish = broker.agent_fills.under_way()
        if wish is None or wish.follows or wish.offer or wish.texted or wish.after_notice or (wish.origin, wish.account) != (request.origin, request.account):
            return request, []  # started from the extension's menu; or this account's password is in the page, a text for it is offered or sent, or a notice is asked about
        if wish.kind == "session":
            need = [m for m in holds if site.allows(m)]
        else:
            # What comes first in a fill (its first method is what was asked for; a code may join it).
            need = [Method(wish.methods[0])]
    elif not {Method.PASSWORD, Method.PASSKEY} & set(request.methods):
        return request, []  # only a code is asked for: the sign-in is half way, with this account's password
    else:
        need = [m for m in holds if site.allows(m)]
    fits = lambda a: any(holds.get(m, lambda _: True)(a) for m in need)  # noqa: E731
    return request, [a for a in broker.vault.accounts(stored_for) if a.label != request.account and fits(a)]


def _through_chrome(broker, request, desk) -> bool:
    return desk is not broker.approvals or request.agent.client == "chrome-extension"


def switch(broker, request_id: str, label: str) -> bool:
    """Take the request off the phone and have it made again for `label`. On the event loop only.

    False if it is no longer waiting, or cannot be made for that account.
    """
    request, others = alternatives(broker, request_id)
    account = next((a for a in others if a.label == label), None)
    if account is None:
        return False
    _, desk = _waiting(broker, request_id)
    budgets = [broker.budget]
    if _through_chrome(broker, request, desk):
        # A neighbour's login is named with its address, as _login_for in daemon/logins.py lists it.
        name = label if account.origin == request.origin else f"{label} ({account.origin})"
        if broker.agent_fills.under_way().asked_on:
            budgets.append(broker.page_budget)  # agent-auth's own page has a limit of its own, spent along with the shared one
        done = broker.agent_fills.switch(name)
    else:
        done = broker.approvals.switch(request_id, label)
    if done:
        for budget in budgets:
            if budget is not None:
                budget.refund()  # the owner's own doing: it does not use up a prompt
    return done

"""Addresses the owner linked: a login stored for one may also be used on the other.

A login is pinned to the exact address it was saved for. Some sites ask for
parts of one sign-in on different addresses (eBay takes the password on
signin.ebay.com and the code on accounts.ebay.com), and password managers
often record a neighbour of the address that has the form. Matching such
addresses by their looks would be a guess about who controls them, so the
owner is asked instead, once per pair: the phone shows both addresses, and
approving links them. Only the approver that owns the settings can do that.

A link goes one way, from the address a login is stored for to one more
address, and says how much may go there: "code" (authenticator codes and codes
typed on the phone) or "all" (the password too).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from agent_auth.audit.log import AuditLog
from agent_auth.files import locked, write_private
from agent_auth.policy.same_site import same_site

SCOPES = ("code", "all")


class Links:
    def __init__(self, path: Path, audit: AuditLog):
        self._path = path
        self._audit = audit

    def all(self) -> list[dict]:
        """Every link: login (where it is stored), address (where it may go too), scope, at."""
        try:
            rows = json.loads(self._path.read_text())
        except (OSError, ValueError):
            return []
        good = lambda r: isinstance(r, dict) and r.get("scope") in SCOPES and all(isinstance(r.get(k), str) for k in ("login", "address"))  # noqa: E731
        # Checked on the way out too: whatever the file says, a login never goes to another site.
        return [r for r in rows if good(r) and same_site(r["login"], r["address"])] if isinstance(rows, list) else []

    def scope(self, login: str, address: str) -> str:
        """What a login stored for `login` may be used for on `address`: "", "code" or "all"."""
        return next((r["scope"] for r in self.all() if (r["login"], r["address"]) == (login, address)), "")

    def covers(self, login: str, address: str, *, password: bool) -> bool:
        return self.scope(login, address) in (("all",) if password else SCOPES)

    def code_addresses(self, login: str) -> list[str]:
        """Where a code for this login may go besides the login's own address."""
        return sorted(r["address"] for r in self.all() if r["login"] == login)

    def add(self, login: str, address: str, scope: str, device: str) -> None:
        if scope not in SCOPES or login == address or not same_site(login, address):
            raise ValueError("these addresses cannot be linked")
        with locked(self._path):
            rows = [r for r in self.all() if (r["login"], r["address"]) != (login, address)]
            rows.append({"login": login, "address": address, "scope": scope, "at": int(time.time())})
            write_private(self._path, json.dumps(rows, indent=2))
        self._audit.append("link.added", origin=login, address=address, scope=scope, device=device)

    def remove(self, login: str, address: str, by: str = "") -> bool:
        with locked(self._path):
            rows = self.all()
            kept = [r for r in rows if (r["login"], r["address"]) != (login, address)]
            if len(kept) == len(rows):
                return False
            write_private(self._path, json.dumps(kept, indent=2))
        self._audit.append("link.removed", origin=login, address=address, device=by)
        return True

"""Per-site rules: where a secret may go, by which method, and how often to ask.

Policy is the human's standing instruction; an approval is a one-off answer.
Policy can only ever make things stricter than the defaults below, or relax
them for an origin the human names in a file the agent has no tool to edit.

File: ~/.agent-auth/policy.toml

    [default]
    approval = "always"          # always | grant | never
    max_grant_ttl = "1h"
    methods = ["session", "password", "totp", "otp", "passkey", "push_2fa", "human"]

    [site."https://github.com"]
    approval = "grant"
    max_grant_ttl = "8h"

    [site."https://mybank.example"]
    methods = ["human"]          # never automate, always hand the window to me

    [site."https://payroll.example"]
    approvers = ["phone"]        # a Mac approver is not accepted here

    [site."https://staging.example"]
    same_machine = true          # allow the approver app on this same computer

    [site."https://webauthn.io"]
    passkey_button = "Authenticate"   # the button that starts a passkey sign-in here

    [site."https://news.example"]
    fill_in_browser = true       # the Chrome extension may fill this site's login, after an approval
    agent_fill = false           # ...but only when you click, never because the agent asked (default: it may ask)
    agent_session = false        # ...and the agent may not have your Chrome signed in by session hand-over either

By default an approver must be a separate device from the computer the agent
runs on. `same_machine = true` relaxes that for one site (or under [default]
for all).

Approver rules are enforced twice. The broker refuses a decision from an
approver the site does not accept. More importantly, the site's vault keys are
never sealed to such an approver in the first place, so it has nothing to
release even if the broker were made to ask it.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

from agent_auth.approvals.devices import KINDS, Device
from agent_auth.approvals.models import Method

MAX_TTL_CEILING_S = 8 * 3600


class ApprovalMode(str, Enum):
    ALWAYS = "always"  # ask every time, grants are once-only
    GRANT = "grant"  # ask, and let the human pick a timed grant
    NEVER = "never"  # no phone approval (reusing an open session, low-value sites)


@dataclass(frozen=True)
class SitePolicy:
    approval: ApprovalMode = ApprovalMode.ALWAYS
    max_grant_ttl_s: int = 3600
    methods: frozenset[Method] = field(default_factory=lambda: frozenset(Method))
    # Which kinds of approver are accepted. Any kind by default.
    approvers: frozenset[str] = frozenset(KINDS)
    # Whether an approver on the agent's own computer is accepted. Off by
    # default: the point of approval is that it happens on a separate device,
    # out of reach of whatever is running here. A site can opt in.
    same_machine: bool = False
    # Per-site recipe: the label of the button that starts a passkey sign-in,
    # for sites whose wording the built-in patterns do not recognise.
    passkey_button: str = ""
    # Whether the Chrome companion extension may ask to fill this site's
    # login into your own browser. Off unless you name the site (or set it
    # under [default]): a secret that only the agent's browser ever needed
    # should not start appearing in the one you browse with.
    fill_in_browser: bool = False
    # Where fill_in_browser is on: may the agent ask for a fill, as well as
    # you clicking? On unless you say otherwise. Each one is still approved on
    # the phone, which says the agent asked. What it costs: a page the agent
    # is driving can be read by the agent, so a password filled this way can
    # be seen by it (docs/CHROME_EXTENSION.md). `agent_fill = false` turns it
    # off for a site.
    agent_fill: bool = True
    # Where fill_in_browser is on: may the agent ask for your Chrome to be
    # signed in by session hand-over? The broker signs in in its own browser
    # and passes the session across; the password never enters your Chrome.
    agent_session: bool = True
    # The agent may not ask for this site at all: no login, no hand-off, no
    # fill, and the phone is never rung for it. Set from the approver apps'
    # "never let the agent ask" list.
    blocked: bool = False

    def accepts(self, device: Device, broker_machine: str) -> bool:
        if device.kind not in self.approvers:
            return False
        local = bool(device.machine_id) and device.machine_id == broker_machine
        return self.same_machine or not local

    def allows(self, method: Method) -> bool:
        return method in self.methods

    def needs_approval(self, method: Method) -> bool:
        # Reusing a session the human already opened uses no stored secret.
        if method in (Method.SESSION, Method.HUMAN):
            return False
        return self.approval is not ApprovalMode.NEVER

    def grant_ttl_s(self) -> int:
        return self.max_grant_ttl_s if self.approval is ApprovalMode.GRANT else 0


def origin_of(url: str) -> str:
    """Normalised web origin: scheme://host[:port]. Raises on anything else.

    Origin, not "domain", is the unit a secret is pinned to, because it is the
    unit the browser itself isolates. `https://github.com.evil.example` and
    `http://github.com` are both different origins from `https://github.com`.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"not a web URL: {url!r}")
    host = parts.hostname.lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")  # punycode look-alikes become visible
    except UnicodeError as e:
        raise ValueError(f"bad hostname in {url!r}") from e
    default = {"https": 443, "http": 80}[parts.scheme]
    port = "" if parts.port in (None, default) else f":{parts.port}"
    return f"{parts.scheme}://{host}{port}"


def is_secure_origin(origin: str) -> bool:
    return origin.startswith("https://") or re.match(r"^http://(localhost|127\.0\.0\.1)(:\d+)?$", origin) is not None


def parse_ttl(text: str | int) -> int:
    if isinstance(text, int):
        return text
    m = re.fullmatch(r"\s*(\d+)\s*([smh]?)\s*", text)
    if not m:
        raise ValueError(f"bad duration {text!r}; use e.g. 90s, 15m, 8h")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


_SITE_KEYS = {"approval", "max_grant_ttl", "methods", "approvers", "same_machine", "passkey_button", "fill_in_browser", "agent_fill", "agent_session", "blocked"}


def _known(raw: object, allowed: set[str], where: str) -> dict:
    """A misspelt rule must be an error, not a rule that quietly does not apply.

    `[sites."https://bank.example"]` (one letter off) or `aprovers = ["phone"]`
    would otherwise load cleanly and leave the site on the looser default.
    """
    if not isinstance(raw, dict):
        raise ValueError(f"policy: {where} must be a table")
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValueError(f"policy: unknown {where} setting {unknown[0]!r}; expected one of {sorted(allowed)}")
    return raw


def _site(raw: dict, base: SitePolicy) -> SitePolicy:
    raw = _known(raw, _SITE_KEYS, "site")
    return SitePolicy(
        approval=ApprovalMode(raw["approval"]) if "approval" in raw else base.approval,
        max_grant_ttl_s=min(
            parse_ttl(raw["max_grant_ttl"]) if "max_grant_ttl" in raw else base.max_grant_ttl_s,
            MAX_TTL_CEILING_S,
        ),
        methods=frozenset(Method(m) for m in raw["methods"]) if "methods" in raw else base.methods,
        approvers=_approvers(raw["approvers"]) if "approvers" in raw else base.approvers,
        same_machine=_flag(raw["same_machine"], "same_machine") if "same_machine" in raw else base.same_machine,
        passkey_button=str(raw["passkey_button"])[:80] if "passkey_button" in raw else base.passkey_button,
        fill_in_browser=(
            _flag(raw["fill_in_browser"], "fill_in_browser") if "fill_in_browser" in raw else base.fill_in_browser
        ),
        agent_fill=_flag(raw["agent_fill"], "agent_fill") if "agent_fill" in raw else base.agent_fill,
        agent_session=_flag(raw["agent_session"], "agent_session") if "agent_session" in raw else base.agent_session,
        blocked=_flag(raw["blocked"], "blocked") if "blocked" in raw else base.blocked,
    )


def _approvers(raw: object) -> frozenset[str]:
    if not isinstance(raw, list) or not raw or any(k not in KINDS for k in raw):
        raise ValueError(f"approvers must be a non-empty list drawn from {list(KINDS)}")
    return frozenset(raw)


def _flag(raw: object, name: str = "same_machine") -> bool:
    if not isinstance(raw, bool):
        raise ValueError(f"{name} must be true or false")
    return raw


class PolicyEngine:
    def __init__(
        self,
        default: SitePolicy | None = None,
        sites: dict[str, SitePolicy] | None = None,
        machine: str | None = None,
    ):
        self.default = default or SitePolicy()
        self.sites = sites or {}
        self._machine = machine

    def may_approve(self, device: Device, origin: str) -> bool:
        """Is this approver accepted for this site? Used both to seal keys and to accept decisions."""
        if self._machine is None:
            from agent_auth.machine import machine_id

            self._machine = machine_id()
        return self.for_origin(origin).accepts(device, self._machine)

    @classmethod
    def load(cls, path: Path) -> "PolicyEngine":
        if not path.exists():
            return cls()
        raw = _known(tomllib.loads(path.read_text()), {"default", "site"}, "top-level")
        if not isinstance(raw.get("site", {}), dict):
            raise ValueError("policy: [site] must be a table of sites")
        default = _site(raw.get("default", {}), SitePolicy())
        sites = {origin_of(k): _site(v, default) for k, v in raw.get("site", {}).items()}
        return cls(default, sites)

    def replace_with(self, other: "PolicyEngine") -> None:
        """Take another engine's rules in place, so every holder of this one sees them."""
        self.default = other.default
        self.sites = other.sites

    def blocked(self, origin: str) -> bool:
        return self.for_origin(origin).blocked

    def for_origin(self, origin: str) -> SitePolicy:
        return self.sites.get(origin, self.default)

    def check_fill(self, *, page_url: str, account_origin: str) -> None:
        """Refuse to type a secret anywhere but the exact origin it belongs to."""
        page_origin = origin_of(page_url)
        if page_origin != account_origin:
            raise PermissionError(
                f"origin mismatch: secret is pinned to {account_origin}, page is {page_origin}"
            )
        if not is_secure_origin(page_origin):
            raise PermissionError(f"refusing to type a secret into an insecure origin: {page_origin}")

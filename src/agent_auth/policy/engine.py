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
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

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


def _site(raw: dict, base: SitePolicy) -> SitePolicy:
    return SitePolicy(
        approval=ApprovalMode(raw["approval"]) if "approval" in raw else base.approval,
        max_grant_ttl_s=min(
            parse_ttl(raw["max_grant_ttl"]) if "max_grant_ttl" in raw else base.max_grant_ttl_s,
            MAX_TTL_CEILING_S,
        ),
        methods=frozenset(Method(m) for m in raw["methods"]) if "methods" in raw else base.methods,
    )


class PolicyEngine:
    def __init__(self, default: SitePolicy | None = None, sites: dict[str, SitePolicy] | None = None):
        self.default = default or SitePolicy()
        self.sites = sites or {}

    @classmethod
    def load(cls, path: Path) -> "PolicyEngine":
        if not path.exists():
            return cls()
        raw = tomllib.loads(path.read_text())
        default = _site(raw.get("default", {}), SitePolicy())
        sites = {origin_of(k): _site(v, default) for k, v in raw.get("site", {}).items()}
        return cls(default, sites)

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

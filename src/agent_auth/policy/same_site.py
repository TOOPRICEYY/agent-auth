"""Do two addresses belong to the same site?

`signin.shop.example` and `accounts.shop.example` do: whoever registered
`shop.example` controls both. `alice.github.io` and `bob.github.io` do not,
although they look just as alike, because anyone can have a name there. Nothing
in the names tells the two cases apart; the Public Suffix List that browsers
use does. public_suffix_list.dat is an unchanged copy of it.

Only used to decide which addresses the owner may be *asked* to link
(approvals/links.py). It never makes two addresses count as one by itself.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

LIST = Path(__file__).with_name("public_suffix_list.dat")


@lru_cache(maxsize=1)
def _rules() -> frozenset[str]:
    lines = (line.strip() for line in LIST.read_text(encoding="utf-8").splitlines())
    return frozenset(line.split()[0].lower() for line in lines if line and not line.startswith("//"))


def _readable(label: str) -> str:
    """A label as the list writes it: xn--… names are there in their own script."""
    try:
        return label.encode("ascii").decode("idna") if label.startswith("xn--") else label
    except UnicodeError:
        return label


def registrable(host: str) -> str | None:
    """The part of a host name that somebody registered (`shop.co.uk`), or None if there is none to speak of."""
    labels = [_readable(x) for x in host.lower().rstrip(".").split(".")]
    if len(labels) < 2 or labels[-1].isdigit() or ":" in host or not all(labels):
        return None  # a bare name, or an IP address
    rules = _rules()
    suffix = 1  # a last label that the list does not know counts as a suffix
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        if "!" + name in rules:
            suffix = len(labels) - i - 1
            break
        if name in rules or (i + 1 < len(labels) and ".".join(["*", *labels[i + 1 :]]) in rules):
            suffix = len(labels) - i
            break
    return ".".join(labels[-suffix - 1 :]) if len(labels) > suffix else None


def same_site(a: str, b: str) -> bool:
    """Whether two origins are addresses of one site, both fit to receive a secret."""
    from agent_auth.policy.engine import is_secure_origin

    if not (is_secure_origin(a) and is_secure_origin(b)):
        return False
    one, two = urlsplit(a).hostname or "", urlsplit(b).hostname or ""
    if one == two:
        return True
    return registrable(one) is not None and registrable(one) == registrable(two)

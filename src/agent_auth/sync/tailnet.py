"""Finding this machine's tailnet address, and recognising tailnet addresses."""

from __future__ import annotations

import ipaddress
import os
import subprocess

# Tailscale gives every device an address in these ranges (carrier-grade NAT
# space for IPv4, a fixed unique-local prefix for IPv6).
_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))


def is_tailnet(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in net for net in _NETS)


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


class NoTailnet(Exception):
    pass


def bind_address() -> str:
    """The address to listen on. Never a wildcard.

    AGENT_AUTH_SYNC_BIND overrides detection, for tests and unusual setups, and
    is still held to the same rule: tailnet or loopback, nothing else.
    """
    override = os.environ.get("AGENT_AUTH_SYNC_BIND")
    if override:
        if not (is_tailnet(override) or is_loopback(override)):
            raise NoTailnet(f"AGENT_AUTH_SYNC_BIND={override} is neither a tailnet nor a loopback address")
        return override
    # Fixed places only, never PATH: the broker's account would otherwise run
    # whatever program named `tailscale` comes first on a PATH it was handed.
    from agent_auth.relay_service import find_tailscale

    exe = find_tailscale()
    if exe is None:
        raise NoTailnet("Tailscale is not installed; sync runs only over a tailnet")
    try:
        out = subprocess.run([exe, "ip", "-4"], capture_output=True, text=True, timeout=5, check=True).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise NoTailnet("could not ask Tailscale for this machine's address; is it connected?") from e
    for line in out.split():
        if is_tailnet(line.strip()):
            return line.strip()
    raise NoTailnet("Tailscale reported no tailnet address; is it connected?")


def source_allowed(source: str, bound: str) -> bool:
    """Accept tailnet peers; accept loopback only when deliberately bound to loopback."""
    return is_tailnet(source) or (is_loopback(bound) and is_loopback(source))


def split_address(address: str) -> tuple[str, int]:
    host, _, port = address.rpartition(":")
    return host.strip("[]"), int(port)


def dialable(address: str) -> bool:
    """Only ever connect to tailnet (or loopback) addresses, so a bad peer entry cannot point us elsewhere."""
    try:
        host, _ = split_address(address)
    except ValueError:
        return False
    return is_tailnet(host) or is_loopback(host)

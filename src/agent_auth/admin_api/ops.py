"""Admin op handlers. handler(broker, args, ctx) -> dict; raise AdminError to refuse.

Results are labels and metadata only: never a secret, a key, a cookie or an
OTP. Ops that need the daemon's in-process state (agent browser sessions) are
registered by daemon.py; the rest are here.

Owners: the phone thread wrote session.*, status.get, devices.list/rename/unpair,
grants.list/revoke_all, audit.*, security.*. The Mac thread adds vault.*, policy
writes, pairing and chrome.* next to these.
"""

from __future__ import annotations

import hashlib
import json

from agent_auth import updates
from agent_auth.admin_api.core import ADMIN_OPS_VERSION, AdminError, Ctx, Scope, op, require_owner
from agent_auth.approvals.devices import Device

AUDIT_PAGE_MAX = 200


def _int(args: dict, key: str, default: int, lo: int, hi: int) -> int:
    value = args.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise AdminError("bad_args", f"{key} must be a whole number from {lo} to {hi}")
    return value


def _str(args: dict, key: str, max_len: int = 200) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise AdminError("bad_args", f"{key} must be a non-empty string of at most {max_len} characters")
    return value.strip()


def _device_row(d: Device, me: str, *, pending: bool = False, owner: str = "") -> dict:
    return {
        "is_owner": bool(owner) and d.device_id == owner,
        "device_id": d.device_id,
        "name": d.label,
        "pending": pending,
        "kind": d.kind,
        "paired_at": d.paired_at,
        "same_computer": bool(d.machine_id),
        "holds_vault_keys": bool(d.enc_public_key),
        "is_you": d.device_id == me,
    }


# -- sessions --------------------------------------------------------------


@op("session.open", Scope.READ, summary="Delegate a short-lived read key; returns the transport key")
def session_open(broker, args: dict, ctx: Ctx) -> dict:
    """Open a read session. Must be signed by the device key itself (not by another session)."""
    if ctx.session is not None:
        raise AdminError("needs_presence", "a read session cannot open another one")
    read_key = _str(args, "read_key", 128)
    ttl = _int(args, "ttl_s", 600, 30, 15 * 60)
    try:
        session = ctx.api.open_session(ctx.device_id, read_key, ttl)
    except Exception as e:
        raise AdminError("bad_args", "read_key is not a P-256 public key") from e
    return {
        "session": session.id,
        "expires_at": session.expires_at,
        "transport_key": ctx.api.transport_key,
        "broker_id": broker.broker_id,
        "ops_version": ADMIN_OPS_VERSION,
        # So the app can call the computer by name from the first screen on.
        "computer": _computer_name(),
        "you_are_owner": ctx.device_id == broker.devices.owner_id(),
    }


def _computer_name() -> str:
    import socket

    return socket.gethostname().removesuffix(".local")


@op("session.close", Scope.READ, summary="End every read session this device holds")
def session_close(broker, args: dict, ctx: Ctx) -> dict:
    ctx.api.end_sessions(ctx.device_id)
    return {"closed": True}


# -- status ----------------------------------------------------------------


@op("status.get", Scope.READ, summary="Broker identity, lockout, counts, relay and push setup")
def status_get(broker, args: dict, ctx: Ctx) -> dict:
    from importlib.metadata import PackageNotFoundError, version as pkg_version

    from agent_auth.state import load_relay_config

    try:
        version = pkg_version("agent-auth")
    except PackageNotFoundError:
        version = "dev"

    relay = load_relay_config(ctx.api.home) or {}
    ok, entries = broker.audit.verify()
    lockout = broker.lockout.state() if broker.lockout else {"locked": False, "until": 0, "by": ""}
    try:
        from agent_auth import separate  # separate-user mode (#10), when present

        isolation = "separate-user" if separate.load() is not None else "same-user"
    except Exception:
        isolation = "same-user"
    return {
        "broker_id": broker.broker_id,
        "computer": _computer_name(),
        "version": version,
        "isolation": isolation,
        "transport_key": ctx.api.transport_key,
        "lockout": lockout,
        "you_are_owner": ctx.device_id == broker.devices.owner_id(),
        "relay": {"configured": bool(relay), "url": relay.get("base_url", "")},
        "devices": len(broker.devices.list()),
        "accounts": len(broker.vault.accounts()),
        "standing_grants": len(broker.approvals.standing()),
        "audit": {"intact": ok, "entries": entries},
        "ops": sorted(REGISTRY_NAMES()),
    }


def REGISTRY_NAMES() -> list[str]:  # noqa: N802 - read at call time, after daemon ops register
    from agent_auth.admin_api.core import REGISTRY

    return list(REGISTRY)


# -- devices ---------------------------------------------------------------


@op("devices.list", Scope.READ, summary="Paired approvers (phones and Macs)")
def devices_list(broker, args: dict, ctx: Ctx) -> dict:
    # Waiting devices are listed so they can be seen and removed. They are
    # confirmed only by scanning their code on a phone that counts (#11), never
    # from this list: a tap here would let whoever wrote the record ask for it.
    owner = broker.devices.owner_id()
    rows = [_device_row(d, ctx.device_id, owner=owner) for d in broker.devices.list()]
    pending = getattr(broker.devices, "pending", lambda: [])()
    return {"devices": rows + [_device_row(d, ctx.device_id, pending=True) for d in pending]}


@op("devices.rename", Scope.WRITE, summary="Rename a paired device")
def devices_rename(broker, args: dict, ctx: Ctx) -> dict:
    device_id = _str(args, "device_id", 64)
    name = _str(args, "name", 64)
    renamed = broker.devices.rename(device_id, name)
    if renamed is None:
        raise AdminError("not_found", "no such device")
    broker.audit.append("device.renamed", device_id=device_id, name=name, by=ctx.device_id)
    return {"device": _device_row(renamed, ctx.device_id)}


@op("devices.unpair", Scope.WRITE, summary="Unpair a device; its grants and read sessions end now")
def devices_unpair(broker, args: dict, ctx: Ctx) -> dict:
    device_id = _str(args, "device_id", 64)
    target = broker.devices.get(device_id) or getattr(broker.devices, "known", lambda _: None)(device_id)
    if target is None or getattr(target, "removed", False):
        raise AdminError("not_found", "no such device")
    if device_id != ctx.device_id:
        # Anyone may take themselves off. Taking another approver off decides
        # who is left to approve, so it is the owner's call.
        require_owner(broker, ctx, "remove another approver")
    # Each vault item's key is sealed to specific devices. Removing the last
    # one that can open an item would make that login unopenable, forever.
    orphaned_without = getattr(broker.vault, "orphaned_without", None)
    stranded = orphaned_without(device_id) if orphaned_without else []
    if stranded:
        names = ", ".join(f"{o} ({label})" for o, label in stranded[:5]) + (" and more" if len(stranded) > 5 else "")
        raise AdminError(
            "last_key_holder",
            f"only this device can unlock {len(stranded)} saved login(s): {names}. Give another device the keys first.",
        )
    broker.devices.remove(device_id)
    updates.tell_phones(broker.devices, gone=[target.public_key])
    ctx.api.end_sessions(device_id)
    broker.audit.append("device.removed", device_id=device_id, name=target.label, by=ctx.device_id)
    return {"removed": device_id}


# -- grants ----------------------------------------------------------------


@op("grants.list", Scope.READ, summary="Standing timed approvals")
def grants_list(broker, args: dict, ctx: Ctx) -> dict:
    return {"grants": broker.approvals.standing()}


@op("grants.revoke_all", Scope.WRITE, summary="End every standing approval now")
def grants_revoke_all(broker, args: dict, ctx: Ctx) -> dict:
    return {"revoked": broker.approvals.revoke_all()}


# -- audit -----------------------------------------------------------------


def _audit_rows(broker) -> list[tuple[int, dict, str]]:
    """(index, row, line hash) for every entry. The hash is the entry's id: it is what the next entry's `prev` holds."""
    path = broker.audit._path  # noqa: SLF001 - same package family; AuditLog has no reader for this yet
    if not path.exists():
        return []
    out = []
    with path.open("rb") as f:
        for i, raw in enumerate(line for line in f if line.strip()):
            line = raw.rstrip(b"\n")
            try:
                out.append((i, json.loads(line), hashlib.sha256(line).hexdigest()))
            except ValueError:
                out.append((i, {"event": "unreadable"}, hashlib.sha256(line).hexdigest()))
    return out


@op("audit.page", Scope.READ, summary="Audit log entries, newest first, with filters")
def audit_page(broker, args: dict, ctx: Ctx) -> dict:
    limit = _int(args, "limit", 50, 1, AUDIT_PAGE_MAX)
    before = args.get("before")  # index to page back from
    if before is not None and (not isinstance(before, int) or isinstance(before, bool) or before < 0):
        raise AdminError("bad_args", "before must be an entry index")
    prefix = args.get("event_prefix") or ""
    origin = args.get("origin") or ""
    if not isinstance(prefix, str) or not isinstance(origin, str):
        raise AdminError("bad_args", "filters must be strings")
    rows = _audit_rows(broker)
    picked = []
    for i, row, h in reversed(rows):
        if before is not None and i >= before:
            continue
        if prefix and not str(row.get("event", "")).startswith(prefix):
            continue
        if origin and row.get("origin") != origin:
            continue
        picked.append({"index": i, "hash": h, **{k: v for k, v in row.items() if k != "prev"}})
        if len(picked) >= limit:
            break
    more = bool(picked) and picked[-1]["index"] > 0
    return {"entries": picked, "total": len(rows), "more": more}


@op("audit.verify", Scope.READ, summary="Check the hash chain; returns the head hash so another device can pin it")
def audit_verify(broker, args: dict, ctx: Ctx) -> dict:
    ok, good = broker.audit.verify()
    rows = _audit_rows(broker)
    return {"intact": ok, "good_entries": good, "total": len(rows), "head": rows[-1][2] if rows else "0" * 64}


# -- security --------------------------------------------------------------


@op("security.lockout", Scope.WRITE, summary="Refuse every sign-in for N hours and end all standing approvals")
def security_lockout(broker, args: dict, ctx: Ctx) -> dict:
    hours = _int(args, "hours", 8, 1, 24 * 30)
    if broker.lockout is None:
        raise AdminError("unavailable", "this broker has no lockout file")
    until = broker.lockout.set(hours * 3600, ctx.device_id)
    revoked = broker.approvals.revoke_all()
    broker.audit.append("security.locked", until=until, by=ctx.device_id, grants_revoked=revoked)
    return {"lockout": broker.lockout.state(), "grants_revoked": revoked}


@op("security.unlock", Scope.WRITE, owner=True, summary="Lift a lockout early")
def security_unlock(broker, args: dict, ctx: Ctx) -> dict:
    if broker.lockout is None:
        raise AdminError("unavailable", "this broker has no lockout file")
    broker.lockout.clear()
    broker.audit.append("security.unlocked", by=ctx.device_id)
    return {"lockout": broker.lockout.state()}

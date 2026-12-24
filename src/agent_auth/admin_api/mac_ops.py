"""Admin ops for a full client: vault, policy, pairing, health, Chrome. See protocol/ADMIN.md.

The envelope, signature, time window, replay and scope checks have run before
any handler here (core.AdminAPI.dispatch). Each handler still re-checks every
argument: a genuine device says nothing about whether what it sent is sane.

Rules kept by every handler:

  * Nothing returned is secret: labels, origins, dates, device ids, counts.
    Never a password, seed, cookie, key, or a username from the vault.
  * Secrets coming in (a login being added, an export being imported) are
    sealed to the broker's transport key with sealed.admin_secret_info(call
    id, field), so a box captured from one call cannot be used in another,
    nor moved to a different field of the same call.
  * Changes are audited with the device that asked (the dispatcher also
    writes admin.<op> for every write).

Handlers run off the daemon's event loop (the daemon calls dispatch through
asyncio.to_thread), so blocking work here is fine.
"""

from __future__ import annotations

import json
import threading
import os
import subprocess
import sys
from typing import Any, Callable

from agent_auth import sealed, state
from agent_auth.admin_api.core import AdminError, Ctx, Scope, op

MAX_IMPORT_BYTES = 20 * 1024 * 1024


# -- argument helpers ----------------------------------------------------------


def _text(args: dict, name: str, *, required: bool = True, limit: int = 512, default: str = "") -> str:
    value = args.get(name)
    if value is None:
        if required:
            raise AdminError("bad_args", f"{name} is required")
        return default
    if not isinstance(value, str) or len(value) > limit:
        raise AdminError("bad_args", f"{name} must be text of at most {limit} characters")
    return value


def _flag(args: dict, name: str, default: bool = False) -> bool:
    value = args.get(name, default)
    if not isinstance(value, bool):
        raise AdminError("bad_args", f"{name} must be true or false")
    return value


def _origin_of(raw: str) -> str:
    from agent_auth.policy.engine import origin_of

    try:
        return origin_of(raw if "://" in raw else "https://" + raw)
    except ValueError as e:
        raise AdminError("bad_args", str(e)) from e


def _origin(args: dict, name: str = "origin") -> str:
    return _origin_of(_text(args, name))


def _home(broker, ctx: Ctx):
    return broker.home or ctx.api.home


def _open_secret(broker, args: dict, name: str, ctx: Ctx, *, required: bool = True) -> bytes | None:
    box = args.get(name)
    if box is None:
        if required:
            raise AdminError("bad_args", f"{name} is required")
        return None
    try:
        parsed = sealed.SealedBox.model_validate(box)
        key = state.load_transport_key(_home(broker, ctx))
        return sealed.open_box(key, parsed, sealed.admin_secret_info(ctx.call_id, name))
    except (ValueError, sealed.OpenError) as e:
        raise AdminError("bad_secret", f"{name} did not open: it must be sealed to this broker for this call") from e


_sync_lock = threading.Lock()


def _sync(broker, ctx: Ctx) -> None:
    """Push the change to peers, after the caller has been answered.

    A peer that is slow or away used to hold the answer back until the phone
    gave up and said the change had failed, when it had in fact been made.
    """
    from agent_auth.sync.admin import sync_quietly

    home = _home(broker, ctx)

    def run() -> None:
        with _sync_lock:  # one at a time: two changes in a row must not sync over each other
            sync_quietly(home)

    threading.Thread(target=run, name="agent-auth-sync", daemon=True).start()


def _devices(broker) -> dict:
    return {d.device_id: d for d in broker.devices.list()}


# -- health --------------------------------------------------------------------


@op("status.health", Scope.READ, summary="Relay, push, Tailscale and daemon health, for a doctor view")
def status_health(broker, args: dict, ctx: Ctx) -> dict:
    import httpx

    home = _home(broker, ctx)
    paired = state.load_relay_config(home) or {}
    relay: dict[str, Any] = {"configured": bool(paired), "url": paired.get("base_url", "")}
    base = paired.get("local_url") or paired.get("base_url")
    if base:
        try:
            r = httpx.get(f"{base.rstrip('/')}/healthz", timeout=3, trust_env=False)
            body = r.json() if r.status_code == 200 else {}
            relay["up"] = bool(body.get("ok"))
            relay["push"] = body.get("push")  # None from a relay too old to say
        except Exception as e:
            relay["up"] = False
            relay["problem"] = f"not answering ({type(e).__name__})"

    tailscale: dict[str, Any] = {"found": False}
    try:
        from agent_auth import relay_service  # the installed relay (#15), when present

        exe = relay_service.find_tailscale()
        tailscale["found"] = bool(exe)
        local = relay_service.load(home)
        if local is not None:
            relay["installed_here"] = True
            relay["https_port"] = local.https_port
            if exe:
                tailscale["funnel"] = relay_service.funnel_on(exe, local.https_port)
    except (ImportError, SystemExit, Exception):  # noqa: B014 - a check that fails is reported, not raised
        pass

    browsing = sys.modules.get("agent_auth.daemon.browsing")
    return {
        "relay": relay,
        "tailscale": tailscale,
        "daemon": {
            "pid": os.getpid(),
            "browser": getattr(browsing, "active_channel", None),
            "open_sessions": len(getattr(browsing, "live", {}) or {}),
        },
        "waiting_approvals": len(broker.approvals.waiting()),
    }


@op("requests.pending", Scope.READ, summary="Approval requests and hand-offs waiting on a person now")
def requests_pending(broker, args: dict, ctx: Ctx) -> dict:
    sessions = sys.modules.get("agent_auth.daemon.sessions")
    handoffs = [n for n, t in (getattr(sessions, "handoffs", {}) or {}).items() if not t.done()]
    return {"approvals": broker.approvals.waiting(), "handoffs": handoffs}


@op("grants.revoke", Scope.WRITE, summary="End the standing approvals for one site (and account)")
def grants_revoke(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    account = _text(args, "account", required=False, limit=128) or None
    return {"revoked": broker.approvals.revoke(origin, account)}


# -- vault ---------------------------------------------------------------------


@op("vault.list", Scope.READ, summary="Stored accounts: labels, methods, dates, and which approvers can unlock them")
def vault_list(broker, args: dict, ctx: Ctx) -> dict:
    """All of it by default. A phone asks through a relay that caps the size of
    an answer, so it can ask for less: `brief` leaves out the per-item detail,
    `query` keeps the accounts whose site or name contains it, and `limit`
    with `offset` pages through them. `total` is the count before paging.
    """
    devices = _devices(broker)
    brief = args.get("brief") is True
    query = _text(args, "query", required=False, limit=200).strip().lower()
    limit = args.get("limit")
    offset = args.get("offset", 0)
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000):
        raise AdminError("bad_args", "limit must be a whole number from 1 to 1000")
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise AdminError("bad_args", "offset must be a whole number, 0 or more")
    details = broker.vault.details()
    if query:
        details = [row for row in details if query in row["origin"].lower() or query in row["label"].lower()]
    total = len(details)
    if limit is not None:
        details = details[offset : offset + limit]
    rows, defaults = [], broker.defaults.all()
    for row in details:
        approvers = sorted({d for item in row["items"] for d in item["approvers"]})
        methods = sorted({item["kind"] for item in row["items"]})
        out = {
            "origin": row["origin"],
            "label": row["label"],
            "methods": methods,
            "approvers": approvers,
            "blocked": broker.policy.blocked(row["origin"]),
            "default": defaults.get(row["origin"], {}).get("label") == row["label"],
        }
        if not brief:
            for item in row["items"]:
                item["approvers"] = [
                    {"device_id": d, "name": devices[d].label if d in devices else None, "kind": devices[d].kind if d in devices else None}
                    for d in item["approvers"]
                ]
            out["items"] = row["items"]
        rows.append(out)
    return {"accounts": rows, "total": total, "offset": offset if limit is not None else 0}


def _default(broker, origin: str, row: dict) -> dict:
    device = _devices(broker).get(row.get("device_id", ""))
    return {"origin": origin, "label": row["label"], "by": row["by"], "device_id": row.get("device_id", ""),
            "device": device.label if device else None, "at": row.get("at", 0), "before": row.get("before")}


@op("vault.defaults", Scope.READ, summary="Which account each site uses when none is named, and who chose it")
def vault_defaults(broker, args: dict, ctx: Ctx) -> dict:
    stored = {(a.origin, a.label) for a in broker.vault.accounts()}
    return {"defaults": [_default(broker, o, r) for o, r in sorted(broker.defaults.all().items()) if (o, r["label"]) in stored]}


@op("vault.set_default", Scope.WRITE, summary="Choose the account a site uses when none is named, or none")
def vault_set_default(broker, args: dict, ctx: Ctx) -> dict:
    # Any approver may, as the agent may: each sign-in is still approved, with its account shown.
    from agent_auth.approvals.accounts import UnknownAccount

    origin = _origin(args)
    if "label" not in args:
        raise AdminError("bad_args", "label is required; null means no default")
    label = None if args["label"] is None else _text(args, "label", limit=128)
    try:
        changed = broker.defaults.set(origin, label, by="app", device_id=ctx.device_id)
    except UnknownAccount as e:
        raise AdminError("not_found", str(e)) from e
    row = broker.defaults.all().get(origin)
    return {"origin": origin, "changed": changed, "default": _default(broker, origin, row) if row else None}


@op("vault.put", Scope.WRITE, summary="Store or replace a login and/or an authenticator seed")
def vault_put(broker, args: dict, ctx: Ctx) -> dict:
    """From a Mac or a phone. The secrets arrive sealed to this broker for this one call, never in the clear."""
    from agent_auth.admin import parse_totp
    from agent_auth.policy.engine import is_secure_origin
    from agent_auth.vault.base import PasswordLogin, Secret
    from agent_auth.vault.local import NoDevice

    origin = _origin(args)
    if not is_secure_origin(origin):
        raise AdminError("insecure", f"{origin} is not HTTPS; anything typed there can be read in transit")
    label = _text(args, "label", required=False, default="default", limit=128).strip() or "default"
    login = _open_secret(broker, args, "login", ctx, required=False)
    totp = _open_secret(broker, args, "totp", ctx, required=False)
    if login is None and totp is None:
        raise AdminError("bad_args", "nothing to store: send login, totp or both")
    stored = []
    try:
        if login is not None:
            try:
                body = json.loads(login)
                username, password = body["username"], body["password"]
                if not (isinstance(username, str) and isinstance(password, str) and username and password):
                    raise ValueError
            except (ValueError, KeyError, TypeError) as e:
                raise AdminError("bad_secret", "login must hold a username and a password") from e
            broker.vault.set_password(origin, label, PasswordLogin(username, Secret(password)))
            stored.append("password")
        if totp is not None:
            try:
                seed = parse_totp(totp.decode())
            except UnicodeDecodeError as e:
                raise AdminError("bad_secret", "the authenticator seed is not text") from e
            except ValueError as e:
                raise AdminError("bad_secret", str(e)) from e
            broker.vault.set_totp(origin, label, seed)
            stored.append("totp")
    except NoDevice as e:
        raise AdminError("no_approver", str(e)) from e
    broker.audit.append("vault.added", origin=origin, account=label, kinds=stored, device_id=ctx.device_id)
    _sync(broker, ctx)
    return {"origin": origin, "label": label, "stored": stored}


@op("vault.remove", Scope.WRITE, summary="Delete an account's stored items, or one kind of them")
def vault_remove(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    label = _text(args, "label", limit=128)
    kind = _text(args, "kind", required=False) or None
    if kind not in (None, "password", "totp", "passkey"):
        raise AdminError("bad_args", "kind must be password, totp or passkey")
    n = broker.vault.remove(origin, label, kind)
    if n:
        broker.audit.append("vault.removed", origin=origin, account=label, count=n, device_id=ctx.device_id)
        _sync(broker, ctx)
    return {"removed": n}


@op("vault.import", Scope.WRITE, kinds=("mac",), summary="Read a password-manager export: preview it, or import named sites")
def vault_import(broker, args: dict, ctx: Ctx) -> dict:
    """Two calls, as in the CLI: a preview, then the chosen sites with confirm = "import".

    The file is sent again with the second call instead of being kept here in
    between: an export holds every password in plain text, so the broker
    keeps it no longer than one call. Parsing and storing are the CLI's own
    code (vault/importers.py, vault/import_store.py).
    """
    try:
        from agent_auth.vault import import_store
        from agent_auth.vault.importers import ExportError, NeedsPassword, parse
    except ImportError as e:
        raise AdminError("unavailable", "this broker cannot import exports yet; update agent-auth") from e
    from agent_auth.vault.local import NoDevice

    data = _open_secret(broker, args, "file", ctx)
    if len(data) > MAX_IMPORT_BYTES:
        raise AdminError("too_large", "the file is larger than any password export should be")
    fmt = _text(args, "format", required=False, default="auto", limit=32)
    password = _open_secret(broker, args, "export_password", ctx, required=False)
    kinds = args.get("kinds", ["password", "totp", "passkey"])
    if not isinstance(kinds, list) or not kinds or not set(kinds) <= {"password", "totp", "passkey"}:
        raise AdminError("bad_args", "kinds must be drawn from password, totp, passkey")
    try:
        parsed = parse(data, fmt, (lambda: password.decode()) if password is not None else None)
    except NeedsPassword as e:
        raise AdminError("needs_password", "this export is protected by a password") from e
    except ExportError as e:
        raise AdminError("bad_export", str(e)) from e
    except UnicodeDecodeError as e:
        raise AdminError("bad_export", "the export password is not text") from e
    finally:
        del data
    import_store.keep_kinds(parsed, kinds)

    sites = args.get("sites")
    if sites is None:
        return {"imported": False, "preview": import_store.preview(parsed, import_store.stored_index(broker.vault))}
    if not isinstance(sites, list) or not sites or not all(isinstance(x, str) for x in sites):
        raise AdminError("bad_args", "sites must be a non-empty list of origins")
    if args.get("confirm") != "import":
        raise AdminError("bad_args", 'confirm must be "import"')
    chosen_origins = {_origin_of(x) for x in sites}
    missing = chosen_origins - {e.origin for e in parsed.entries}
    if missing:
        raise AdminError("bad_args", f"not in this export: {', '.join(sorted(missing))}")
    chosen = [e for e in parsed.entries if e.origin in chosen_origins]
    try:
        counts = import_store.import_entries(
            broker.vault, broker.audit, chosen, replace=_flag(args, "replace"), source=f"{parsed.format}, from {ctx.device.label}"
        )
    except NoDevice as e:
        raise AdminError("no_approver", str(e)) from e
    _sync(broker, ctx)
    return {
        "imported": True,
        "counts": counts,
        "sites": sorted(chosen_origins),
        # So that the answer accounts for the whole file, not only for what went well.
        "not_chosen": len({e.origin for e in parsed.entries} - chosen_origins),
        "left_out": import_store.left_out(parsed),
        "stored_logins": len(broker.vault.accounts()),
    }


# -- policy --------------------------------------------------------------------


def _site_view(policy) -> dict:
    out = {
        "approval": policy.approval.value,
        "max_grant_ttl_s": policy.max_grant_ttl_s,
        "methods": sorted(m.value for m in policy.methods),
        "approvers": sorted(policy.approvers),
        "same_machine": policy.same_machine,
        "passkey_button": policy.passkey_button,
        "blocked": policy.blocked,
    }
    for extra in ("fill_in_browser", "agent_fill", "agent_session", "manual_fill", "login_url"):  # the Chrome extension's settings, when present
        if hasattr(policy, extra):
            out[extra] = getattr(policy, extra)
    return out


def _store(broker, ctx: Ctx):
    from agent_auth.policy.store import PolicyStore

    return PolicyStore(_home(broker, ctx) / "policy.toml", broker.policy)


def _change(broker, ctx: Ctx, change: Callable[[Any], Any], event: str, **audit) -> Any:
    from agent_auth.policy.store import PolicyError

    try:
        result = change(_store(broker, ctx))
    except PolicyError as e:
        raise AdminError("bad_policy", str(e)) from e
    except ValueError as e:
        raise AdminError("bad_args", str(e)) from e
    broker.audit.append(event, device_id=ctx.device_id, **audit)
    return result


def _set_unset(args: dict) -> tuple[dict, list]:
    set_, unset = args.get("set", {}), args.get("unset", [])
    if not isinstance(set_, dict) or not isinstance(unset, list) or not all(isinstance(k, str) for k in unset):
        raise AdminError("bad_args", "set must be an object and unset a list of setting names")
    return set_, unset


# Changes that can only make a site stricter. Any approver may make these;
# every other policy change is the owner's (see admin_api/core.py Op.owner).
_TIGHTENING = {
    "blocked": True,
    "fill_in_browser": False,
    "agent_fill": False,
    "agent_session": False,
    "manual_fill": False,
    "same_machine": False,
    "approval": "always",
}


def _tightens(key: str, value, current) -> bool:
    if key == "methods":
        # Taking methods away is stricter; adding one is not.
        return (
            isinstance(value, list)
            and all(isinstance(m, str) for m in value)
            and current is not None
            and set(value) <= {m.value for m in current.methods}
        )
    return key in _TIGHTENING and _TIGHTENING[key] == value and type(_TIGHTENING[key]) is type(value)


def _owner_unless_tightening(broker, ctx: Ctx, set_: dict, unset: list, current=None) -> None:
    """`current` is the policy the change applies to, for settings where stricter depends on what is set now."""
    from agent_auth.admin_api.core import require_owner

    if unset or any(not _tightens(k, v, current) for k, v in set_.items()):
        require_owner(broker, ctx, "relax a site's rules")


@op("policy.get", Scope.READ, summary="Default and per-site rules, as written and as they apply, and the block list")
def policy_get(broker, args: dict, ctx: Ctx) -> dict:
    from agent_auth.approvals.devices import KINDS
    from agent_auth.approvals.models import Method
    from agent_auth.policy.store import settable

    raw = _store(broker, ctx).raw()
    written = {_origin_of(k): v for k, v in raw.get("site", {}).items()}
    # `custom_only`: just the sites with rules of their own. With hundreds of
    # stored accounts, a row per account's site is too big for a relay to carry
    # and nearly all of them only repeat the defaults; policy.site answers for
    # any one of the rest.
    if args.get("custom_only") is True:
        known = sorted(broker.policy.sites)
    else:
        known = sorted(set(broker.policy.sites) | {a.origin for a in broker.vault.accounts()})
    return {
        "default": {"written": raw.get("default", {}), "effective": _site_view(broker.policy.default)},
        "sites": [
            {
                "origin": o,
                "written": written.get(o, {}),
                "effective": _site_view(broker.policy.for_origin(o)),
                "custom": o in broker.policy.sites,
            }
            for o in known
        ],
        "blocked": sorted(o for o, p in broker.policy.sites.items() if p.blocked),
        "settable": sorted(settable()),
        "methods": [m.value for m in Method],
        "approver_kinds": list(KINDS),
    }


@op("policy.site", Scope.READ, summary="One site's rules, as written and as they apply")
def policy_site(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    raw = _store(broker, ctx).raw()
    written = {_origin_of(k): v for k, v in raw.get("site", {}).items()}
    return {
        "origin": origin,
        "written": written.get(origin, {}),
        "effective": _site_view(broker.policy.for_origin(origin)),
        "custom": origin in broker.policy.sites,
        "accounts": sorted({a.label for a in broker.vault.accounts() if a.origin == origin}),
    }


@op("policy.set_site", Scope.WRITE, summary="Change one site's rules: set some settings, clear others")
def policy_set_site(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    set_, unset = _set_unset(args)
    _owner_unless_tightening(broker, ctx, set_, unset, broker.policy.for_origin(origin))
    _change(broker, ctx, lambda s: s.set_site(origin, set_, unset), "policy.changed", origin=origin, set=sorted(set_), unset=sorted(unset))
    return {"origin": origin, "effective": _site_view(broker.policy.for_origin(origin))}


@op("policy.remove_site", Scope.WRITE, owner=True, summary="Drop a site's own rules so the defaults apply")
def policy_remove_site(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    removed = _change(broker, ctx, lambda s: s.remove_site(origin), "policy.changed", origin=origin, removed=True)
    return {"origin": origin, "removed": removed}


@op("policy.set_default", Scope.WRITE, summary="Change the rules every site starts from")
def policy_set_default(broker, args: dict, ctx: Ctx) -> dict:
    set_, unset = _set_unset(args)
    if "blocked" in set_:
        raise AdminError("bad_args", "block sites one at a time; to stop the agent everywhere, use the lockout")
    _owner_unless_tightening(broker, ctx, set_, unset, broker.policy.default)
    _change(broker, ctx, lambda s: s.set_default(set_, unset), "policy.changed", origin="default", set=sorted(set_), unset=sorted(unset))
    return {"effective": _site_view(broker.policy.default)}


@op("policy.block_add", Scope.WRITE, summary="Never let the agent ask for this site; ends its standing approvals")
def policy_block_add(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    _change(broker, ctx, lambda s: s.set_site(origin, {"blocked": True}), "policy.blocked", origin=origin)
    return {"origin": origin, "blocked": True, "grants_ended": broker.approvals.revoke(origin)}


@op("policy.block_remove", Scope.WRITE, owner=True, summary="Let the agent ask for this site again")
def policy_block_remove(broker, args: dict, ctx: Ctx) -> dict:
    origin = _origin(args)
    _change(broker, ctx, lambda s: s.set_site(origin, unset=["blocked"]), "policy.unblocked", origin=origin)
    return {"origin": origin, "blocked": broker.policy.blocked(origin)}


# -- addresses linked on the phone -------------------------------------------------


def _links(broker):
    if broker.links is None:
        raise AdminError("unavailable", "this broker keeps no links")
    return broker.links


@op("links.list", Scope.READ, summary="Addresses where a login stored for another address of the site may be used too")
def links_list(broker, args: dict, ctx: Ctx) -> dict:
    return {"links": _links(broker).all()}


@op("links.remove", Scope.WRITE, summary="Take a link back; the phone asks again the next time")
def links_remove(broker, args: dict, ctx: Ctx) -> dict:
    # Any approver may: it only takes something away. A link is made by approving a request that asks for it.
    login, address = _origin(args, "login"), _origin(args, "address")
    return {"login": login, "address": address, "removed": _links(broker).remove(login, address, by=ctx.device.device_id)}


# -- how often the phone may ring -------------------------------------------------


def _prompts(broker) -> dict:
    from agent_auth.policy import budget, engine

    return {
        "unanswered_wait_s": broker.policy.unanswered_wait_s,
        "default_s": budget.UNANSWERED_QUIET_S,
        "min_s": 0,
        "max_s": engine.MAX_UNANSWERED_WAIT_S,
        "answer_within_s": broker.policy.answer_within_s,
        "answer_default_s": budget.ANSWER_WITHIN_S,
        "answer_min_s": budget.MIN_ANSWER_WITHIN_S,
        "answer_max_s": budget.MAX_ANSWER_WITHIN_S,
    }


@op("prompts.get", Scope.READ, summary="How long a request waits for an answer, and a site after one nobody answered")
def prompts_get(broker, args: dict, ctx: Ctx) -> dict:
    return _prompts(broker)


@op("prompts.set", Scope.WRITE, summary="Change how long a request waits for an answer, or a site after one nobody answered")
def prompts_set(broker, args: dict, ctx: Ctx) -> dict:
    from agent_auth.admin_api.core import require_owner
    from agent_auth.policy.engine import PROMPT_SETTINGS

    new = {k: args[k] for k in PROMPT_SETTINGS if args.get(k) is not None}
    if not new:
        raise AdminError("bad_args", f"give one or more of: {', '.join(PROMPT_SETTINGS)}")
    for key, value in new.items():
        _, least, most = PROMPT_SETTINGS[key]
        if type(value) is not int or not least <= value <= most:
            raise AdminError("bad_args", f"{key} must be a whole number of seconds from {least} to {most}")
    before = {k: getattr(broker.policy, k) for k in new}
    # Any approver may tighten: a longer wait after silence, or less time to answer. Loosening is the owner's.
    sooner = new.get("unanswered_wait_s", 0) < before.get("unanswered_wait_s", 0)
    if sooner:
        require_owner(broker, ctx, "shorten the wait after an unanswered request")
    if new.get("answer_within_s", 0) > before.get("answer_within_s", 0):
        require_owner(broker, ctx, "let requests wait longer for an answer")
    _change(broker, ctx, lambda s: s.set_prompts(**new), "prompts.changed", **new, before=before)
    if sooner and broker.budget is not None:
        broker.budget.cut_waits()
    return _prompts(broker)


# -- pairing and key transfer ---------------------------------------------------


def _cli(*args: str) -> list[str]:
    """This broker's own CLI, run as this same account (the daemon's)."""
    return [sys.executable, "-m", "agent_auth", *args]


@op("devices.pair_start", Scope.WRITE, owner=True, summary="Start pairing a new approver; returns the link to show as a QR code")
def devices_pair_start(broker, args: dict, ctx: Ctx) -> dict:
    """After first setup this replaces the administrator-password prompt: a paired device signed for it."""
    from agent_auth.pairing import PAIRING_TTL_S, SCHEME

    try:
        done = subprocess.run(
            _cli("pair", "--start"), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60
        )
    except subprocess.TimeoutExpired as e:
        raise AdminError("pair_failed", "pairing did not start within a minute") from e
    link = next((ln.strip() for ln in done.stdout.splitlines() if ln.strip().startswith(f"{SCHEME}://pair#")), None)
    if link is None:
        said = (done.stdout + " " + done.stderr).strip()
        raise AdminError("pair_failed", said[:400] or f"pairing did not start (exit {done.returncode})")
    return {"link": link, "expires_in_s": PAIRING_TTL_S}


@op("devices.grant_keys", Scope.WRITE, owner=True, summary="Give a newly paired device the vault keys; approved on a device holding them")
def devices_grant_keys(broker, args: dict, ctx: Ctx) -> dict:
    device_id = _text(args, "device_id", limit=128)
    via = _text(args, "via", required=False, limit=128)
    devices = _devices(broker)
    # The device being granted is usually one just paired and still waiting
    # for an approver to sign for it: confirming it is the point of this op.
    # The one handing over the keys must already count.
    new = devices.get(device_id) or getattr(broker.devices, "known", lambda _: None)(device_id)
    if new is None or getattr(new, "removed", False) or (via and via not in devices):
        raise AdminError("not_found", "no such paired device")
    subprocess.Popen(
        _cli("devices", "--grant", device_id, *(["--via", via] if via else [])),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    broker.audit.append("vault.transfer_started", to=device_id, device_id=ctx.device_id)
    return {"started": True, "detail": "Approve the transfer on a device that already holds the keys."}


# -- Chrome --------------------------------------------------------------------


@op("chrome.status", Scope.READ, summary="The Chrome companion extension: linked browsers and the native host")
def chrome_status(broker, args: dict, ctx: Ctx) -> dict:
    """What can be known from the broker's side: whether the native host is
    set up, and for which browsers. Whether the extension is loaded in Chrome
    is Chrome's to know."""
    from agent_auth import native_host

    try:
        ids = json.loads(native_host.config_path().read_text()).get("extension_ids", [])
    except (OSError, ValueError):
        ids = []
    browsers = []
    for name in native_host.BROWSERS:
        try:
            if (native_host.manifest_dir(name) / f"{native_host.HOST_NAME}.json").exists():
                browsers.append(name)
        except OSError:
            continue
    if not ids and not browsers:
        return {
            "available": False,
            "detail": "Not set up on this computer yet. Run: agent-auth chrome install",
        }
    return {
        "available": True,
        "native_host": "installed" if browsers else "no browser has the native host; run: agent-auth chrome install",
        "browsers": ", ".join(browsers) or "none",
        "extensions_allowed": len(ids),
    }

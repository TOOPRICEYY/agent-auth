"""Import from a phone: logins the phone read from a password manager and sealed itself.

On the phone, iOS hands the app what Bitwarden, 1Password or Apple Passwords
exported (Credential Exchange). The app encrypts each chosen login under a key
of its own and seals that key to the approvers, exactly as `LocalVault._put`
does here. This computer therefore only ever receives ciphertext, which is
stricter than `vault.import`, where the broker parses the export.

  vault.import_targets   which approvers each chosen site's keys go to
  vault.import_sealed    store the finished items
  vault.saved_codes      seeds stored the older way, for the phone to seal again as its own

What the broker says about approvers is not taken on trust by the phone: it
gets each approver's record with its endorsement, and seals only to itself and
to devices whose signatures lead back to its own key
(apps/mobile/src/import/approvers.ts). A lying broker could otherwise name a
key of its own and read the whole import.

An authenticator seed can also come as a `phone_totp`: sealed under a context
of its own, to phones only, so that its key is never sent back to a computer
(sealed.code_key_info). The phone computes the codes.

What the broker cannot check is the plaintext inside the items. An item that
turns out not to open, or to hold nonsense, fails at the login that uses it.
"""

from __future__ import annotations

import base64
import re
import time
from collections.abc import Callable
from functools import cache

from agent_auth.admin_api.core import AdminError, Ctx, Scope, op
from agent_auth.admin_api.mac_ops import _flag, _sync, _text
from agent_auth.auth.passkey import rp_id_matches
from agent_auth.policy.engine import is_secure_origin, origin_of
from agent_auth.vault.local import PHONE_CODE, InvalidVault, validate

MAX_ORIGINS = 500  # per vault.import_targets call
MAX_BATCH = 500  # items per vault.import_sealed call; the relay's envelope limit is reached first
MAX_LABEL = 200
KINDS = ("password", "totp", PHONE_CODE, "passkey")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _canonical_origin(raw: object) -> str:
    """The origin, if it is written exactly as this broker writes it. The phone sealed
    under this very text, so it cannot be tidied up here."""
    try:
        if isinstance(raw, str) and origin_of(raw) == raw and is_secure_origin(raw):
            return raw
    except ValueError:
        pass
    raise AdminError("bad_args", "every site must be a plain https origin, like https://github.com")


@op("vault.import_targets", Scope.READ, summary="For a phone import: who each site's keys are sealed to, and what is already stored")
def vault_import_targets(broker, args: dict, ctx: Ctx) -> dict:
    origins = args.get("origins")
    if not isinstance(origins, list) or not 1 <= len(origins) <= MAX_ORIGINS:
        raise AdminError("bad_args", f"origins must be a list of 1 to {MAX_ORIGINS} sites")
    wanted = {_canonical_origin(o) for o in origins}
    approvers = [d for d in broker.devices.list() if d.enc_public_key]
    stored: dict[str, dict[str, set[str]]] = {}
    for account in broker.vault.details():
        if account["origin"] in wanted:
            kinds = stored.setdefault(account["origin"], {}).setdefault(account["label"], set())
            kinds.update(i["kind"] for i in account["items"])
    return {
        "phone_codes": True,  # seeds only a phone can open are understood here
        "approvers": [
            {
                "device_id": d.device_id,
                "name": d.name,
                "label": d.label,
                "public_key": d.public_key,
                "enc_public_key": d.enc_public_key,
                "kind": d.kind,
                "machine_id": d.machine_id,
                "endorser_id": d.endorser_id,
                "endorsed_at": d.endorsed_at,
                "endorsement_sig": d.endorsement_sig,
            }
            for d in approvers
        ],
        "sites": {
            origin: {
                "approvers": sorted(d.device_id for d in approvers if broker.policy.may_approve(d, origin)),
                "blocked": broker.policy.blocked(origin),
                "stored": [{"label": label, "kinds": sorted(kinds)} for label, kinds in sorted(stored.get(origin, {}).items())],
            }
            for origin in sorted(wanted)
        },
    }


def _check(eligible: Callable[[str], set[str]], phones: set[str], item: dict) -> None:
    """Beyond the shape `validate` covers: what a well-meaning phone could still get wrong."""
    origin = _canonical_origin(item["origin"])
    label = item["label"]
    if not label or label != label.strip() or len(label) > MAX_LABEL or _CONTROL.search(label):
        raise AdminError("bad_args", f"an account name for {origin} is empty or has characters that cannot be shown")
    if item["kind"] not in KINDS:
        raise AdminError("bad_args", f"kind must be one of {', '.join(KINDS)}")
    meta = item["meta"]
    if item["kind"] == "passkey":
        if set(meta) != {"rp_id", "credential_id", "sign_count"}:
            raise AdminError("bad_args", "a passkey needs rp_id, credential_id and sign_count")
        if not meta["rp_id"] or not rp_id_matches(meta["rp_id"], origin):
            raise AdminError("bad_args", f"a passkey for {meta['rp_id']} cannot be used on {origin}")
        try:
            if not base64.b64decode(meta["credential_id"], validate=True):
                raise ValueError
        except ValueError:
            raise AdminError("bad_args", "a passkey's credential id is not base64") from None
    elif meta:
        raise AdminError("bad_args", "only a passkey carries extra details")
    if not item["keys"]:
        raise AdminError("no_approver", f"nothing could unlock the login for {origin}: it is sealed to no approver")
    if not set(item["keys"]) <= eligible(origin):
        # Approvers or policy changed between the phone asking and sending.
        raise AdminError("approvers_changed", f"the approvers {origin} accepts have changed; start the import again")
    if item["kind"] == PHONE_CODE and not set(item["keys"]) <= phones:
        raise AdminError("bad_args", "a code that stays on the phone can be sealed to phones only")


MAX_SAVED = 100  # per vault.saved_codes call; about a third of what the relay carries


@op("vault.saved_codes", Scope.READ, summary="Authenticator seeds this phone can open and the computer can ask for, still encrypted")
def vault_saved_codes(broker, args: dict, ctx: Ctx) -> dict:
    """For moving them to `phone_totp`: the phone opens each, seals it for phones only, and sends it back with `replace`.

    Ciphertext, and keys sealed to the phone that asks: nothing it could not get with a sign-in request.
    """
    after = _text(args, "after", required=False, limit=80)
    rows = [
        {"item": item_id, "origin": i["origin"], "account": i["label"], "data": i["ct"], **i["keys"][ctx.device_id]}
        for item_id, i in sorted(broker.vault.export()["items"].items())
        if i["kind"] == "totp" and ctx.device_id in i["keys"] and is_secure_origin(i["origin"]) and i["label"] == i["label"].strip() != ""
    ]
    page = [r for r in rows if r["item"] > after][:MAX_SAVED]
    return {"codes": page, "total": len(rows), "more": bool(page) and page[-1]["item"] != rows[-1]["item"]}


@op("vault.import_sealed", Scope.WRITE, summary="Store logins the phone has already encrypted")
def vault_import_sealed(broker, args: dict, ctx: Ctx) -> dict:
    """All or nothing per call. Sending the same call's items again changes nothing."""
    items = args.get("items")
    if not isinstance(items, dict) or not 1 <= len(items) <= MAX_BATCH:
        raise AdminError("bad_args", f"items must hold 1 to {MAX_BATCH} logins")
    replace = _flag(args, "replace")
    source = _CONTROL.sub("", _text(args, "source", required=False, default="another app", limit=80)).strip() or "another app"
    try:
        validate({"v": 1, "items": items, "deleted": {}})
    except InvalidVault as e:
        raise AdminError("bad_args", str(e)) from e
    now = int(time.time())
    # Read once: every look at the device list re-checks each approver's signature.
    approvers = broker.devices.list()
    eligible = cache(lambda origin: {d.device_id for d in approvers if broker.policy.may_approve(d, origin)})
    phones = {d.device_id for d in approvers if d.kind == "phone"}
    for item in items.values():
        _check(eligible, phones, item)
        item["created"] = now  # this computer's clock orders the vault, not the phone's
    try:
        counts, stored = broker.vault.add_sealed(items, replace=replace)
    except InvalidVault as e:
        raise AdminError("bad_args", str(e)) from e
    for (origin, label), kinds in sorted(stored.items()):
        broker.audit.append(
            "vault.imported", origin=origin, account=label, kinds=sorted(kinds), source=f"{source}, from {ctx.device.label}", device_id=ctx.device_id
        )
    if stored:
        _sync(broker, ctx)
    return {"counts": counts}

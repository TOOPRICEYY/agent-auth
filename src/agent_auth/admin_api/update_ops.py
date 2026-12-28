"""Updates from the phone: `updates.status`, `updates.check`, `updates.approve`.

Handing an approval over needs the phone's signature twice: on this call, as
for every change, and on the approval itself, which the updater checks against
its own list. Only the second one counts. The checks here are the same ones,
made early so that the phone gets an answer in words at once.
"""

from __future__ import annotations

import time

from agent_auth import updates
from agent_auth.admin_api.core import AdminError, Ctx, Scope, op
from agent_auth.approvals import signing

FIELDS = frozenset({
    "v", "kind", "id", "broker_id", "device_id", "action", "repo", "from_commit", "to_commit", "digest",
    "updater_changes", "issued_at", "expires_at",
})


def _settings() -> dict:
    settings = updates.config()
    if settings is None:
        raise AdminError("not_set_up", "updates from the phone are not set up on this computer")
    return settings


def _may(settings: dict, ctx: Ctx) -> bool:
    return any(a["device_id"] == ctx.device_id and a["public_key"] == ctx.device.public_key for a in settings["approvers"])


def _browsers(broker) -> list[dict]:
    """Linked Chromes, and whether each runs the extension files that came with this version."""
    want = updates.extension_version()
    if not want:
        return []
    return [
        {"name": name, "version": version, "current": version == want, "managed": bool(version), "developer": developer}
        for name, version, developer in broker.agent_fills.extension_versions()
    ]


@op("updates.status", Scope.READ, summary="Which version runs here, what is newer, and how the last update went")
def updates_status(broker, args: dict, ctx: Ctx) -> dict:
    code = updates.key_code(ctx.device.public_key)
    settings = updates.config()
    if settings is None:
        from agent_auth import separate

        return {"set_up": False, "possible": separate.load() is not None, "your_code": code}
    if not _may(settings, ctx) and not updates.status(settings)["waiting"] and updates.tell_phones(broker.devices):
        # A phone that another one signed for before this computer could follow that. It takes the updater a moment.
        for _ in range(20):
            time.sleep(0.25)
            settings = updates.config() or settings
            if _may(settings, ctx):
                break
    return {
        "set_up": True,
        "possible": True,
        "your_code": code,
        "you_may": _may(settings, ctx),
        "pair_to_allow": updates.pair_command() is not None,
        "who_may": [a["name"] for a in settings["approvers"]],
        **updates.status(settings),
        # From the settings, which only root writes, and after what the updater said.
        "repo": settings["repo"],
        "branch": settings["branch"],
        "extension": {"folder": str(updates.managed_extension() or ""), "browsers": _browsers(broker)},
    }


@op("updates.check", Scope.READ, kinds=("phone",), summary="Have the updater look for a newer version; the answer comes in updates.status")
def updates_check(broker, args: dict, ctx: Ctx) -> dict:
    settings = _settings()
    # Also while it says that it is installing: it may have been cut off in that, and a request is what starts it again.
    if not updates.status(settings)["waiting"]:
        updates.leave(settings, {"kind": "check"})
    return {"asked": True}


@op("updates.approve", Scope.WRITE, kinds=("phone",), summary="Hand the updater a signed approval of one exact version")
def updates_approve(broker, args: dict, ctx: Ctx) -> dict:
    settings = _settings()
    approval, sig = args.get("approval"), args.get("sig")
    if not isinstance(approval, dict) or set(approval) != FIELDS or not isinstance(sig, str) or len(sig) > 200:
        raise AdminError("bad_args", "approval must be a signed update approval")
    if not _may(settings, ctx):
        raise AdminError("not_allowed", "this phone may not update this computer")
    try:
        good = approval["device_id"] == ctx.device_id and signing.verify(ctx.device.public_key, approval, sig)
    except ValueError:
        good = False
    if not good:
        raise AdminError("bad_signature", "the approval's signature does not verify")
    if approval["broker_id"] != broker.broker_id:
        raise AdminError("wrong_broker", "the approval is for another computer")
    updates.leave(settings, {"kind": "apply", "approval": approval, "sig": sig})
    broker.audit.append(
        "update.approved", device_id=ctx.device_id, action=str(approval["action"]), from_commit=str(approval["from_commit"])[:40],
        to_commit=str(approval["to_commit"])[:40], digest=str(approval["digest"])[:64],
    )
    return {"handed_over": True}

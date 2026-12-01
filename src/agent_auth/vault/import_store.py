"""Storing what `importers.parse` read: the preview and the write, shared by every front end.

`agent-auth vault import` (Terminal), the Mac app, and any admin channel call
these, so the rules are the same everywhere: a preview names origins and
counts, never usernames or secrets; existing entries are kept unless
`replace`; a passkey already stored (same credential id) is not stored twice,
only its counter is raised; each item goes through the vault's normal sealed
path; the audit log names origin, account, kinds and source.
"""

from __future__ import annotations

from contextlib import nullcontext

from agent_auth.vault.importers import Entry, Parsed


def stored_index(vault) -> tuple[set[tuple[str, str, str]], set[str]]:
    """(origin, label, kind) of every stored item, and every stored passkey's credential id. No secrets."""
    items = vault.export()["items"].values()
    return (
        {(i["origin"], i["label"], i["kind"]) for i in items},
        {i["meta"].get("credential_id") for i in items if i["kind"] == "passkey"},
    )


def keep_kinds(parsed: Parsed, kinds: list[str]) -> None:
    for entry in parsed.entries:
        if "password" not in kinds:
            entry.password = None
        if "totp" not in kinds:
            entry.totp = None
        if "passkey" not in kinds:
            entry.passkeys = []
    parsed.entries = [e for e in parsed.entries if e.kinds()]


def by_origin(parsed: Parsed) -> dict[str, list[Entry]]:
    out: dict[str, list[Entry]] = {}
    for entry in parsed.entries:
        out.setdefault(entry.origin, []).append(entry)
    return dict(sorted(out.items()))


def already_stored(entry: Entry, have: set, have_passkeys: set) -> int:
    n = sum(c.credential_id in have_passkeys for c in entry.passkeys)
    return n + sum((entry.origin, entry.label, k) in have for k in ("password", "totp") if getattr(entry, k))


def preview(parsed: Parsed, index: tuple[set, set] | None) -> dict:
    """What a person sees before choosing: per origin, counts only. `index` None = vault not read."""
    skipped: dict[str, set[str]] = {}
    for s in parsed.skipped:
        skipped.setdefault(s.reason, set()).add(s.origin or "(no web address)")
    return {
        "format": parsed.format,
        "sites": [
            {
                "origin": origin,
                "accounts": len(entries),
                "passwords": sum(e.password is not None for e in entries),
                "totps": sum(e.totp is not None for e in entries),
                "passkeys": sum(len(e.passkeys) for e in entries),
                "already_stored": None if index is None else sum(already_stored(e, *index) for e in entries),
            }
            for origin, entries in by_origin(parsed).items()
        ],
        "skipped": [{"reason": r, "origins": sorted(o)} for r, o in sorted(skipped.items())],
        "notes": list(parsed.notes),
        "has_passkeys": any(e.passkeys for e in parsed.entries),
    }


def import_entries(vault, audit, entries: list[Entry], *, replace: bool, source: str) -> dict[str, int]:
    """Store `entries` (already chosen by the person). Raises the vault's NoDevice if nothing can be sealed.

    Returns counts: password, totp, passkey (stored), skipped (already there).
    """
    have, have_passkeys = stored_index(vault)
    counts = {"password": 0, "totp": 0, "passkey": 0, "skipped": 0}
    batch = getattr(vault, "batch", None)
    with batch() if batch else nullcontext():
        _store(vault, audit, entries, have, have_passkeys, counts, replace=replace, source=source)
    return counts


def _store(vault, audit, entries, have, have_passkeys, counts, *, replace: bool, source: str) -> None:
    for entry in entries:
        done = []
        for kind, value in (("password", entry.password), ("totp", entry.totp)):
            if value is None:
                continue
            if (entry.origin, entry.label, kind) in have and not replace:
                counts["skipped"] += 1
                continue
            (vault.set_password if kind == "password" else vault.set_totp)(entry.origin, entry.label, value)
            done.append(kind)
        for cred in entry.passkeys:
            if cred.credential_id in have_passkeys:
                vault.bump_sign_count(cred.credential_id, cred.sign_count)  # never lowers it
                counts["skipped"] += 1
                continue
            vault.save_passkey(entry.origin, entry.label, cred)
            have_passkeys.add(cred.credential_id)
            done.append("passkey")
        for kind in done:
            counts[kind] += 1
        if done:
            audit.append("vault.imported", origin=entry.origin, account=entry.label, kinds=sorted(set(done)), source=source)

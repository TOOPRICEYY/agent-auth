"""Writing policy.toml for the person, through the broker.

The file stays the source of truth and stays human-readable; this module is
the only writer the admin apps use. Every change is made to the parsed file,
written to a temporary copy, loaded by the same parser the broker uses (so a
change the broker would reject is never saved), and only then swapped in.
The running broker's PolicyEngine is updated in place, so every component
holding a reference to it (vault sealing, approval checks, grants) sees the
new rules at once.

Comments in a hand-edited file are not kept on the first write. The file as
it was is saved next to it as policy.toml.hand-edited, once.
"""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

from agent_auth.policy.engine import PolicyEngine, origin_of

# Settings the apps may change, and the type each must have. Anything else in
# the file is kept as it is but cannot be set from an app.
SETTABLE: dict[str, type | tuple[type, ...]] = {
    "approval": str,
    "max_grant_ttl": (str, int),
    "methods": list,
    "approvers": list,
    "same_machine": bool,
    "passkey_button": str,
    "blocked": bool,
    "fill_in_browser": bool,
    "agent_fill": bool,
    "agent_session": bool,
    "manual_fill": bool,
    "login_url": str,
}


def settable() -> dict[str, type | tuple[type, ...]]:
    """The settings this broker's policy engine actually knows.

    The Chrome extension's settings exist only on a broker that has that
    support; offering them elsewhere would let a change pass here and then
    be refused by the parser.
    """
    from dataclasses import fields

    from agent_auth.policy.engine import SitePolicy

    have = {f.name for f in fields(SitePolicy)} | {"max_grant_ttl"}
    return {k: v for k, v in SETTABLE.items() if k in have}


class PolicyError(ValueError):
    """The change was refused; the file is unchanged."""


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)  # a JSON string is a valid TOML basic string
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise PolicyError(f"cannot write {type(value).__name__} to policy.toml")


def _table(lines: list[str], header: str, body: dict) -> None:
    lines.append(header)
    for key in sorted(body):
        lines.append(f"{key} = {_toml_value(body[key])}")
    lines.append("")


def dumps(raw: dict) -> str:
    lines = ["# Written by agent-auth. Edit by hand or from the approver apps.", ""]
    if raw.get("default"):
        _table(lines, "[default]", raw["default"])
    if raw.get("prompts"):
        _table(lines, "[prompts]", raw["prompts"])
    for origin in sorted(raw.get("site", {})):
        _table(lines, f"[site.{json.dumps(origin)}]", raw["site"][origin])
    return "\n".join(lines)


class PolicyStore:
    def __init__(self, path: Path, engine: PolicyEngine | None = None):
        self.path = path
        self.engine = engine

    def raw(self) -> dict:
        if not self.path.exists():
            return {}
        return tomllib.loads(self.path.read_text())

    def _check(self, key: str, value: object) -> None:
        known = settable()
        if key not in known:
            raise PolicyError(f"{key!r} cannot be set on this broker")
        if not isinstance(value, known[key]) or (isinstance(value, bool) and known[key] in (int, (str, int))):
            raise PolicyError(f"{key!r} has the wrong type")
        if isinstance(value, list) and not all(isinstance(v, str) for v in value):
            raise PolicyError(f"{key!r} must be a list of names")

    def _write(self, raw: dict) -> PolicyEngine:
        text = dumps(raw)
        tmp = self.path.with_suffix(".toml.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        try:
            loaded = PolicyEngine.load(tmp)  # the broker's own parser decides
        except (ValueError, tomllib.TOMLDecodeError) as e:
            tmp.unlink(missing_ok=True)
            raise PolicyError(str(e)) from e
        if self.path.exists():
            keep = self.path.with_name(self.path.name + ".hand-edited")
            if not keep.exists() and not self.path.read_text().startswith("# Written by agent-auth."):
                keep.write_text(self.path.read_text())
                keep.chmod(0o600)
        os.replace(tmp, self.path)
        if self.engine is not None:
            self.engine.replace_with(loaded)
        return loaded

    def set_site(self, url: str, set_: dict | None = None, unset: list[str] | None = None) -> str:
        origin = origin_of(url)
        raw = self.raw()
        sites = raw.setdefault("site", {})
        # A site may have been written under a spelling that normalises to the same origin.
        key = next((k for k in sites if origin_of(k) == origin), origin)
        row = dict(sites.get(key, {}))
        for k, v in (set_ or {}).items():
            self._check(k, v)
            row[k] = v
        for k in unset or []:
            if k not in settable():
                raise PolicyError(f"{k!r} cannot be changed from an app")
            row.pop(k, None)
        sites.pop(key, None)
        if row:
            sites[origin] = row
        self._write(raw)
        return origin

    def set_prompts(self, **seconds: int) -> None:
        """Change what is named (policy/engine.py, PROMPT_SETTINGS); the rest of [prompts] stays."""
        raw = self.raw()
        raw["prompts"] = {**raw.get("prompts", {}), **seconds}
        self._write(raw)

    def remove_site(self, url: str) -> bool:
        origin = origin_of(url)
        raw = self.raw()
        sites = raw.get("site", {})
        doomed = [k for k in sites if origin_of(k) == origin]
        for k in doomed:
            del sites[k]
        if doomed:
            self._write(raw)
        return bool(doomed)

    def set_default(self, set_: dict | None = None, unset: list[str] | None = None) -> None:
        raw = self.raw()
        row = dict(raw.get("default", {}))
        for k, v in (set_ or {}).items():
            self._check(k, v)
            row[k] = v
        for k in unset or []:
            row.pop(k, None)
        raw["default"] = row
        self._write(raw)

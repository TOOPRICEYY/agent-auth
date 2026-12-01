"""Lockout: "deny everything for the next N hours", set from an approver app.

While locked, the broker asks no approver and uses no standing grant: every
login the agent tries fails at once. Setting it also ends every standing grant.
It is a file under the broker's home so the CLI, the daemon and a restart all
see it; it can be lifted early only by an admin call (or by deleting the file
as the broker's OS user, which an agent in separate-user mode cannot do).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

MAX_LOCKOUT_S = 30 * 24 * 3600


class Lockout:
    def __init__(self, path: Path, clock: Callable[[], float] = time.time):
        self._path = path
        self._clock = clock

    def state(self) -> dict:
        """{"locked": bool, "until": unix seconds or 0, "by": device id or ""}."""
        try:
            raw = json.loads(self._path.read_text())
            until, by = int(raw.get("until", 0)), str(raw.get("by", ""))
        except (FileNotFoundError, ValueError, TypeError):
            # A corrupt file fails closed only if it exists and is unreadable as
            # JSON: then we cannot tell, so treat it as locked for an hour.
            if self._path.exists():
                return {"locked": True, "until": int(self._clock()) + 3600, "by": "unreadable lockout file"}
            return {"locked": False, "until": 0, "by": ""}
        return {"locked": until > self._clock(), "until": until, "by": by}

    def locked(self) -> bool:
        return self.state()["locked"]

    def set(self, seconds: int, by: str) -> int:
        if not 0 < seconds <= MAX_LOCKOUT_S:
            raise ValueError(f"lockout must be between 1 second and {MAX_LOCKOUT_S // 86400} days")
        until = int(self._clock()) + int(seconds)
        current = self.state()
        if current["locked"] and current["until"] > until:
            until = current["until"]  # never shorten a lockout by setting a new one
        from agent_auth.files import write_private

        write_private(self._path, json.dumps({"until": until, "by": by}))
        return until

    def clear(self) -> None:
        self._path.unlink(missing_ok=True)

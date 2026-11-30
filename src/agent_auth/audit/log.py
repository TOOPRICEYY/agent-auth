"""Append-only, hash-chained audit log.

Each line is a JSON object holding the SHA-256 of the previous line. Editing or
deleting a line breaks every hash after it, so `verify()` detects tampering by
anything that cannot also rewrite the whole tail. It is evidence, not
prevention: a process running as the same OS user can still replace the file.

Never log secrets, OTP codes, cookies or signatures here. Callers pass labels.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path):
        self._path = path
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self._path.exists():
            return GENESIS
        last = GENESIS
        with self._path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = hashlib.sha256(line.rstrip(b"\n")).hexdigest()
        return last

    def append(self, event: str, **fields) -> dict:
        row = {"ts": int(time.time()), "event": event, **fields, "prev": self._last}
        line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not self._path.exists()
        with self._path.open("ab") as f:
            f.write(line + b"\n")
        if fresh:
            self._path.chmod(0o600)
        self._last = hashlib.sha256(line).hexdigest()
        return row

    def verify(self) -> tuple[bool, int]:
        """Return (intact, number_of_good_lines)."""
        if not self._path.exists():
            return True, 0
        prev = GENESIS
        count = 0
        with self._path.open("rb") as f:
            for raw in f:
                line = raw.rstrip(b"\n")
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    return False, count
                if row.get("prev") != prev:
                    return False, count
                prev = hashlib.sha256(line).hexdigest()
                count += 1
        return True, count

    def tail(self, n: int = 50) -> list[dict]:
        if not self._path.exists():
            return []
        lines = self._path.read_text().splitlines()[-n:]
        return [json.loads(line) for line in lines if line.strip()]

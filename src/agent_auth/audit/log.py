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
import os
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: no advisory lock; the tail is still re-read on every append
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path):
        self._path = path

    @staticmethod
    def _tail_hash(f) -> str:
        """Hash of the last non-empty line of an open file, reading from the end."""
        f.seek(0, os.SEEK_END)
        end = f.tell()
        tail = b""
        while end > 0:
            start = max(0, end - 4096)
            f.seek(start)
            tail = f.read(end - start) + tail
            lines = [line for line in tail.split(b"\n") if line.strip()]
            # More than one line in hand (or the whole file) means the last one is complete.
            if lines and (len(lines) > 1 or start == 0):
                return hashlib.sha256(lines[-1]).hexdigest()
            end = start
        return GENESIS

    def append(self, event: str, **fields) -> dict:
        """Append one entry, chained to whatever is last in the file right now.

        The daemon and the CLI (`agent-auth pair`, `devices --remove`) are
        separate processes writing the same log, so the chain head is read from
        the file under an exclusive lock on every append, never remembered.
        """
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+b") as f:
            if fcntl is not None:
                fcntl.flock(f, fcntl.LOCK_EX)  # released when the file closes
            row = {"ts": int(time.time()), "event": event, **fields, "prev": self._tail_hash(f)}
            line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
            f.seek(0, os.SEEK_END)
            f.write(line + b"\n")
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

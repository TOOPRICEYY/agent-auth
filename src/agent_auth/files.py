"""Writing the broker's own state files.

Every one of them is read again by another call, another thread or another
process (the CLI beside the daemon), and several decide who is trusted. A
plain write_text can be caught half-done by a reader, or cut short by a
crash, and for a moment the file exists with the default mode before chmod
runs. So: write a private temporary file beside it, flush it to disk, and
rename it over the old one, which readers see as all-or-nothing.
"""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path


def write_private(path: Path, data: bytes | str) -> None:
    """Replace `path` with `data`, mode 0600, atomically."""
    if isinstance(data, str):
        data = data.encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def locked(path: Path):
    """Hold an exclusive lock for a read-change-write of `path`, across threads and processes.

    The lock is on a file beside it, not on the file itself: the file is
    replaced by rename, and a lock on the old one would guard nothing.
    """
    try:
        import fcntl
    except ImportError:  # Windows: no flock; the writes are still atomic
        yield
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_name(f".{path.name}.lock"), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def trim_log(path: Path, limit: int = 10 * 1024 * 1024) -> None:
    """Move a log that has grown past `limit` to `<name>.1`, replacing the one before it.

    Copied and emptied rather than renamed: the daemon's output is this very
    file, opened for appending, and goes on at the new end.
    """
    try:
        if path.stat().st_size <= limit:
            return
        keep = path.with_name(path.name + ".1")
        with open(path, "rb") as f:
            f.seek(-limit, os.SEEK_END)
            write_private(keep, f.read())
        os.truncate(path, 0)
    except OSError:
        pass  # a log is not worth failing over

"""A port for a server that a test starts in another process, or later."""

from __future__ import annotations

import random
import socket

_random = random.SystemRandom()  # not seeded alike in every process of a parallel run


def free_port() -> int:
    """Below the ports that systems hand out by themselves (from 32768 on Linux, 49152 on a Mac).

    One of those, freed again here, is soon given to somebody else's connection. With eight processes testing side by
    side that happens, and then the server that was to have it does not start.
    """
    for _ in range(200):
        port = _random.randrange(20_000, 32_000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise AssertionError("no port is free")

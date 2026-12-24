"""Sites where signing in in agent-auth's own browser did not help the last time.

Some sites answer that browser with an error, and some take the login there and
then refuse the session in the owner's Chrome. The way that does work asks the
phone anew, so finding out again each time costs the owner an approval that
leads nowhere, or everyone a wait. So it is noted, and for a while the
sign-in goes straight on to what comes after (daemon/handing_over.py, _browser_session).

Nothing is decided by it but the order: what comes after has its own rules and
its own approval. It is forgotten when the site does take a session, and after
a while by itself, since sites change.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from pathlib import Path

from agent_auth.files import locked, write_private

log = logging.getLogger("agent_auth")

SURE_S = 7 * 24 * 3600  # it refused, or did not take the session
UNSURE_S = 3600  # it could not be reached or showed no form there: that can be the network, or a bad moment
MOST = 500


class TurnedAway:
    def __init__(self, path: Path, clock: Callable[[], float] = time.time):
        self._path = path
        self._clock = clock

    def _read(self) -> dict[str, int]:
        now = self._clock()
        try:
            return {str(o): int(until) for o, until in json.loads(self._path.read_text()).items() if now < int(until) <= now + SURE_S}
        except (OSError, ValueError, TypeError, AttributeError):
            return {}  # not known: the usual way is tried

    def _write(self, change: Callable[[dict[str, int]], object]) -> None:
        try:
            with locked(self._path):
                sites = self._read()
                before = dict(sites)
                change(sites)
                if sites != before:
                    write_private(self._path, json.dumps(dict(sorted(sites.items(), key=lambda s: s[1])[-MOST:])))
        except OSError as e:
            log.warning("could not note how a site took a sign-in: %s", e)

    def note(self, origin: str, sure: bool) -> None:
        """Counted from the first time, so that a site which has changed is found out."""
        until = int(self._clock()) + (SURE_S if sure else UNSURE_S)
        self._write(lambda sites: sites.setdefault(origin, until))

    def forget(self, origin: str) -> None:
        if origin in self._read():
            self._write(lambda sites: sites.pop(origin, None))

    def __contains__(self, origin: str) -> bool:
        return origin in self._read()

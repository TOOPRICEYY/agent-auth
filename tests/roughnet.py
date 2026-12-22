"""A real relay on a real socket, behind a link that can be cut, stalled or slowed.

The other relay tests run it in-process, where a request cannot be lost
half-way. Here it can: the broker talks through `Link`, and the relay can be
stopped and started again as an upgrade or a crash would.
"""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import uvicorn

from agent_auth_relay import app as relay_app
from agent_auth_relay.store import Store


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveRelay:
    """The relay under uvicorn. What is in flight is lost by stop(); the mailbox list is not, as in production."""

    def __init__(self, state: Path, providers: dict | None = None):
        self.state, self.providers, self.port = state, providers or {}, free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.start()

    def start(self) -> None:
        app = relay_app.create_app(Store(self.state), providers=self.providers)
        self._server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", timeout_graceful_shutdown=0)
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started:
            assert time.monotonic() < deadline, "the relay did not start"
            time.sleep(0.01)

    def stop(self) -> None:
        self._server.should_exit = self._server.force_exit = True
        self._thread.join(10)


class Link:
    """A TCP forwarder standing for the network between two machines."""

    def __init__(self, upstream: int):
        self.upstream, self.up, self.delay, self.mute = upstream, True, 0.0, False
        self._open: list[socket.socket] = []
        self._listen = socket.create_server(("127.0.0.1", 0))
        self.port = self._listen.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._accept, daemon=True).start()

    def cut(self, *, stay_down: bool = False) -> None:
        """Drop every connection now; with `stay_down`, refuse new ones until restore()."""
        self.up = not stay_down
        open_now, self._open = self._open, []
        for s in open_now:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def restore(self) -> None:
        self.up = True

    def close(self) -> None:
        self._listen.close()
        self.cut(stay_down=True)

    def _accept(self) -> None:
        while True:
            try:
                near, _ = self._listen.accept()
            except OSError:
                return
            if not self.up:
                near.close()
                continue
            try:
                far = socket.create_connection(("127.0.0.1", self.upstream), timeout=2)
            except OSError:
                near.close()
                continue
            far.settimeout(None)
            self._open += [near, far]
            threading.Thread(target=self._pipe, args=(near, far, False), daemon=True).start()
            threading.Thread(target=self._pipe, args=(far, near, True), daemon=True).start()

    def _pipe(self, a: socket.socket, b: socket.socket, answer: bool) -> None:
        try:
            while data := a.recv(65536):
                if self.delay:
                    time.sleep(self.delay)
                if answer and self.mute:
                    break  # the relay did the work; its answer never arrives
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

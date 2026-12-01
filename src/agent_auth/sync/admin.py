"""`agent-auth sync ...`: commands a person runs. None of them is an MCP tool."""

from __future__ import annotations

import getpass
import subprocess
import sys
import time
from pathlib import Path

import httpx

from agent_auth import ensure_home
from agent_auth.audit.log import AuditLog
from agent_auth.sync import PORT, client, peers as peers_mod, tailnet


def listener_ok(address: str) -> bool:
    try:
        with httpx.Client(timeout=2.0, trust_env=False) as http:
            return http.get(f"http://{address}/healthz").status_code == 200
    except httpx.HTTPError:
        return False


def ensure_listener(home: Path) -> str:
    """Start `sync serve` in the background if it is not running. Returns this machine's sync address."""
    address = f"{tailnet.bind_address()}:{PORT}"
    if listener_ok(address):
        return address
    import os

    log = os.fdopen(os.open(home / "sync.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", buffering=1)
    subprocess.Popen(
        [sys.executable, "-m", "agent_auth", "sync", "serve"], stdout=log, stderr=subprocess.STDOUT, start_new_session=True
    )
    for _ in range(40):
        time.sleep(0.25)
        if listener_ok(address):
            return address
    raise SystemExit(f"the sync listener did not start. See {home / 'sync.log'}")


def run(args) -> int:
    home = ensure_home()
    registry = peers_mod.PeerRegistry(home / "peers.json")
    try:
        if args.sync_cmd == "serve":
            from agent_auth.sync.server import serve

            serve(home)
            return 0

        if args.sync_cmd == "invite":
            address = ensure_listener(home)
            invite = peers_mod.open_invite(home, peers_mod.load_identity(home), address)
            print("On the other computer run `agent-auth sync join` and paste this line when asked.")
            print("It works once and expires in 10 minutes. Treat it like a password until then.\n")
            print(invite.to_code())
            return 0

        if args.sync_cmd == "join":
            code = args.code or getpass.getpass("Invite code (hidden): ")
            address = ensure_listener(home)
            peer = client.join(home, code, address)
            print(f"Linked with {peer.name} ({peer.node_id}) at {peer.address}.")
            result = client.sync_with(home, peer)
            print(f"First sync: {result.detail if result.ok else 'failed, ' + result.detail}")
            return 0 if result.ok else 1

        if args.sync_cmd == "now":
            if not registry.list():
                print("No linked computers. Run `agent-auth sync invite` on one and `sync join` on the other.")
                return 1
            results = client.sync_all(home)
            for r in results:
                print(f"{r.peer}\t{'ok' if r.ok else 'FAILED'}\t{r.detail}")
            return 0 if all(r.ok for r in results) else 1

        if args.sync_cmd == "peers":
            for p in registry.list():
                print(f"{p.node_id}\t{p.name}\t{p.address}\tsince {time.strftime('%Y-%m-%d', time.localtime(p.added_at))}")
            if not registry.list():
                print("No linked computers.")
            return 0

        if args.sync_cmd == "remove":
            if not registry.remove(args.node_id):
                print(f"no such peer: {args.node_id}")
                return 1
            AuditLog(home / "audit.jsonl").append("sync.peer_removed", peer=args.node_id)
            print(f"Removed {args.node_id}. Remove this machine on that one too, or it will keep trying.")
            return 0
    except (tailnet.NoTailnet, ValueError) as e:
        print(e)
        return 1
    return 2


def start_if_linked(home: Path) -> None:
    """Called when the daemon starts: keep sync running on machines that use it. Never raises."""
    try:
        if peers_mod.PeerRegistry(home / "peers.json").list():
            ensure_listener(home)
    except (SystemExit, Exception):
        pass  # no tailnet right now, or the port is busy; `agent-auth sync now` will say why


def sync_quietly(home: Path) -> None:
    """After a local change: push it out if peers exist. Never fails the command that called it."""
    try:
        if peers_mod.PeerRegistry(home / "peers.json").list():
            failed = [r for r in client.sync_all(home) if not r.ok]
            for r in failed:
                print(f"(sync with {r.peer} did not happen: {r.detail}. It will be retried.)")
    except Exception as e:
        print(f"(sync skipped: {type(e).__name__})")

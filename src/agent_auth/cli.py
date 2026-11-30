from __future__ import annotations

import argparse
import json
import sys
import urllib.request


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="agent-auth",
        description="Named website sessions for agents. Password never enters the agent.",
    )
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("mcp", help="stdio MCP server (default; starts the daemon if needed)")
    sub.add_parser("serve", help="run the daemon in the foreground")
    sub.add_parser("status", help="ping the daemon")
    pair = sub.add_parser("pair", help="pair a phone for approvals (shows a QR code)")
    pair.add_argument("--relay", required=True, help="URL of your agent-auth relay")
    pair.add_argument("--relay-token", default=None, help="relay admin token, if the relay requires one")
    dev = sub.add_parser("devices", help="list or remove paired phones")
    dev.add_argument("--remove", metavar="DEVICE_ID", default=None)
    aud = sub.add_parser("audit", help="show the audit log, or check it has not been altered")
    aud.add_argument("--verify", action="store_true")
    aud.add_argument("-n", type=int, default=20)

    args = p.parse_args(argv)
    cmd = args.cmd or "mcp"

    if cmd == "serve":
        import uvicorn
        from agent_auth import PORT
        from agent_auth.daemon import app

        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="info")
        return

    if cmd == "status":
        from agent_auth import BASE
        from agent_auth.ensure import daemon_ok

        if not daemon_ok():
            print("daemon down")
            sys.exit(1)
        with urllib.request.urlopen(f"{BASE}/health") as r:
            print(json.dumps(json.load(r), indent=2))
        return

    if cmd in ("pair", "devices", "audit"):
        from agent_auth import admin

        if cmd == "pair":
            sys.exit(admin.pair(args.relay, args.relay_token))
        if cmd == "devices":
            sys.exit(admin.devices(args.remove))
        sys.exit(admin.audit(args.verify, args.n))

    from agent_auth.mcp_server import run_mcp

    run_mcp()


if __name__ == "__main__":
    main()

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
    dev.add_argument(
        "--grant",
        metavar="DEVICE_ID",
        default=None,
        help="give a newly paired phone the existing vault keys; approved on a phone that already has them",
    )
    dev.add_argument("--via", metavar="DEVICE_ID", default=None, help="which existing phone to ask (default: any)")
    gr = sub.add_parser("grants", help="show approvals that are still standing, or end them all now")
    gr.add_argument("--revoke", action="store_true", help="end every standing approval immediately")
    aud = sub.add_parser("audit", help="show the audit log, or check it has not been altered")
    aud.add_argument("--verify", action="store_true")
    aud.add_argument("-n", type=int, default=20)

    vault = sub.add_parser("vault", help="store, list or remove logins (keys are sealed to your phone)")
    vsub = vault.add_subparsers(dest="vault_cmd", required=True)
    vadd = vsub.add_parser("add", help="store a login; secrets are typed at a hidden prompt")
    vadd.add_argument("url")
    vadd.add_argument("--label", default="default", help="name for this account, shown on the phone")
    vadd.add_argument("--username", default=None)
    vadd.add_argument("--totp", action="store_true", help="also store an authenticator seed")
    vadd.add_argument("--totp-only", action="store_true", help="store only an authenticator seed")
    vsub.add_parser("list", help="show stored accounts (labels only)")
    vrm = vsub.add_parser("remove", help="delete stored secrets for an account")
    vrm.add_argument("url")
    vrm.add_argument("--label", default="default")
    vrm.add_argument("--kind", choices=["password", "totp", "passkey"], default=None)

    vimp = vsub.add_parser(
        "import",
        help="import logins from a password manager export, only for sites you name (preview by default)",
    )
    vimp.add_argument("file", help="the export file, or - to read it from stdin (use - in separate-user mode)")
    vimp.add_argument("--format", default="auto", choices=["auto", "csv", "bitwarden", "1pux", "cxf"])
    vimp.add_argument("--site", action="append", default=[], help="import this site (repeatable)")
    vimp.add_argument("--sites-from", metavar="FILE", default=None, help="import the sites listed in FILE, one per line")
    vimp.add_argument("--choose", action="store_true", help="ask site by site")
    vimp.add_argument("--replace", action="store_true", help="replace a password or seed already stored for the same account")
    vimp.add_argument(
        "--kind", action="append", choices=["password", "totp", "passkey"], default=None, help="import only these kinds"
    )
    vimp.add_argument("--dry-run", action="store_true", help="only show what the file contains (origins only)")
    vimp.add_argument("--json", action="store_true", help="print one JSON object instead of text (for the Mac app)")
    vimp.add_argument("--parse-only", action="store_true", help="preview without reading the vault (for the Mac app)")
    vimp.add_argument("--password-stdin", action="store_true", help="first line of stdin is the export's password")
    vimp.add_argument("--yes", action="store_true", help="skip the typed confirmation (the Mac app confirms instead)")

    pk = sub.add_parser("passkey", help="give the agent its own passkey for a site")
    pksub = pk.add_subparsers(dest="passkey_cmd", required=True)
    pkadd = pksub.add_parser("add", help="open the site's passkey settings and capture the passkey you register there")
    pkadd.add_argument("url", help="the page where the site lets you add a passkey (you must be signed in)")
    pkadd.add_argument("--label", default="default", help="name for this account, shown on the phone")
    pkadd.add_argument("--session", default="default", help="browser session to use")
    pkadd.add_argument("--wait", type=int, default=120, help="seconds to wait for you to register it")
    pkadd.add_argument(
        "--enclave",
        metavar="APPROVER",
        default="",
        help="enclave mode: the key is made and kept in this approver's Secure Enclave (device id or name) "
        "and never reaches this computer. That approver must then be online, and approve, for every sign-in",
    )

    sync = sub.add_parser("sync", help="keep the vault the same on your computers, over Tailscale")
    ssub = sync.add_subparsers(dest="sync_cmd", required=True)
    ssub.add_parser("invite", help="print a one-time code to paste on the other computer")
    sjoin = ssub.add_parser("join", help="link to the computer that made an invite code")
    sjoin.add_argument("code", nargs="?", default=None, help="omit to be asked for it (keeps it out of shell history)")
    ssub.add_parser("now", help="sync with every linked computer")
    ssub.add_parser("peers", help="list linked computers")
    srm = ssub.add_parser("remove", help="stop syncing with a computer")
    srm.add_argument("node_id")
    ssub.add_parser("serve", help="run the sync listener in the foreground")

    args = p.parse_args(argv)
    cmd = args.cmd or "mcp"

    if cmd == "serve":
        import uvicorn
        from agent_auth import PORT
        from agent_auth.daemon import app

        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="info")
        return

    if cmd == "status":
        from agent_auth import BASE, auth_headers
        from agent_auth.ensure import _local, daemon_ok

        if not daemon_ok():
            print("daemon down")
            sys.exit(1)
        with _local.open(urllib.request.Request(f"{BASE}/health", headers=auth_headers())) as r:
            print(json.dumps(json.load(r), indent=2))
        return

    if cmd == "grants":
        from agent_auth import BASE, auth_headers
        from agent_auth.ensure import _local, daemon_ok

        if not daemon_ok():
            print("The daemon is not running, so nothing is approved: approvals live only in its memory.")
            return
        if args.revoke:
            request = urllib.request.Request(f"{BASE}/grants/revoke", data=b"", method="POST", headers=auth_headers())
            with _local.open(request) as r:
                print(f"Ended {json.load(r)['revoked']} standing approval(s). The next login will ask again.")
            return
        with _local.open(urllib.request.Request(f"{BASE}/grants", headers=auth_headers())) as r:
            standing = json.load(r)["grants"]
        if not standing:
            print("Nothing is approved ahead of time. Every login will ask.")
        for g in standing:
            minutes = max(1, g["seconds_left"] // 60)
            print(f"{g['origin']}  {g['account']}  {', '.join(g['methods'])}  about {minutes} min left  (from {g['device_id']})")
        if standing:
            print("End them now with: agent-auth grants --revoke")
        return

    if cmd == "passkey":
        from agent_auth import admin

        sys.exit(admin.passkey_add(args.url, args.label, args.session, args.wait, args.enclave))

    if cmd == "sync":
        from agent_auth.sync import admin as sync_admin

        sys.exit(sync_admin.run(args))

    if cmd in ("pair", "devices", "audit", "vault"):
        from agent_auth import admin

        if cmd == "vault":
            if args.vault_cmd == "add":
                sys.exit(
                    admin.vault_add(
                        args.url, args.label, args.username, not args.totp_only, args.totp or args.totp_only
                    )
                )
            if args.vault_cmd == "import":
                sys.exit(
                    admin.vault_import(
                        args.file,
                        fmt=args.format,
                        sites=args.site,
                        sites_file=args.sites_from,
                        choose=args.choose,
                        replace=args.replace,
                        kinds=args.kind,
                        dry_run=args.dry_run,
                        as_json=args.json,
                        parse_only=args.parse_only,
                        yes=args.yes,
                        password_stdin=args.password_stdin,
                    )
                )
            if args.vault_cmd == "list":
                sys.exit(admin.vault_list())
            sys.exit(admin.vault_remove(args.url, args.label, args.kind))

        if cmd == "pair":
            sys.exit(admin.pair(args.relay, args.relay_token))
        if cmd == "devices":
            if args.grant:
                sys.exit(admin.grant_keys(args.grant, args.via))
            sys.exit(admin.devices(args.remove))
        sys.exit(admin.audit(args.verify, args.n))

    from agent_auth.mcp_server import run_mcp

    run_mcp()


if __name__ == "__main__":
    main()

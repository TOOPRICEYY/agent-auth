from __future__ import annotations

import argparse
import os
import json
import sys
import urllib.request
from pathlib import Path


# Commands that touch the vault, the approvers, the policy or the audit log.
_SERVICE_COMMANDS = {"serve", "pair", "devices", "audit", "vault", "passkey", "sync"}


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="agent-auth",
        description="Named website sessions for agents. Password never enters the agent.",
    )
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("mcp", help="stdio MCP server (default; starts the daemon if needed)")
    sub.add_parser("serve", help="run the daemon in the foreground")
    sub.add_parser("status", help="start the daemon if needed, then show its health")
    pair = sub.add_parser("pair", help="pair a phone for approvals (shows a QR code)")
    pair.add_argument("--relay", default=None, help="URL of a relay elsewhere (default: the relay installed on this computer)")
    pair.add_argument("--relay-token", default=None, help="relay admin token, if the relay requires one")
    pair.add_argument(
        "--start",
        action="store_true",
        help="print only the pairing link and return; pairing finishes in the background (used by the Mac app)",
    )
    dev = sub.add_parser("devices", help="list or remove paired phones")
    dev.add_argument("--remove", metavar="DEVICE_ID", default=None)
    dev.add_argument(
        "--grant",
        metavar="DEVICE_ID",
        default=None,
        help="make a newly paired device an approver and give it the existing vault keys; confirmed on a phone that already counts",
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

    relay = sub.add_parser("relay", help="the relay on this computer: install it as a service, or check it")
    relay_sub = relay.add_subparsers(dest="relay_cmd", required=True)
    relay_install = relay_sub.add_parser("install", help="run the relay at login, with HTTPS through Tailscale")
    relay_install.add_argument("--url", default=None, help="your own HTTPS address for it, instead of Tailscale")
    relay_install.add_argument("--port", type=int, default=8787)
    relay_install.add_argument("--https-port", type=int, default=8443)
    relay_install.add_argument(
        "--push", default=None, help="expo, apns, ntfy or none; several with commas (default: apns once a key is given, else expo)"
    )
    relay_install.add_argument("--apns-key", type=Path, default=None, help="the AuthKey_<KEY ID>.p8 from your Apple Developer account")
    relay_install.add_argument("--apns-team", default=None, help="your Apple team id")
    relay_install.add_argument("--apns-topic", default=None, help="the app's bundle id (default com.gabrielprice.agentauth)")
    relay_install.add_argument("--apns-key-id", default="", help="only if the .p8 is not named as Apple named it")
    relay_sub.add_parser("status", help="is it running, and reachable only the way it should be")
    relay_sub.add_parser("uninstall", help="stop it and remove the service (keeps mailboxes and token)")
    sub.add_parser("doctor", help="show which isolation level this installation gives, and what weakens it")

    args = p.parse_args(argv)
    cmd = args.cmd or "mcp"

    if cmd == "relay":
        from agent_auth import ensure_home, relay_service, separate

        installed = separate.load()
        if args.relay_cmd == "status":
            # In separate-user mode the configuration is public and the checks
            # are all things any user can try; no need for the broker's files.
            home = ensure_home() if installed is None or installed.is_service_process() else None
            sys.exit(relay_service.status(home or separate.CONFIG_DIR))
        if args.relay_cmd == "install":
            sys.exit(
                relay_service.install_user(
                    ensure_home(), port=args.port, https_port=args.https_port, url=args.url, push=args.push,
                    apns_key=args.apns_key, apns_team=args.apns_team, apns_topic=args.apns_topic,
                    apns_key_id=args.apns_key_id,
                )
            )
        sys.exit(relay_service.uninstall_user(ensure_home()))
    if cmd == "doctor":
        from agent_auth.doctor import run as doctor

        sys.exit(doctor())

    # Separate-user mode: everything that reads or changes the broker's own
    # files has to run as the service user. Hand over through sudo, which asks
    # for your password; that prompt is what keeps an agent from doing this.
    if cmd in _SERVICE_COMMANDS:
        from agent_auth import separate

        installed = separate.load()
        if installed and not installed.is_service_process():
            if cmd == "serve":
                command = ["sudo", "-n", *installed.sudo("serve")[1:]]
            else:
                given = list(sys.argv[1:] if argv is None else argv)
                command = installed.sudo(*given)
                print(f"This runs as {installed.service_user}: {' '.join(command)}", file=sys.stderr)
            os.execvp("sudo", command)

    if cmd == "serve":
        import uvicorn
        from agent_auth import PORT, separate
        from agent_auth.daemon import app

        installed = separate.load()
        if installed and installed.is_service_process() and not sys.stdout.isatty():
            # Started in the background by the agent's tools: the log goes in
            # the service account's own directory, where they cannot reach it.
            from agent_auth import ensure_home

            fd = os.open(ensure_home() / "daemon.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.dup2(fd, 1)
            os.dup2(fd, 2)
            os.close(fd)

        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="info")
        return

    if cmd == "status":
        from agent_auth import BASE, auth_headers
        from agent_auth.ensure import _local, ensure_daemon

        ensure_daemon()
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
        from agent_auth.approvals.devices import RegistryCorrupt

        try:
            if cmd == "vault":
                if args.vault_cmd == "add":
                    sys.exit(
                        admin.vault_add(
                            args.url, args.label, args.username, not args.totp_only, args.totp or args.totp_only
                        )
                    )
                if args.vault_cmd == "list":
                    sys.exit(admin.vault_list())
                sys.exit(admin.vault_remove(args.url, args.label, args.kind))
            if cmd == "pair":
                sys.exit(admin.pair(args.relay, args.relay_token, start_only=args.start))
            if cmd == "devices":
                if args.grant:
                    sys.exit(admin.grant_keys(args.grant, args.via))
                sys.exit(admin.devices(args.remove))
        except RegistryCorrupt as e:
            print(e, file=sys.stderr)
            sys.exit(2)
        sys.exit(admin.audit(args.verify, args.n))

    from agent_auth.mcp_server import run_mcp

    run_mcp()


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import os
import json
import sys
import urllib.request
from pathlib import Path


# Commands that touch the vault, the approvers, the policy or the audit log.
_SERVICE_COMMANDS = {"serve", "pair", "devices", "audit", "vault", "passkey", "sync"}


def _hand_over_export(given: list[str], path: str) -> list[str]:
    """Open the export as you and pass it to the service account as stdin.

    The service account then never needs permission to read your Downloads
    folder, and never gets it: it receives one open file, not a path.
    """
    takes_value = {"--format", "--site", "--sites-from", "--kind"}
    # Look only after the "vault import" words, so a file named "import" or "vault" is not mistaken for them.
    start = next((i + 2 for i in range(len(given) - 1) if given[i] == "vault" and given[i + 1] == "import"), 0)
    for i, arg in enumerate(given):
        if i >= start and arg == path and given[i - 1] not in takes_value:
            try:
                fd = os.open(path, os.O_RDONLY)
            except OSError as e:
                raise SystemExit(f"Could not open the export: {e.strerror}") from None
            os.dup2(fd, 0)
            os.close(fd)
            return [*given[:i], "-", *given[i + 1 :]]
    return given


STANDBY_CHECK_S = 2.0


def _serve(app, port: int, *, wait: bool = False) -> int:
    """Run the daemon, once per computer.

    The port is taken before anything else starts. Two agents starting up
    together each start a daemon; without this the second one would launch a
    browser driver and answer the phone's calls for a moment before finding
    the port in use.

    `wait` is for the boot service. An agent's tools may have started a daemon
    before it, and launchd starts its own again each time it exits, for ever.
    So that one stands by, and takes over when the other goes.
    """
    import errno
    import socket
    import time

    import uvicorn

    from agent_auth.ensure import ALREADY_RUNNING

    said = False
    while True:
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(128)  # now, not when the app is ready: on Linux only a listening socket keeps a second one off
            break
        except OSError as e:
            sock.close()
            if e.errno != errno.EADDRINUSE:
                raise
        if not said:
            print(f"Port {port} is in use: another agent-auth daemon is running or starting.", file=sys.stderr, flush=True)
            said = True
        if not wait:
            return ALREADY_RUNNING
        time.sleep(STANDBY_CHECK_S)
    # A stop must not wait for long polls and for logins waiting on a phone,
    # which can be minutes; launchd kills what takes over twenty seconds, and
    # a killed daemon cannot close its browsers.
    config = uvicorn.Config(app, log_level="info", timeout_graceful_shutdown=3)
    uvicorn.Server(config).run(sockets=[sock])
    return 0


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["native-host"]:
        # Started by Chrome for the extension, never by a person, and Chrome
        # chooses the arguments: handled before the parser sees them.
        from agent_auth import native_host

        sys.exit(native_host.main(argv[1:]))
    p = argparse.ArgumentParser(
        prog="agent-auth",
        description="Named website sessions for agents. Password never enters the agent.",
    )
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("mcp", help="stdio MCP server (default; starts the daemon if needed)")
    serve = sub.add_parser("serve", help="run the daemon in the foreground")
    serve.add_argument("--wait", action="store_true", help="if another daemon is running, stand by and take over when it stops")
    sub.add_parser("status", help="start the daemon if needed, then show its health")
    pair = sub.add_parser("pair", help="pair a phone for approvals (shows a QR code)")
    pair.add_argument("--relay", default=None, help="URL of a relay elsewhere (default: the relay installed on this computer)")
    pair.add_argument("--relay-token", default=None, help="relay admin token, if the relay requires one")
    pair.add_argument(
        "--start",
        action="store_true",
        help="print only the pairing link and return; pairing finishes in the background (used by the Mac app)",
    )
    pair.add_argument("--witness", action="store_true", help=argparse.SUPPRESS)  # scripts/updater.py holds the secret of the code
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
    vdef = vsub.add_parser("default", help="which account a site uses when none is named; without --label, show it")
    vdef.add_argument("url")
    vdef.add_argument("--label", default=None, help="make this account the default")
    vdef.add_argument("--none", action="store_true", help="have no default: the agent has to name one")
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

    chrome = sub.add_parser("chrome", help="set up the Chrome extension that fills logins into your own browser")
    csub = chrome.add_subparsers(dest="chrome_cmd", required=True)
    cinst = csub.add_parser("install", help="let the extension reach agent-auth, and say where to load it from")
    cinst.add_argument("--browser", choices=["chrome", "chromium", "brave", "edge"], default="chrome")
    cinst.add_argument(
        "--extension-id",
        action="append",
        default=None,
        help="only if you load the extension under an ID other than its built-in one",
    )
    csub.add_parser("path", help="print the folder to choose under chrome://extensions, Load unpacked")
    cagent = csub.add_parser("agent", help="sites where you told the agent, from your phone, never to ask for a fill")
    cagent.add_argument("--allow", metavar="SITE", help="let the agent ask on this site again, e.g. https://example.com")
    cguard = csub.add_parser("guard", help="MCP server: a Chrome for the agent alone, which it cannot see into while a login is filled")
    cguard.add_argument("--profile", type=Path, default=None, help="folder this Chrome keeps its data in (default ~/.agent-auth-chrome)")
    cguard.add_argument("--chrome", default=None, metavar="PATH", help="the browser to start (default: Google Chrome)")
    cguard.add_argument("--allow", action="append", metavar="SITE", help="only let it open these sites, e.g. https://example.com (repeatable)")
    cguard.add_argument("--headless", action="store_true", help="without a window")
    cguard.add_argument("--chrome-arg", action="append", metavar="ARG", help="one more argument for Chrome (repeatable, as --chrome-arg=--name)")
    cguard.add_argument("--server", default=None, metavar="PATH", help="an installed chrome-devtools-mcp.js, instead of fetching it with npx")
    csub.add_parser("list", help="the linked Chromes heard from in the last week, by name")
    cforget = csub.add_parser("forget", help="remove a Chrome you no longer use, so that the agent is not asked which one it means")
    cforget.add_argument("name", help="its name, or the start of it, as `agent-auth chrome list` shows it")
    csub.add_parser("links", help="addresses you linked on your phone, where a login of another address may be used too")
    cunlink = csub.add_parser("unlink", help="take such a link back; your phone asks again the next time")
    cunlink.add_argument("login", help="the address the login is stored for, e.g. https://signin.example.com")
    cunlink.add_argument("address", help="the other address, as `agent-auth chrome links` shows it")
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

    if cmd == "chrome":
        from agent_auth import HOME, native_host, updates

        if args.chrome_cmd == "guard":
            from agent_auth import chrome_guard

            try:
                chrome_guard.run(
                    (args.profile or Path.home() / ".agent-auth-chrome").expanduser().resolve(),
                    chrome=args.chrome, allow=args.allow, headless=args.headless, chrome_args=args.chrome_arg,
                    server=["node", args.server] if args.server else None,
                )
            except ValueError as e:
                print(e, file=sys.stderr)
                sys.exit(2)
            return
        folder = native_host.extension_dir()
        if args.chrome_cmd == "path":
            print(folder)
            return
        if args.chrome_cmd in ("agent", "list", "forget", "links", "unlink"):
            from agent_auth import separate

            installed = separate.load()
            if installed and not installed.is_service_process():
                # These lists are the broker's, not files of yours.
                command = installed.sudo(*(sys.argv[1:] if argv is None else argv))
                print(f"This runs as {installed.service_user}: {' '.join(command)}", file=sys.stderr)
                os.execvp("sudo", command)
            from agent_auth import ensure_home
            from agent_auth.approvals.agent_fill import AgentFills
            from agent_auth.audit.log import AuditLog

            home = ensure_home()
            desk = AgentFills(home / "agent-fill-blocked.json", AuditLog(home / "audit.jsonl"))
            if args.chrome_cmd in ("links", "unlink"):
                from agent_auth.approvals.links import Links

                links = Links(home / "links.json", AuditLog(home / "audit.jsonl"))
                if args.chrome_cmd == "unlink":
                    gone = links.remove(args.login.rstrip("/"), args.address.rstrip("/"), by="this computer")
                    print("Unlinked." if gone else "Those two are not linked. `agent-auth chrome links` shows what is.")
                    sys.exit(0 if gone else 1)
                rows = links.all()
                print("A login stored for one address may be used on the other:" if rows else "No addresses are linked.")
                for r in rows:
                    print(f"  {r['login']} -> {r['address']}    ({'codes only' if r['scope'] == 'code' else 'password and codes'})")
                return
            if args.chrome_cmd == "list":
                names = [name for name, _ in desk.browsers()]
                print("\n".join(names) if names else "No linked Chrome has been heard from in the last week.")
                return
            if args.chrome_cmd == "forget":
                gone = desk.forget(args.name)
                if gone is None:
                    print(f"No one Chrome is called “{args.name}”. `agent-auth chrome list` shows them.")
                    sys.exit(1)
                print(f"Forgot “{gone}”. If it is still in use it comes back within a minute.")
                return
            if args.allow:
                site = args.allow.rstrip("/")
                print(f"The agent may ask on {site} again." if desk.unblock(site) else f"{site} was not on the list.")
                return
            sites = desk.blocked_sites()
            print("The agent may not ask for fills on:" if sites else "No site is closed to the agent from your phone.")
            for site in sites:
                print(f"  {site}    (reopen with: agent-auth chrome agent --allow {site})")
            return
        ids = args.extension_id or [native_host.EXTENSION_ID]
        if any(not (len(i) == 32 and set(i) <= set("abcdefghijklmnop")) for i in ids):
            print("An extension ID is 32 letters from a to p, as shown on chrome://extensions.")
            sys.exit(2)
        manifest = native_host.install(args.browser, ids, HOME / "chrome-native-host")
        print(f"Wrote {manifest}")
        print()
        print("Now, in the browser:")
        print("  1. Open chrome://extensions and switch on Developer mode.")
        print(f"  2. Load unpacked, and choose: {folder}")
        if updates.managed_extension():
            print("     Once is enough: agent-auth keeps the files in that folder up to date, and the extension")
            print("     starts on the new ones by itself. Loaded from another folder before? Load this one instead.")
        else:
            print("     Already loaded? After an update, press its reload button there, by hand.")
        print("  3. Chrome then shows agent-auth's own page there: turn on Allow in Incognito. Some sites can only be")
        print("     signed in to that way. Leave it off for the extension your agent uses (Claude), or the agent")
        print("     could read the password; agent-auth cannot check that one for you.")
        print("  4. Open the extension's menu, Link your phone, and keep that page handy for the first fill.")
        print()
        print("Every login used in this browser is approved on your phone first. For the agent to ask for one,")
        print("switch on 'Let the agent ask' on the extension's options page, for the sites you choose or for")
        print("every site. To keep a site out of this browser, in the policy file or the phone app:")
        print('  [site."https://example.com"]')
        print("  fill_in_browser = false")
        return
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
    importing = cmd == "vault" and args.vault_cmd == "import"
    # A preview that only parses the file reads no vault, so it runs as you:
    # the Mac app uses it before asking for an administrator's password.
    if cmd in _SERVICE_COMMANDS and not (importing and args.parse_only):
        from agent_auth import separate, updates

        installed = separate.load()
        if installed and not installed.is_service_process():
            if cmd == "serve":
                command = ["sudo", "-n", *installed.sudo("serve")[1:]]
            elif cmd == "pair" and not (args.start or args.witness or args.relay or args.relay_token) and (by_root := updates.pair_command()):
                command = by_root
                print(f"This asks for your password, and lets the phone approve updates too: {' '.join(command)}", file=sys.stderr)
            else:
                given = list(sys.argv[1:] if argv is None else argv)
                if importing and args.file != "-":
                    given = _hand_over_export(given, args.file)
                command = installed.sudo(*given)
                print(f"This runs as {installed.service_user}: {' '.join(command)}", file=sys.stderr)
            os.execvp("sudo", command)

    if cmd == "serve":
        from agent_auth import PORT, separate
        from agent_auth.daemon import app
        from agent_auth.ensure import let_go_of_the_starter

        let_go_of_the_starter()

        installed = separate.load()
        if installed and installed.is_service_process() and not sys.stdout.isatty():
            # Started in the background by the agent's tools: the log goes in
            # the service account's own directory, where they cannot reach it.
            from agent_auth import ensure_home

            fd = os.open(ensure_home() / "daemon.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.dup2(fd, 1)
            os.dup2(fd, 2)
            os.close(fd)

        sys.exit(_serve(app, PORT, wait=args.wait))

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
                if args.vault_cmd == "default":
                    sys.exit(admin.vault_default(args.url, args.label, clear=args.none))
                sys.exit(admin.vault_remove(args.url, args.label, args.kind))
            if cmd == "pair":
                sys.exit(admin.pair(args.relay, args.relay_token, start_only=args.start, witness=args.witness))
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

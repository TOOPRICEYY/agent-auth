"""Human-only commands: pairing, device list, audit log.

These are CLI commands and deliberately not MCP tools. Anything that changes
who can approve, or what is trusted, must be run by a person in their own
terminal, not asked for by an agent.
"""

from __future__ import annotations

import json
import sys
import time

import httpx

from agent_auth import ensure_home, pairing, state
from agent_auth.approvals import signing
from agent_auth.approvals.devices import KINDS, DeviceRegistry
from agent_auth.audit.log import AuditLog
from agent_auth.machine import machine_id


def _print_qr(text: str) -> None:
    try:
        import qrcode  # optional: pip install 'agent-auth[qr]'
    except ImportError:
        print("(install agent-auth[qr] to show a QR code here)")
        return
    qr = qrcode.QRCode(border=1)
    qr.add_data(text)
    qr.print_ascii(invert=True)


def pair(relay_url: str, relay_token: str | None = None, *, timeout_s: int = pairing.PAIRING_TTL_S) -> int:
    home = ensure_home()
    broker_id, key = state.load_identity(home)
    relay_url = relay_url.rstrip("/")
    headers = {"Authorization": f"Bearer {relay_token}"} if relay_token else {}

    config = state.load_relay_config(home)
    with httpx.Client(timeout=40.0) as http:
        if not config or config["base_url"] != relay_url:
            r = http.post(f"{relay_url}/v1/mailboxes", headers=headers)
            r.raise_for_status()
            config = {"base_url": relay_url, **r.json()}
            state.save_relay_config(home, config)

        offer = pairing.PairingOffer(
            relay=relay_url,
            mailbox=config["mailbox_id"],
            device_token=config["device_token"],
            broker_id=broker_id,
            broker_pub=signing.public_key_b64u(key),
            secret=pairing.new_secret(),
            broker_machine=machine_id(),
        )
        uri = offer.to_uri()
        print("Scan this with the agent-auth app (Pair a computer):\n")
        _print_qr(uri)
        print(f"\n{uri}\n\nWaiting for the phone...")

        deadline = time.time() + timeout_s
        auth = {"Authorization": f"Bearer {config['broker_token']}"}
        while time.time() < deadline:
            r = http.get(f"{relay_url}/v1/mailboxes/{config['mailbox_id']}/pairing", params={"wait": 25}, headers=auth)
            if r.status_code == 204:
                continue
            r.raise_for_status()
            msg = r.json()
            ok = pairing.verify_proof(
                offer.secret,
                device_id=msg["device_id"],
                name=msg["name"],
                public_key=msg["public_key"],
                enc_public_key=msg["enc_public_key"],
                kind=msg.get("kind", "phone"),
                machine_id=msg.get("machine_id", ""),
                given=msg["proof"],
            )
            if ok and msg.get("kind", "phone") not in KINDS:
                ok = False
            if not ok:
                print("Rejected a pairing attempt that did not come from the device that scanned this code.")
                continue
            device = DeviceRegistry(home / "devices.json").add(
                msg["device_id"],
                msg["name"],
                msg["public_key"],
                msg["enc_public_key"],
                msg.get("kind", "phone"),
                msg.get("machine_id", ""),
            )
            local = bool(device.machine_id) and device.machine_id == machine_id()
            AuditLog(home / "audit.jsonl").append(
                "device.paired", device=device.device_id, name=device.name, kind=device.kind, same_machine=local
            )
            print(f"Paired with {device.name} ({device.device_id}, {device.kind}). Restart the daemon to pick it up.")
            if local:
                print(
                    "This approver runs on this same computer. It can approve for your other computers.\n"
                    "For logins requested here it is not accepted unless policy.toml sets same_machine = true\n"
                    "for the site; a separate device is required by default."
                )
            return 0
    print("Timed out. Run `agent-auth pair` again for a fresh code.")
    return 1


def devices(remove: str | None = None) -> int:
    home = ensure_home()
    registry = DeviceRegistry(home / "devices.json")
    if remove:
        if not registry.remove(remove):
            print(f"no such device: {remove}")
            return 1
        AuditLog(home / "audit.jsonl").append("device.removed", device=remove)
        print(f"removed {remove}")
        return 0
    rows = registry.list()
    if not rows:
        print("No paired devices. Run `agent-auth pair --relay <url>`.")
    for d in rows:
        where = " (this computer)" if d.machine_id and d.machine_id == machine_id() else ""
        print(f"{d.device_id}\t{d.kind}{where}\t{d.name}\tpaired {time.strftime('%Y-%m-%d', time.localtime(d.paired_at))}")
    return 0


def grant_keys(new_id: str, via: str | None = None, *, timeout_s: int | None = None) -> int:
    """Ask a phone that holds the vault keys to re-seal them for a newly paired phone."""
    import asyncio

    from agent_auth.approvals import transfer
    from agent_auth.approvals.channels.relay import RelayChannel
    from agent_auth.approvals.models import TRANSFER_TTL_S, SignedTransferDecision
    from agent_auth.vault.local import LocalVault

    home = ensure_home()
    registry = DeviceRegistry(home / "devices.json")
    new = registry.get(new_id)
    if new is None or not new.enc_public_key:
        print(f"{new_id} is not a paired phone. Pair it first with `agent-auth pair`.")
        return 1
    vault = LocalVault(home / "vault.json", registry, _policy(home).may_approve)
    holders = [d for d in registry.list() if d.device_id != new_id and (via is None or d.device_id == via)]
    holder, items = None, []
    for candidate in holders:  # the phone that can hand over the most
        found = vault.missing_for(new_id, candidate.device_id)
        if len(found) > len(items):
            holder, items = candidate, found
    if holder is None:
        print(f"Nothing to do: {new.name} can already unlock everything another paired phone can.")
        return 0
    relay = state.load_relay_config(home)
    if not relay:
        print("No relay is configured. Run `agent-auth pair` first.")
        return 1

    broker_id, key = state.load_identity(home)
    log = AuditLog(home / "audit.jsonl")
    channel = RelayChannel(relay["base_url"], relay["mailbox_id"], relay["broker_token"])

    async def run() -> int:
        total = 0
        for start in range(0, len(items), transfer.MAX_ITEMS):
            signed = transfer.build_request(
                broker_id=broker_id, key=key, holder=holder, new=new, items=items[start : start + transfer.MAX_ITEMS]
            )
            await channel.deliver(signed)
            print(f"Open agent-auth on {holder.name}, then scan the code shown on {new.name} (Settings, This phone's code).")
            try:
                answer = await channel.wait(signed.request.id, timeout_s or TRANSFER_TTL_S, SignedTransferDecision)
            finally:
                await channel.cancel(signed.request.id)
            if answer is None:
                raise transfer.TransferRejected("no answer before the request expired")
            total += vault.add_keys(new.device_id, transfer.accept(signed, answer, registry))
        return total

    try:
        total = asyncio.run(run())
    except transfer.TransferDenied as e:
        log.append("vault.transfer_denied", to=new.device_id, via=holder.device_id)
        print(e)
        return 1
    except (transfer.TransferRejected, httpx.HTTPError) as e:
        print(f"Transfer failed: {e}")
        return 1
    log.append("vault.keys_transferred", to=new.device_id, via=holder.device_id, items=total)
    print(f"{new.name} can now unlock {total} more item(s).")
    _sync(home)
    return 0


def audit(verify: bool = False, n: int = 20) -> int:
    log = AuditLog(ensure_home() / "audit.jsonl")
    if verify:
        intact, count = log.verify()
        print(f"{'intact' if intact else 'TAMPERED OR TRUNCATED'}: {count} good entries")
        return 0 if intact else 2
    for row in log.tail(n):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row.pop("ts")))
        row.pop("prev", None)
        event = row.pop("event")
        print(stamp, event, " ".join(f"{k}={v}" for k, v in row.items()), file=sys.stdout)
    return 0


# -- vault ---------------------------------------------------------------------


def _vault(home):
    from agent_auth.vault.local import LocalVault

    return LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"), _policy(home).may_approve)


def _policy(home):
    from agent_auth.policy.engine import PolicyEngine

    return PolicyEngine.load(home / "policy.toml")


def _sync(home) -> None:
    from agent_auth.sync.admin import sync_quietly

    sync_quietly(home)


def parse_totp(text: str):
    """Accept a bare base32 seed or the otpauth:// URI behind a site's QR code."""
    import base64
    from urllib.parse import parse_qs, urlsplit

    from agent_auth.vault.base import Secret, TotpSeed

    text = text.strip()
    digits, period, algorithm = 6, 30, "SHA1"
    if text.lower().startswith("otpauth://"):
        parts = urlsplit(text)
        if parts.netloc.lower() != "totp":
            raise ValueError("only time-based (totp) authenticator codes are supported")
        query = {k.lower(): v[0] for k, v in parse_qs(parts.query).items()}
        if "secret" not in query:
            raise ValueError("that otpauth link has no secret")
        text = query["secret"]
        digits = int(query.get("digits", digits))
        period = int(query.get("period", period))
        algorithm = query.get("algorithm", algorithm).upper()
    seed = text.replace(" ", "").replace("-", "").upper()
    try:
        if len(base64.b32decode(seed + "=" * (-len(seed) % 8))) < 10:
            raise ValueError
    except Exception:
        raise ValueError("that does not look like an authenticator seed (base32 text or an otpauth:// link)") from None
    if algorithm not in ("SHA1", "SHA256", "SHA512") or digits not in (6, 7, 8) or not 15 <= period <= 120:
        raise ValueError("unsupported authenticator settings")
    return TotpSeed(Secret(seed), digits, period, algorithm)


def vault_add(url: str, label: str, username: str | None, want_password: bool, want_totp: bool) -> int:
    """Store a login. Secrets are typed at a hidden prompt, never passed as arguments.

    Arguments end up in shell history and in the process list, and an agent
    with a shell can read both. A prompt on the terminal reaches neither.
    """
    import getpass

    from agent_auth.policy.engine import is_secure_origin, origin_of
    from agent_auth.vault.base import PasswordLogin, Secret
    from agent_auth.vault.local import NoDevice

    if not sys.stdin.isatty():
        print("Run this yourself in a terminal: secrets are only accepted from a keyboard prompt.")
        return 2
    try:
        origin = origin_of(url)
    except ValueError as e:
        print(e)
        return 2
    if not is_secure_origin(origin):
        print(f"Refusing to store a login for {origin}: it is not HTTPS, so anything typed there can be read in transit.")
        return 2

    home = ensure_home()
    vault = _vault(home)
    stored = []
    try:
        if want_password:
            username = username or input(f"Username for {origin}: ").strip()
            password = getpass.getpass("Password (hidden): ")
            if not username or not password:
                print("Nothing stored: username and password are both needed.")
                return 2
            vault.set_password(origin, label, PasswordLogin(username, Secret(password)))
            stored.append("password")
        if want_totp:
            seed = parse_totp(getpass.getpass("Authenticator seed or otpauth:// link (hidden): "))
            vault.set_totp(origin, label, seed)
            stored.append("totp")
    except NoDevice as e:
        print(e)
        return 1
    except ValueError as e:
        print(e)
        return 2
    AuditLog(home / "audit.jsonl").append("vault.added", origin=origin, account=label, kinds=stored)
    _sync(home)
    print(f"Stored {' and '.join(stored)} for {origin} [{label}]. Only your phone can unlock it.")
    return 0


def passkey_add(url: str, label: str, session: str, wait_s: int, enclave: str = "") -> int:
    """Have the daemon open the page and capture the passkey the person registers there.

    With `enclave`, that approver makes the key in its Secure Enclave and keeps
    it; this computer records only the public half.
    """
    from agent_auth import BASE, auth_headers
    from agent_auth.ensure import ensure_daemon

    ensure_daemon()
    print(
        "A browser window is opening. Sign in if you are not already, then use the site's own\n"
        f"\"add a passkey\" button. Give it a name you will recognise, such as \"agent-auth\".\n"
        + (
            f"{enclave} will ask you to approve creating the key; it is made there and never leaves it.\n"
            if enclave
            else ""
        )
        + f"Waiting up to {wait_s} seconds..."
    )
    try:
        with httpx.Client(timeout=wait_s + 60, trust_env=False) as http:
            r = http.post(
                f"{BASE}/sessions/{session}/passkey",
                json={"url": url, "account": label, "wait_s": wait_s, "enclave": enclave},
                headers=auth_headers(),
            )
    except httpx.HTTPError as e:
        print(f"Could not reach the daemon: {type(e).__name__}")
        return 1
    if r.status_code != 200:
        print(r.json().get("detail", f"daemon answered {r.status_code}"))
        return 2
    result = r.json()
    print(result["detail"])
    if result["status"] != "stored":
        return 1
    if result.get("enclave"):
        print(
            f"Every sign-in with it needs {result['enclave']} online and your approval there. "
            "To revoke the agent, delete that passkey on the site."
        )
    else:
        print("Only your paired approvers can unlock it. To revoke the agent, delete that passkey on the site.")
    _sync(ensure_home())
    return 0


def vault_list() -> int:
    rows = _vault(ensure_home()).accounts()
    if not rows:
        print("The vault is empty. Add a login with `agent-auth vault add <url>`.")
    for a in rows:
        kinds = [k for k, have in (("password", a.has_password), ("totp", a.has_totp), ("passkey", a.passkey_rp_ids)) if have]
        print(f"{a.origin}\t{a.label}\t{', '.join(kinds)}")
    return 0


def vault_remove(url: str, label: str, kind: str | None) -> int:
    from agent_auth.policy.engine import origin_of

    home = ensure_home()
    origin = origin_of(url)
    n = _vault(home).remove(origin, label, kind)
    if n:
        AuditLog(home / "audit.jsonl").append("vault.removed", origin=origin, account=label, count=n)
        _sync(home)
    print(f"Removed {n} item(s) for {origin} [{label}].")
    return 0 if n else 1


# -- vault import ----------------------------------------------------------------


def _tty_prompt(prompt: str, *, hidden: bool = False) -> str:
    """Ask on the terminal itself, never stdin: stdin may be the export being imported."""
    import getpass

    if hidden:
        return getpass.getpass(prompt)  # getpass already reads /dev/tty
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(prompt)
            tty.flush()
            return tty.readline().strip()
    except OSError:
        raise SystemExit("No terminal to ask on. Run this yourself in a terminal.") from None


def _read_export(source: str) -> bytes:
    import os
    import stat

    from agent_auth.vault.importers import MAX_BYTES, ExportError

    if source == "-":
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
    else:
        fd = os.open(source, os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            mode = os.fstat(f.fileno()).st_mode
            if mode & (stat.S_IRGRP | stat.S_IROTH):
                print(f"Warning: {source} is readable by other accounts on this computer.", file=sys.stderr)
            data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ExportError("the file is larger than any password export should be")
    return data


_SHRED = (
    "Delete the export file now. It holds every password in plain text.\n"
    "  macOS:  rm -P <file>, then empty the Trash; check it is not in iCloud Drive, Time Machine or Downloads sync\n"
    "  Linux:  shred -u <file>\n"
    "On SSDs and copy-on-write disks overwriting is not guaranteed, so also delete any copy in cloud folders."
)


def vault_import(
    source: str,
    *,
    fmt: str = "auto",
    sites: list[str] | None = None,
    sites_file: str | None = None,
    choose: bool = False,
    replace: bool = False,
    kinds: list[str] | None = None,
    dry_run: bool = False,
    as_json: bool = False,
    parse_only: bool = False,
    yes: bool = False,
    password_stdin: bool = False,
    ask=None,
) -> int:
    """Import logins from a password manager's export, only for sites the person names.

    Nothing is imported by default: a bare run is a preview listing origins.
    The export is read into memory and nothing from it is written anywhere but
    the vault, where each item is sealed to your approvers exactly as
    `vault add` does. `ask(prompt, hidden)` exists for tests; people get the terminal.

    For the Mac app: `--json` prints one JSON object and no prose;
    `--parse-only` reads the file without touching the vault (so the app can
    preview as the login user); `--password-stdin` takes the export password
    from the first line of stdin; `--yes` replaces the typed confirmation with
    the app's own (the administrator password is the real gate there).
    """
    from agent_auth.policy.engine import origin_of
    from agent_auth.vault.importers import ExportError, NeedsPassword, parse
    from agent_auth.vault.local import NoDevice

    ask = ask or (lambda prompt, hidden=False: _tty_prompt(prompt, hidden=hidden))
    kinds = kinds or ["password", "totp", "passkey"]
    say = (lambda *a, **k: None) if as_json else print

    def fail(message: str, code: int, **extra) -> int:
        if as_json:
            print(json.dumps({"error": message, **extra}))
        else:
            print(message)
        return code

    if password_stdin and source != "-":
        return fail("--password-stdin needs the export on stdin too (use - as the file)", 2)
    try:
        export_password = None
        if password_stdin:
            line = sys.stdin.buffer.readline()
            export_password = line.rstrip(b"\r\n").decode("utf-8", "replace")
        raw = _read_export(source)
        if export_password is not None:
            ask_password = lambda: export_password  # noqa: E731
        elif as_json:
            ask_password = None  # the app asks, then runs again with --password-stdin
        else:
            ask_password = lambda: ask("Export password (hidden): ", True)  # noqa: E731
        parsed = parse(raw, fmt, ask_password)
        del raw
    except NeedsPassword as e:
        return fail(str(e), 3, needs_password=True)
    except ExportError as e:
        return fail(f"Could not read the export: {e}", 2)
    except OSError as e:
        return fail(f"Could not open the export: {e.strerror}", 2)

    for entry in parsed.entries:
        if "password" not in kinds:
            entry.password = None
        if "totp" not in kinds:
            entry.totp = None
        if "passkey" not in kinds:
            entry.passkeys = []
    parsed.entries = [e for e in parsed.entries if e.kinds()]

    have: set[tuple[str, str, str]] = set()
    have_passkeys: set[str] = set()
    vault = home = None
    if not parse_only:
        home = ensure_home()
        vault = _vault(home)
        stored = vault.export()["items"].values()
        have = {(i["origin"], i["label"], i["kind"]) for i in stored}
        have_passkeys = {i["meta"].get("credential_id") for i in stored if i["kind"] == "passkey"}

    def already(entry) -> int:
        n = sum(c.credential_id in have_passkeys for c in entry.passkeys)
        return n + sum((entry.origin, entry.label, k) in have for k in ("password", "totp") if getattr(entry, k))

    def status(entry) -> list[str]:
        out = []
        for kind in entry.kinds():
            if kind == "passkey":
                new = sum(c.credential_id not in have_passkeys for c in entry.passkeys)
                if new:
                    out.append(f"{new} passkey{'s' if new > 1 else ''}")
                if new < len(entry.passkeys):
                    out.append(f"{len(entry.passkeys) - new} passkey(s) already stored")
            elif (entry.origin, entry.label, kind) in have:
                out.append(f"{kind} already stored" + (" (will replace)" if replace else " (will skip)"))
            else:
                out.append(kind)
        return out

    by_origin: dict[str, list] = {}
    for entry in parsed.entries:
        by_origin.setdefault(entry.origin, []).append(entry)
    reasons: dict[str, set[str]] = {}
    for s in parsed.skipped:
        reasons.setdefault(s.reason, set()).add(s.origin or "(no web address)")
    has_passkeys = any(e.passkeys for e in parsed.entries)

    preview = {
        "format": parsed.format,
        "sites": [
            {
                "origin": origin,
                "accounts": len(entries),
                "passwords": sum(e.password is not None for e in entries),
                "totps": sum(e.totp is not None for e in entries),
                "passkeys": sum(len(e.passkeys) for e in entries),
                "already_stored": None if parse_only else sum(already(e) for e in entries),
            }
            for origin, entries in sorted(by_origin.items())
        ],
        "skipped": [{"reason": r, "origins": sorted(o)} for r, o in sorted(reasons.items())],
        "notes": parsed.notes,
        "has_passkeys": has_passkeys,
    }

    say(f"Read a {parsed.format} export: {len(parsed.entries)} account(s) on {len(by_origin)} site(s).")
    say("Nothing has been imported. Per site (usernames are not shown):\n")
    for origin, entries in sorted(by_origin.items()):
        detail = "; ".join(", ".join(status(e)) for e in entries)
        say(f"  {origin}  [{len(entries)} account{'s' if len(entries) > 1 else ''}: {detail}]")
    if parsed.skipped:
        say(f"\nNot importable ({len(parsed.skipped)}):")
        for reason, origins in sorted(reasons.items()):
            shown = sorted(origins)
            more = f" and {len(shown) - 8} more" if len(shown) > 8 else ""
            say(f"  {reason}: {', '.join(shown[:8])}{more}")
    for note in parsed.notes:
        say(f"Note: {note}")
    if has_passkeys:
        say(
            "\nAbout passkeys: these are copies of your own passkeys, not ones made for the agent. Removing\n"
            "the agent's access later means removing your passkey from the site. If a site checks signature\n"
            "counters, using both your copy and the agent's may look like a cloned key. `agent-auth passkey add`\n"
            "gives the agent a separate passkey instead and is the safer choice where a site allows several."
        )

    # -- selection: nothing is imported for a site the person did not name ---------
    selected: set[str] = set()
    named: list[str] = list(sites or [])
    if sites_file:
        with open(sites_file) as f:
            named += [line.split("#", 1)[0].strip() for line in f]
    for raw_site in (n for n in named if n):
        try:
            selected.add(origin_of(raw_site if "://" in raw_site else "https://" + raw_site))
        except ValueError:
            return fail(f"{raw_site!r} is not a site address.", 2)
    unknown = sorted(selected - set(by_origin))
    if unknown:
        return fail(f"Not in this export (or not importable): {', '.join(unknown)}. Nothing was imported.", 2)
    if parse_only or dry_run or (not selected and not choose):
        if as_json:
            print(json.dumps({"preview": preview, "imported": None}))
        elif not dry_run:
            print(
                "\nTo import, name the sites: --site https://github.com (repeatable), --sites-from FILE\n"
                "(one origin per line), or --choose to be asked site by site. Imported sites become\n"
                "available to the agent, each login still approved on your phone."
            )
        return 0
    if choose and not as_json:
        for origin in sorted(by_origin):
            if origin not in selected and ask(f"Import {origin}? [y/N] ").lower() in ("y", "yes"):
                selected.add(origin)
    if not selected:
        return fail("No sites chosen. Nothing was imported.", 0)

    chosen = [e for e in parsed.entries if e.origin in selected]
    if not yes:
        answer = ask(
            f"\nImport {len(chosen)} account(s) for {len(selected)} site(s) into the vault? Type 'import' to confirm: "
        )
        if answer != "import":
            return fail("Nothing was imported.", 1)

    assert vault is not None and home is not None
    audit_log = AuditLog(home / "audit.jsonl")
    counts = {"password": 0, "totp": 0, "passkey": 0, "skipped": 0}
    try:
        for entry in chosen:
            done = []
            for kind, value in (("password", entry.password), ("totp", entry.totp)):
                if value is None:
                    continue
                if (entry.origin, entry.label, kind) in have and not replace:
                    counts["skipped"] += 1
                    continue
                (vault.set_password if kind == "password" else vault.set_totp)(entry.origin, entry.label, value)
                done.append(kind)
            for cred in entry.passkeys:
                if cred.credential_id in have_passkeys:
                    vault.bump_sign_count(cred.credential_id, cred.sign_count)  # never lowers it
                    counts["skipped"] += 1
                    continue
                vault.save_passkey(entry.origin, entry.label, cred)
                have_passkeys.add(cred.credential_id)
                done.append("passkey")
            for kind in done:
                counts[kind] += 1
            if done:
                audit_log.append(
                    "vault.imported", origin=entry.origin, account=entry.label, kinds=sorted(set(done)), source=parsed.format
                )
    except NoDevice as e:
        return fail(str(e), 1)
    if as_json:
        import contextlib
        import io as _io

        with contextlib.redirect_stdout(_io.StringIO()):  # keep stdout to the one JSON object
            _sync(home)
        print(json.dumps({"preview": preview, "imported": {
            "passwords": counts["password"], "totps": counts["totp"], "passkeys": counts["passkey"],
            "already_stored": counts["skipped"], "sites": sorted(selected)}}))
        return 0
    _sync(home)
    print(
        f"\nImported {counts['password']} password(s), {counts['totp']} authenticator seed(s) and "
        f"{counts['passkey']} passkey(s); {counts['skipped']} already stored and left as they were.\n"
        "Each is sealed to your approvers; linked computers receive them on the next sync.\n"
    )
    print(_SHRED)
    return 0

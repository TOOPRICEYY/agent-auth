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

from agent_auth import ensure_home, pairing, state, updates
from agent_auth.approvals import signing
from agent_auth.approvals.devices import KINDS, DeviceRegistry, RegistryCorrupt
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


def _reachable_by_a_phone(relay_url: str) -> bool:
    """Phones only speak HTTPS: iOS and Android both refuse plain http from an app."""
    return relay_url.startswith("https://")


def _mailbox_exists(http: httpx.Client, base: str, config: dict) -> bool:
    """False when the relay no longer knows our mailbox (it was reinstalled, or lost its state)."""
    r = http.get(
        f"{base}/v1/mailboxes/{config['mailbox_id']}/pairing",
        headers={"Authorization": f"Bearer {config['broker_token']}"},
    )
    return r.status_code != 403


def _carry_on_alone() -> None:
    """Split off a copy of this process that outlives the caller, and end the original.

    For `pair --start`: whoever asked (the Mac app, through an administrator
    prompt) gets the link and its command returns at once; the copy stays to
    hear from the device and record it. It holds no terminal and no pipes, so
    nothing waits on it.
    """
    import os

    sys.stdout.flush()
    if os.fork() != 0:
        # The original ends here, without the usual tidying up: closing its
        # copy of an open connection to the relay properly would end that
        # connection for the copy too.
        os._exit(0)
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)


def _only_listener(home) -> None:
    """Make this process the one pairing in progress, ending an earlier one.

    A relay hands a device's answer to whoever asks. An earlier `pair` still
    waiting (one started from the Mac app and abandoned, say) would take the
    answer meant for this one and fail its proof against the old secret. The
    relay offers it again a few seconds later, so this one would still get it,
    but there is no reason to leave the earlier one running.
    """
    import os
    import signal

    path = home / "pairing.pid"
    try:
        earlier = int(path.read_text())
        if earlier != os.getpid() and _is_pairing(earlier, home):
            os.kill(earlier, signal.SIGTERM)
            for _ in range(20):  # gone within a moment; do not race it for the mailbox
                os.kill(earlier, 0)
                time.sleep(0.1)
    except (OSError, ValueError):
        pass  # none, or already gone
    from agent_auth.files import write_private

    write_private(home / "pairing.started", _started(os.getpid()))
    write_private(path, str(os.getpid()))


def _started(pid: int) -> str:
    """When that process started, as the system tells it; "" if there is none or it cannot be told."""
    import subprocess

    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            # Field 22, counted after the name, which may itself hold spaces and brackets.
            return f.read().rsplit(b")", 1)[1].split()[19].decode()
    except (OSError, IndexError):
        pass
    try:
        out = subprocess.run(["/bin/ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _is_pairing(pid: int, home) -> bool:
    """Is that process the pairing that wrote the file? Asked before it is signalled.

    The number comes from a file, and process ids are reused: an old file can
    name something else entirely by now. The listener records when it started
    next to its id, and only a process with that id *and* that start time is
    told to stop.
    """
    if pid <= 1:
        return False
    try:
        recorded = (home / "pairing.started").read_text().strip()
    except OSError:
        return False
    return bool(recorded) and recorded == _started(pid)


def pair(
    relay_url: str | None = None,
    relay_token: str | None = None,
    *,
    timeout_s: int = pairing.PAIRING_TTL_S,
    start_only: bool = False,
    witness: bool = False,
) -> int:
    try:
        return _pair(relay_url, relay_token, timeout_s=timeout_s, start_only=start_only, witness=witness)
    except httpx.HTTPStatusError as e:
        print(f"Cannot pair: the relay answered {e.response.status_code} to {e.request.method} {e.request.url.path}.")
        if e.response.status_code in (401, 403):
            print("Its token was refused. For the relay on this computer:  agent-auth relay status")
        return 1
    except httpx.HTTPError as e:
        # A traceback here was the first thing a new user saw when the relay
        # was not running yet.
        print(f"Cannot pair: the relay could not be reached ({type(e).__name__}: {e}).")
        print("For the relay on this computer, see what is missing:  agent-auth relay status")
        return 1


def _pair(
    relay_url: str | None = None,
    relay_token: str | None = None,
    *,
    timeout_s: int = pairing.PAIRING_TTL_S,
    start_only: bool = False,
    witness: bool = False,
) -> int:
    """`witness`: root's part of agent-auth started this, and makes the secret of the code (scripts/updater.py, `pair`)."""
    from agent_auth import relay_service

    home = ensure_home()
    broker_id, key = state.load_identity(home)
    # The broker's own way to the relay. For the relay on this computer that is
    # loopback, so its half does not depend on the tailnet being up.
    local_url = None
    if relay_url is None:
        installed = relay_service.load(home)
        paired = state.load_relay_config(home) or {}
        if installed is None and paired.get("base_url") and not paired.get("local_url"):
            # Paired before with a relay elsewhere (--relay): another phone goes
            # to the same one. Its mailbox exists, so no relay token is needed.
            relay_url = paired["base_url"]
        elif installed is None:
            print("No relay is installed on this computer, and none was named.")
            print("Install one:        agent-auth relay install")
            print("Or name one:        agent-auth pair --relay https://your-relay [--relay-token ...]")
            return 1
        elif not installed.url:
            print("The relay on this computer has no HTTPS address yet, so a phone cannot reach it.")
            print("Finish its setup (it says what is missing):  agent-auth relay status")
            return 1
        else:
            try:
                relay_url, relay_token, local_url = installed.url, installed.token(), installed.local_url
            except relay_service.RelayProblem as e:
                print(f"Cannot pair: {e}")
                return 1
    relay_url = relay_url.rstrip("/")
    if not _reachable_by_a_phone(relay_url):
        print(
            f"Warning: {relay_url} is plain http. The phone app will refuse it (iOS and Android only allow\n"
            "HTTPS from apps). Put HTTPS in front of the relay; `agent-auth relay install` does that with Tailscale.\n",
            file=sys.stderr,
        )
    headers = {"Authorization": f"Bearer {relay_token}"} if relay_token else {}
    mine = (local_url or relay_url).rstrip("/")

    config = state.load_relay_config(home)
    with httpx.Client(timeout=40.0, trust_env=False) as http:
        if not config or config["base_url"] != relay_url or not _mailbox_exists(http, mine, config):
            r = http.post(f"{mine}/v1/mailboxes", headers=headers)
            r.raise_for_status()
            config = {"base_url": relay_url, **({"local_url": local_url} if local_url else {}), **r.json()}
            state.save_relay_config(home, config)
        elif config.get("local_url") != local_url:
            # Also when it is now None: a relay named with --relay is reached at
            # that address, not at a loopback one left over from before.
            config = {k: v for k, v in config.items() if k != "local_url"}
            if local_url:
                config["local_url"] = local_url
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
        if witness:
            sys.stdout.reconfigure(line_buffering=True)  # a pipe, whose other end passes each line on as it comes
            print(f"@offer {uri}")
        elif start_only:
            # The link and nothing else, for a program to show as a code.
            print(uri, flush=True)
            _carry_on_alone()
        else:
            print("Scan this with the agent-auth app (Pair a computer):\n")
            _print_qr(uri)
            print(f"\n{uri}\n\nWaiting for the phone...", flush=True)  # a pipe would otherwise hold the link back until exit

        _only_listener(home)
        deadline = time.time() + timeout_s
        auth = {"Authorization": f"Bearer {config['broker_token']}"}
        turned_down: set[str] = set()  # the relay offers an answer more than once; say no once
        while time.time() < deadline:
            r = http.get(f"{mine}/v1/mailboxes/{config['mailbox_id']}/pairing", params={"wait": 25}, headers=auth)
            if r.status_code == 204:
                continue
            r.raise_for_status()
            msg = r.json()
            if msg.get("proof") in turned_down:
                continue
            secret = offer.secret
            if witness:
                print(f"@device {json.dumps(msg)}")
                secret = sys.stdin.readline().strip()  # empty: the device did not scan that code
            ok = bool(secret) and pairing.verify_proof(
                secret,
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
                turned_down.add(msg.get("proof"))
                print("Rejected a pairing attempt that did not come from the device that scanned this code.")
                continue
            try:
                device = DeviceRegistry(home / "devices.json").add(
                    msg["device_id"],
                    msg["name"],
                    msg["public_key"],
                    msg["enc_public_key"],
                    msg.get("kind", "phone"),
                    msg.get("machine_id", ""),
                )
            except ValueError as e:
                print(e)
                return 1
            local = bool(device.machine_id) and device.machine_id == machine_id()
            AuditLog(home / "audit.jsonl").append(
                "device.paired", device=device.device_id, name=device.name, kind=device.kind, same_machine=local
            )
            if device.root:
                print(f"Paired with {device.name} ({device.device_id}, {device.kind}). The running daemon picks it up by itself.")
            else:
                print(
                    f"Paired with {device.name} ({device.device_id}, {device.kind}), but it does not count yet.\n"
                    "An approver you already have must confirm it. Run:\n"
                    f"  agent-auth devices --grant {device.device_id}\n"
                    "then scan the new device's code with your existing phone."
                )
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
        device = registry.known(remove)
        if not registry.remove(remove):
            print(f"no such device: {remove}")
            return 1
        AuditLog(home / "audit.jsonl").append("device.removed", device=remove)
        updates.tell_phones(registry, gone=[device.public_key])
        print(f"removed {remove}")
        return 0
    try:
        rows, waiting = registry.list(), registry.pending()
    except RegistryCorrupt as e:
        print(e)
        return 2
    if not rows and not waiting:
        print("No paired devices. Run `agent-auth pair --relay <url>`.")
    for d in rows + waiting:
        where = " (this computer)" if d.machine_id and d.machine_id == machine_id() else ""
        if d in waiting:
            standing = f"NOT AN APPROVER YET: run `agent-auth devices --grant {d.device_id}`"
        elif d.root:
            standing = "first approver"
        else:
            standing = f"confirmed by {d.endorser_id}"
        paired = time.strftime("%Y-%m-%d", time.localtime(d.paired_at))
        print(f"{d.device_id}\t{d.kind}{where}\t{d.name}\tpaired {paired}\t{standing}")
    return 0


def grant_keys(new_id: str, via: str | None = None, *, timeout_s: int | None = None) -> int:
    """Ask a phone that holds the vault keys to re-seal them for a newly paired phone."""
    import asyncio

    from agent_auth.approvals import transfer
    from agent_auth.approvals.channels.base import ChannelUnavailable
    from agent_auth.approvals.channels.relay import RelayChannel
    from agent_auth.approvals.models import TRANSFER_TTL_S, SignedTransferDecision
    from agent_auth.vault.local import LocalVault

    home = ensure_home()
    registry = DeviceRegistry(home / "devices.json")
    new = registry.known(new_id)
    if new is None or new.removed or not new.enc_public_key:
        print(f"{new_id} is not a paired device. Pair it first with `agent-auth pair`.")
        return 1
    waiting = registry.get(new_id) is None  # paired, but no approver has signed for it
    vault = LocalVault(home / "vault.json", registry, _policy(home).may_approve)
    holders = [d for d in registry.list() if d.device_id != new_id and (via is None or d.device_id == via)]
    # Only phones can do this today: it takes a camera to read the new device's code.
    holders.sort(key=lambda d: d.kind != "phone")
    holder, items = None, []
    for candidate in holders:  # the phone that can hand over the most
        found = vault.missing_for(new_id, candidate.device_id)
        if len(found) > len(items) or (waiting and holder is None):
            holder, items = candidate, found
    if holder is None:
        if waiting:
            print(f"No approver that counts is available to confirm {new.name}." + (f" ({via} is not one.)" if via else ""))
            return 1
        print(f"Nothing to do: {new.name} can already unlock everything another paired phone can.")
        return 0
    relay = state.load_relay_config(home)
    if not relay:
        print("No relay is configured. Run `agent-auth pair` first.")
        return 1

    broker_id, key = state.load_identity(home)
    log = AuditLog(home / "audit.jsonl")
    # The broker's own way to the relay: loopback when the relay runs here, so
    # the hand-over does not depend on the tailnet name resolving.
    channel = RelayChannel(relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"])

    async def run() -> int:
        total = 0
        # A waiting device with nothing to receive still needs the signature,
        # so one request goes out even when there are no items.
        for start in range(0, max(len(items), 1), transfer.MAX_ITEMS):
            signed = transfer.build_request(
                broker_id=broker_id, key=key, holder=holder, new=new, items=items[start : start + transfer.MAX_ITEMS]
            )
            await channel.deliver(signed)
            print(f"Open agent-auth on {holder.name}, then scan the code shown on {new.name} (Settings, This device's code).")
            try:
                answer = await channel.wait(signed.request.id, timeout_s or TRANSFER_TTL_S, SignedTransferDecision)
            finally:
                await channel.cancel(signed.request.id)
            if answer is None:
                raise transfer.TransferRejected("no answer before the request expired")
            boxes = transfer.accept(signed, answer, registry)
            if registry.get(new.device_id) is None:
                # Keys are stored only for a device that counts, and it counts
                # only with the old phone's signature for it.
                if transfer.endorse(signed, answer, registry) is None:
                    raise transfer.TransferRejected(
                        f"{holder.name} approved but did not sign for the new device. "
                        "Update the agent-auth app on it and run this again."
                    )
                log.append("device.endorsed", device=new.device_id, by=holder.device_id)
                updates.tell_phones(registry)
            total += vault.add_keys(new.device_id, boxes)
        return total

    try:
        total = asyncio.run(run())
    except transfer.TransferDenied as e:
        log.append("vault.transfer_denied", to=new.device_id, via=holder.device_id)
        print(e)
        return 1
    except (transfer.TransferRejected, ChannelUnavailable, httpx.HTTPError) as e:
        print(f"Transfer failed: {e}")
        return 1
    log.append("vault.keys_transferred", to=new.device_id, via=holder.device_id, items=total)
    if waiting:
        print(f"{new.name} is now an approver, confirmed by {holder.name}.")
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
    from agent_auth import BASE, admin_headers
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
                headers=admin_headers(),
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
        kinds = [k for k, have in (("password", a.has_password), ("totp", a.has_totp), ("totp (seed on the phone)", a.has_phone_code), ("passkey", a.passkey_rp_ids)) if have]
        print(f"{a.origin}\t{a.label}\t{', '.join(kinds)}")
    return 0


def vault_default(url: str, label: str | None, *, clear: bool = False) -> int:
    from agent_auth.approvals.accounts import DefaultAccounts, UnknownAccount
    from agent_auth.policy.engine import origin_of

    home, origin = ensure_home(), origin_of(url)
    defaults = DefaultAccounts(home / "default-accounts.json", _vault(home).accounts, AuditLog(home / "audit.jsonl"))
    if label is not None or clear:
        try:
            defaults.set(origin, None if clear else label, by="computer")
        except UnknownAccount as e:
            print(f"{e}. `agent-auth vault list` shows what is.")
            return 1
    row = defaults.all().get(origin)
    if row is None:
        print(f"{origin} has no default account.")
    else:
        who = {"agent": "the agent", "app": "an approver app", "computer": "this command"}[row["by"]]
        print(f"{origin} uses [{row['label']}] when no account is named (set by {who}).")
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
            ask_password = lambda: export_password
        elif as_json:
            ask_password = None  # the app asks, then runs again with --password-stdin
        else:
            ask_password = lambda: ask("Export password (hidden): ", True)
        parsed = parse(raw, fmt, ask_password)
        del raw
    except NeedsPassword as e:
        return fail(str(e), 3, needs_password=True)
    except ExportError as e:
        return fail(f"Could not read the export: {e}", 2)
    except OSError as e:
        return fail(f"Could not open the export: {e.strerror}", 2)

    from agent_auth.vault import import_store

    import_store.keep_kinds(parsed, kinds)
    vault = home = None
    index = None
    if not parse_only:
        home = ensure_home()
        vault = _vault(home)
        index = import_store.stored_index(vault)
    have, have_passkeys = index or (set(), set())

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

    by_origin = import_store.by_origin(parsed)
    preview = import_store.preview(parsed, index)
    has_passkeys = preview["has_passkeys"]

    say(f"Read a {parsed.format} export: {len(parsed.entries)} account(s) on {len(by_origin)} site(s).")
    say("Nothing has been imported. Per site (usernames are not shown):\n")
    for origin, entries in sorted(by_origin.items()):
        detail = "; ".join(", ".join(status(e)) for e in entries)
        say(f"  {origin}  [{len(entries)} account{'s' if len(entries) > 1 else ''}: {detail}]")
    if parsed.skipped:
        say(f"\nNot importable ({len(parsed.skipped)}):")
        for skip in preview["skipped"]:
            reason, shown = skip["reason"], skip["origins"]
            more = f" and {len(shown) - 8} more" if len(shown) > 8 else ""
            say(f"  {skip['count']} x {reason}: {', '.join(shown[:8])}{more}")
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
    try:
        counts = import_store.import_entries(
            vault, AuditLog(home / "audit.jsonl"), chosen, replace=replace, source=parsed.format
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
            "already_stored": counts["skipped"], "logins": counts["logins"], "sites": sorted(selected)}}))
        return 0
    _sync(home)
    print(
        f"\nImported {counts['password']} password(s), {counts['totp']} authenticator seed(s) and "
        f"{counts['passkey']} passkey(s) for {counts['logins']} account(s); {counts['skipped']} already stored and left as they were.\n"
        f"Not imported: {len(by_origin.keys() - selected)} other site(s) you did not choose, and {len(parsed.skipped)} "
        f"entries that cannot be (listed above). The vault now holds {len(vault.accounts())} account(s).\n"
        "Each is sealed to your approvers; linked computers receive them on the next sync.\n"
    )
    print(_SHRED)
    return 0

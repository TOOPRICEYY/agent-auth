"""Human-only commands: pairing, device list, audit log.

These are CLI commands and deliberately not MCP tools. Anything that changes
who can approve, or what is trusted, must be run by a person in their own
terminal, not asked for by an agent.
"""

from __future__ import annotations

import sys
import time

import httpx

from agent_auth import ensure_home, pairing, state
from agent_auth.approvals import signing
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.audit.log import AuditLog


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
                given=msg["proof"],
            )
            if not ok:
                print("Rejected a pairing attempt that did not come from the device that scanned this code.")
                continue
            DeviceRegistry(home / "devices.json").add(msg["device_id"], msg["name"], msg["public_key"])
            AuditLog(home / "audit.jsonl").append("device.paired", device=msg["device_id"], name=msg["name"])
            print(f"Paired with {msg['name']} ({msg['device_id']}). Restart the daemon to pick it up.")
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
        print(f"{d.device_id}\t{d.name}\tpaired {time.strftime('%Y-%m-%d', time.localtime(d.paired_at))}")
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

"""The control centre (admin API) from the phone, a second approver of kind "mac", and a large import.

Regressions this file is here to catch:
- Face ID loop: a screen's reads must cost one prompt between them, and a
  cancelled prompt must not come back on its own.
- Mac approver trust: a Mac that is paired but not yet confirmed must not
  count, and must count once an approver has scanned its code.
- Large imports (673 accounts) timing out on the way through the relay.
"""

from __future__ import annotations

import concurrent.futures
import json
import subprocess
import time

import world as w
from fakesite import PASSWORD, USERNAME

HOME_SCREEN_READS = ("status.get", "devices.list", "status.health", "requests.pending")


def test_home_screen_reads_cost_one_face_id(world):
    phone = world.phone
    before = len(phone.prompts())
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda op: phone.admin(op), HOME_SCREEN_READS))
    assert all("result" in r for r in results), results
    status = results[0]["result"]
    assert status, status
    # Browsing on: more reads, same session, no new prompt.
    phone.admin("audit.page", {"limit": 5})
    phone.admin("vault.list")
    prompts = phone.prompts()[before:]
    assert len(prompts) == 1, prompts
    world.notes["home_screen_prompts"] = len(prompts)


def test_devices_list_shows_the_phone_as_owner(world):
    devices = world.phone.admin("devices.list")["result"]["devices"]
    me = [d for d in devices if d.get("device_id") == world.notes["phone_device_id"]]
    assert me, devices
    (w.OUT / "devices-1.json").write_text(json.dumps(devices, indent=2))


def test_a_write_costs_exactly_one_more_face_id(world):
    phone = world.phone
    before = len(phone.prompts())
    site = world.sites["quiet"]
    phone.admin("policy.set_site", {"origin": site.origin, "set": {"fill_in_browser": True}}, write=True, prompt=f"Allow filling {site.origin}")
    prompts = phone.prompts()[before:]
    assert len(prompts) == 1 and site.origin in prompts[0]["text"], prompts
    got = phone.admin("policy.get")["result"]
    assert site.origin in json.dumps(got), got


def test_mac_approver_is_not_trusted_until_confirmed(world):
    """Pair a Mac approver from the phone, then confirm it by scanning its code."""
    phone = world.phone
    # The Mac plays kind "mac", on another machine than the broker's.
    world.mac = mac = w.VirtualPhone("mac", w.free_port(), world.ca, "sandbox-mac", kind="mac", machine="sandbox-mac-mini")

    link = phone.admin("devices.pair_start", write=True, prompt="Pair a new approver")["result"]["link"]
    answer = mac.pair(link)
    mac_id = answer["device_id"]
    world.notes["mac_device_id"] = mac_id

    def listed():
        rows = phone.admin("devices.list", interactive=True)["result"]["devices"]
        return next((d for d in rows if d.get("device_id") == mac_id), None)

    row = w.until(listed, 30, "the Mac in devices.list")
    (w.OUT / "devices-2.json").write_text(json.dumps(row, indent=2))
    assert row.get("pending") is True, f"a paired but unconfirmed Mac must show as pending: {row}"

    # It may not approve anything yet: a login must not even be offered to it.
    out = w.as_service("devices").stdout
    assert "NOT AN APPROVER YET" in out, out


def test_an_unconfirmed_macs_answer_is_passed_over(world):
    """A device that does not count yet cannot end a login: its answer is ignored and the real approver still decides."""
    site = world.sites["work"]
    pending = world.agent.call_async("login", name="pending-mac", url=f"{site.origin}/login", reason="the Mac is not confirmed yet")
    item = world.mac.wait_for("approval", origin=site.origin)
    world.mac.decide(item["id"], "approve")
    time.sleep(3)
    assert not pending.done(), f"an unconfirmed device's answer ended the login: {pending.result()}"
    item = world.phone.wait_for("approval", origin=site.origin)
    world.phone.decide(item["id"], "approve")
    answer = w.Agent.text(pending)
    assert "signed" in answer.lower(), answer


def test_phone_can_start_confirming_the_new_mac(world):
    """What the control centre's "Give the Mac the vault keys" sends. It must accept a device that is waiting."""
    r = world.phone.admin("devices.grant_keys", {"device_id": world.notes["mac_device_id"]}, write=True, prompt="Give the Mac the vault keys", ok=False)
    world.notes["grant_keys_from_admin_api"] = r
    assert "result" in r, f"the admin API refused to start confirming a paired Mac: {r}"


def test_mac_becomes_an_approver_after_the_scan(world):
    phone, mac = world.phone, world.mac
    mac_id = world.notes["mac_device_id"]
    if "result" not in world.notes.get("grant_keys_from_admin_api", {}):
        # The administrator's way, so the scenarios after this one still run.
        world.notes["grant_cli"] = subprocess.Popen(["sudo", "-H", "-u", w.SERVICE, w.B, "devices", "--grant", mac_id], cwd="/",
                                                   stdout=open(w.OUT / "grant.log", "w"), stderr=subprocess.STDOUT)
    phone.scan(mac.card())
    item = phone.wait_for("transfer", timeout=60)
    assert item["new_device"]["device_id"] == mac_id, item
    sent = phone.decide(item["id"], "approve")
    assert sent["keys"] >= 1, sent

    def confirmed():
        rows = phone.admin("devices.list", interactive=True)["result"]["devices"]
        r = next((d for d in rows if d.get("device_id") == mac_id), None)
        return r if r and not r.get("pending") else None

    w.until(confirmed, 60, "the Mac to become an approver")
    out = w.as_service("devices").stdout
    assert f"confirmed by {world.notes['phone_device_id']}" in out, out


def test_the_mac_can_approve_a_login(world):
    site = world.sites["work"]
    pending = world.agent.call_async("login", name="work2", url=f"{site.origin}/login", reason="approved on the Mac")
    item = world.mac.wait_for("approval", origin=site.origin)
    world.mac.decide(item["id"], "approve")
    answer = w.Agent.text(pending)
    assert "signed" in answer.lower() and PASSWORD not in answer, answer


def test_import_673_accounts_from_the_mac(world):
    """The size that timed out: a 673-account export, sent sealed through the relay, previewed then imported."""
    from test_20_agent_login import bitwarden_export

    entries = [
        {"name": f"site {i}", "url": f"https://site{i:03d}.example.com/login", "username": f"user{i}", "password": f"pw-{i}-{'x' * 12}"}
        for i in range(673)
    ]
    export = bitwarden_export(entries)
    world.notes["import_bytes"] = len(export)
    mac = world.mac
    started = time.time()
    preview = mac.admin("vault.import", {"format": "bitwarden"}, write=True, prompt="Read the export", secrets={"file": export})
    world.notes["import_preview_s"] = round(time.time() - started, 2)
    assert preview["result"]["imported"] is False, preview
    sites = [e["url"].rsplit("/", 1)[0] for e in entries]
    started = time.time()
    done = mac.admin(
        "vault.import",
        {"format": "bitwarden", "sites": sites, "confirm": "import"},
        write=True,
        prompt="Import 673 accounts",
        secrets={"file": export},
    )
    world.notes["import_store_s"] = round(time.time() - started, 2)
    assert done["result"]["imported"] is True, done
    listed = w.as_service("vault", "list").stdout
    assert listed.count("example.com") >= 673, listed[-500:]
    # The person waits for this in a window; it must finish well inside a minute.
    assert world.notes["import_store_s"] < 60, world.notes


def test_cancelled_face_id_does_not_prompt_again_by_itself(world):
    """The loop: after a cancel, screens appearing must not raise Face ID again; pulling to refresh may."""
    phone = world.phone
    # A new read session is needed: close the current ones.
    phone.admin("session.close")
    before = len(phone.prompts())
    phone.cancel_next_prompts(1)
    first = phone.admin("status.get", ok=False)
    assert "error" in first, first
    for op in HOME_SCREEN_READS:
        r = phone.admin(op, ok=False)
        assert "error" in r and "Pull down" in r["error"], r
    assert len(phone.prompts()) - before == 1, phone.prompts()[before:]
    # Pull to refresh: one more prompt, and it works.
    ok = phone.admin("status.get", interactive=True)
    assert "result" in ok
    assert len(phone.prompts()) - before == 2


def test_admin_call_right_after_a_broker_restart(world):
    """The phone opens the control centre just after the broker restarted (an update, a reboot, a crash).

    The old broker's long-poll is still parked at the relay. The call must
    reach the new broker, not vanish with the old connection.
    """
    phone = world.phone
    phone.admin("session.close")
    w.restart_daemon(settle=False)
    started = time.time()
    r = phone.admin("status.get", interactive=True, ok=False)
    world.notes["admin_after_restart_s"] = round(time.time() - started, 1)
    assert "result" in r, f"the call was lost after a broker restart: {r}"

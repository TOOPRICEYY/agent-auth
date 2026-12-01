"""The core promise, end to end: the agent asks, the phone approves, the agent is signed in and never sees the secret."""

from __future__ import annotations

import json
import time

import world as w
from fakesite import PASSWORD, USERNAME

TOTP_SEED = "JBSWY3DPEHPK3PXP"  # fakesite.SEED


def bitwarden_export(entries: list[dict]) -> str:
    """A plain (unencrypted) Bitwarden JSON export, the format that carries TOTP seeds."""
    items = [
        {
            "type": 1,
            "name": e["name"],
            "login": {"uris": [{"uri": e["url"]}], "username": e["username"], "password": e["password"], "totp": e.get("totp")},
        }
        for e in entries
    ]
    return json.dumps({"encrypted": False, "items": items})


def test_import_the_sites_logins(world):
    """`vault import` from stdin, as separate-user mode hands the file over. Only named sites are stored."""
    entries = [
        {"name": name, "url": f"{site.origin}/login", "username": USERNAME, "password": PASSWORD, "totp": TOTP_SEED}
        for name, site in world.sites.items()
    ]
    export = bitwarden_export(entries)
    args = ["vault", "import", "-", "--format", "bitwarden", "--yes"]
    for site in world.sites.values():
        args += ["--site", site.origin]
    out = w.as_service(*args, input=export)
    (w.OUT / "import.log").write_text(out.stdout + out.stderr)
    listed = w.as_service("vault", "list").stdout
    for site in world.sites.values():
        assert site.origin in listed, listed
    assert PASSWORD not in listed


def test_agent_sees_its_tools_and_accounts_but_no_secret(world):
    world.agent = w.Agent()
    tools = world.agent.tools()
    for t in ("login", "browse", "list_accounts", "fill_in_my_browser", "sign_in_my_browser"):
        assert t in tools, tools
    accounts = world.agent.call("list_accounts", url=world.sites["work"].origin)
    assert USERNAME in accounts or "default" in accounts or world.sites["work"].origin in accounts, accounts
    assert PASSWORD not in accounts


def test_login_approved_on_the_phone(world):
    site = world.sites["work"]
    phone = world.phone
    before_prompts = len(phone.prompts())
    before_pushes = len(phone.state()["pushes"])
    started = time.time()
    pending = world.agent.call_async("login", name="work", url=f"{site.origin}/login", reason="Reading the dashboard for the sandbox")

    item = phone.wait_for("approval", origin=site.origin)
    # The broker prefixes the page the password will be typed into (audit finding 5); the rest is the agent's words.
    assert item["reason"].endswith("Reading the dashboard for the sandbox"), item
    world.notes["push_to_inbox_s"] = round(time.time() - started, 2)
    phone.decide(item["id"], "approve")
    answer = w.Agent.text(pending)
    (w.OUT / "login-answer.txt").write_text(answer)
    assert "signed_in" in answer or "Signed in" in answer or "signed in" in answer, answer
    assert PASSWORD not in answer

    # One Face ID for the whole login (password and TOTP), not one per step.
    assert len(phone.prompts()) - before_prompts == 1, phone.prompts()[before_prompts:]
    # The site really saw the password and a correct TOTP, typed by the broker.
    posted = [p for p, _ in site.posts]
    assert "/login" in posted and "/login/totp" in posted, site.posts
    # The doorbell rang, and said nothing about the site.
    pushes = phone.state()["pushes"][before_pushes:]
    assert pushes, "the relay did not push to the phone"
    for p in pushes:
        blob = json.dumps(p)
        assert site.origin not in blob and "localhost" not in blob and USERNAME not in blob, p
        assert item["id"] in p["click"], p


def test_agent_browses_signed_in(world):
    page = world.agent.call("browse", name="work", url=f"{world.sites['work'].origin}/home")
    assert "Welcome back" in page or "Dashboard" in page, page[:500]
    assert PASSWORD not in page


def test_deny_is_final_and_locks_the_site_out(world):
    site = world.sites["quiet"]
    phone = world.phone
    pending = world.agent.call_async("login", name="quiet", url=f"{site.origin}/login", reason="try me")
    item = phone.wait_for("approval", origin=site.origin)
    phone.decide(item["id"], "deny")
    answer = w.Agent.text(pending)
    assert "denied" in answer.lower(), answer
    assert not [p for p, _ in site.posts if p.startswith("/login")], "a denied login typed something"
    # Asking again at once does not reach the phone: a deny locks the origin and account out for a while.
    again = world.agent.call("login", name="quiet", url=f"{site.origin}/login", reason="please")
    assert "denied" in again.lower() or "locked" in again.lower() or "wait" in again.lower(), again
    assert not [i for i in phone.inbox()["items"] if i.get("origin") == site.origin]


def test_blocked_site_never_reaches_the_phone(world):
    site = world.sites["blocked"]
    w.as_service("vault", "list")  # make sure the CLI works before editing policy
    policy = f'[site."{site.origin}"]\nblocked = true\n'
    w.write_service_file("policy.toml", policy)
    w.restart_daemon()
    world.agent.close()
    world.agent = w.Agent()
    before = len(world.phone.state()["pushes"])
    answer = world.agent.call("login", name="blocked", url=f"{site.origin}/login", reason="should not ask")
    assert "does not let the agent ask" in answer, answer
    time.sleep(2)
    assert len(world.phone.state()["pushes"]) == before, "a blocked site still rang the phone"

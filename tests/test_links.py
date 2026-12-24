"""Which addresses can be linked, what a link allows, and who may make or remove one."""

from __future__ import annotations

import json

import pytest

from agent_auth.approvals.accounts import DefaultAccounts
from agent_auth.approvals.links import Links
from agent_auth.policy.same_site import registrable, same_site
from agent_auth.vault.base import PasswordLogin, Secret
from test_admin_api import rig, two  # noqa: F401 - fixtures

SIGNIN, ACCOUNTS = "https://signin.ebay.com", "https://accounts.ebay.com"


@pytest.mark.parametrize("a, b, same", [
    (SIGNIN, ACCOUNTS, True),
    ("https://ebay.com", "https://www.ebay.com", True),
    ("https://a.shop.co.uk", "https://b.shop.co.uk", True),
    ("https://one.co.uk", "https://two.co.uk", False),
    ("https://alice.github.io", "https://bob.github.io", False),  # rented names: other people
    ("https://signin.ebay.com", "https://signin.ebay.com.evil.example", False),
    ("https://signin.ebay.com", "https://ebay-accounts.com", False),
    ("https://signin.ebay.com", "http://accounts.ebay.com", False),  # never from https down to http
    ("https://10.0.0.1", "https://10.0.0.2", False),
])
def test_only_addresses_under_one_registered_name_can_be_linked(a, b, same):
    assert same_site(a, b) is same and same_site(b, a) is same


def test_a_public_suffix_has_no_registrable_name():
    assert not registrable("co.uk") and registrable("www.shop.co.uk") == "shop.co.uk"


def test_a_link_goes_one_way_and_only_as_far_as_it_says(tmp_path, audit):
    links = Links(tmp_path / "links.json", audit)
    links.add(SIGNIN, ACCOUNTS, "code", "dev")
    assert links.covers(SIGNIN, ACCOUNTS, password=False) and not links.covers(SIGNIN, ACCOUNTS, password=True)
    assert not links.covers(ACCOUNTS, SIGNIN, password=False)
    assert links.code_addresses(SIGNIN) == [ACCOUNTS] and links.code_addresses(ACCOUNTS) == []
    links.add(SIGNIN, ACCOUNTS, "all", "dev")
    assert len(links.all()) == 1 and links.covers(SIGNIN, ACCOUNTS, password=True)
    with pytest.raises(ValueError):
        links.add(SIGNIN, "https://evil.example", "all", "dev")


def test_a_row_for_another_site_in_the_file_counts_for_nothing(tmp_path, audit):
    path = tmp_path / "links.json"
    path.write_text(json.dumps([{"login": SIGNIN, "address": "https://evil.example", "scope": "all", "at": 1}, "junk"]))
    assert Links(path, audit).all() == []
    path.write_text("not json")
    assert Links(path, audit).all() == []


def test_the_apps_list_links_and_any_approver_may_take_one_back(two):  # noqa: F811
    broker, owner, other, run = two
    broker.links.add(SIGNIN, ACCOUNTS, "code", "dev")
    row = run(owner, "links.list")["data"]["links"][0]
    assert (row["login"], row["address"], row["scope"]) == (SIGNIN, ACCOUNTS, "code")
    assert run(other, "links.remove", {"login": SIGNIN, "address": ACCOUNTS})["data"]["removed"] is True
    assert run(other, "links.remove", {"login": SIGNIN, "address": ACCOUNTS})["data"]["removed"] is False
    assert broker.links.all() == []


def test_which_login_is_used_where(tmp_path, devices, audit, monkeypatch):
    from types import SimpleNamespace

    from agent_auth import daemon
    from agent_auth.approvals.agent_fill import AgentFills
    from agent_auth.policy.engine import PolicyEngine
    from agent_auth.vault.local import LocalVault

    vault = LocalVault(tmp_path / "vault.json", devices)

    def broker(policy=""):
        (tmp_path / "p.toml").write_text(policy)
        b = SimpleNamespace(vault=vault, links=Links(tmp_path / "links.json", audit), policy=PolicyEngine.load(tmp_path / "p.toml"),
                            agent_fills=AgentFills(tmp_path / "blocked.json", audit))
        monkeypatch.setattr(daemon.core, "_broker", lambda: b)
        return b

    b = broker()
    pick = lambda origin, asked=None: daemon.logins._login_for(origin, "has_password", asked, password=True)  # noqa: E731
    vault.set_password(SIGNIN, "me", PasswordLogin("g", Secret("pw")))
    vault.set_password("https://pay.ebay.com", "shop", PasswordLogin("s", Secret("pw")))
    assert (pick(SIGNIN).account, pick(SIGNIN).origin) == ("me", "")
    several = pick(ACCOUNTS)
    assert isinstance(several, str) and f"me ({SIGNIN})" in several and "Ask the user" in several
    assert pick(ACCOUNTS, f"me ({SIGNIN})").origin == SIGNIN and pick(ACCOUNTS, "me").origin == SIGNIN
    # Of several, the one that is the default where it is stored.
    b.defaults = DefaultAccounts(tmp_path / "defaults.json", vault.accounts, audit)
    b.defaults.set(SIGNIN, "me", by="agent")
    assert pick(ACCOUNTS) == daemon.logins._Login("me", SIGNIN, by_default=True)
    b.defaults.set(SIGNIN, None, by="agent")
    b.links.add(SIGNIN, ACCOUNTS, "all", "dev")
    vault.set_password(SIGNIN, "second", PasswordLogin("h", Secret("pw")))
    assert isinstance(pick(ACCOUNTS), str) and isinstance(pick(SIGNIN), str)
    b.defaults.set(SIGNIN, "second", by="app")
    assert pick(ACCOUNTS) == daemon.logins._Login("second", SIGNIN, by_default=True) and pick(SIGNIN).account == "second"
    assert pick(ACCOUNTS, "me").account == "me"
    vault.remove(SIGNIN, "second")
    assert pick(ACCOUNTS).origin == SIGNIN  # the linked one is the one meant
    assert isinstance(pick("https://signin.other.example"), str)
    # An address the owner closed to the agent stays closed, linked or not.
    b.defaults.set(SIGNIN, "me", by="agent")
    kept = b.defaults
    broker(f'[site."{SIGNIN}"]\nagent_fill = false\n').defaults = kept
    assert pick(ACCOUNTS).origin == "https://pay.ebay.com"

"""The Mac client's admin ops (vault, policy, pairing, health), called through the real dispatcher."""

from __future__ import annotations

import json
import secrets

import pytest

from agent_auth import sealed, state
from agent_auth.admin_api import admin_for
from agent_auth.approvals import signing
from agent_auth.policy.engine import PolicyEngine
from agent_auth.policy.store import PolicyStore
from conftest import Phone, add_approver
from test_admin_api import App


class MacApp(App):
    """The Mac client: like the phone's, plus secrets sealed to the transport key for one call."""

    def write(self, api, op: str, args: dict | None = None, secrets_in: dict[str, bytes] | None = None) -> dict:
        cid = secrets.token_urlsafe(16)
        args = dict(args or {})
        for name, plain in (secrets_in or {}).items():
            args[name] = sealed.seal(self.transport_key, plain, sealed.admin_secret_info(cid, name)).model_dump()
        original = secrets.token_urlsafe
        try:
            secrets.token_urlsafe = lambda n=16: cid  # App.call takes its call id from here
            signed = self.call(op, args)
        finally:
            secrets.token_urlsafe = original
        return self.read(api.dispatch(signed.model_dump(mode="json"), "local"), signing.public_key_b64u(api.broker.key))

    def ask(self, api, op: str, args: dict | None = None) -> dict:
        signed = self.call(op, args, session=True)
        return self.read(api.dispatch(signed.model_dump(mode="json"), "local"), signing.public_key_b64u(api.broker.key))


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.setattr("agent_auth.sync.admin.sync_quietly", lambda home: None)
    broker = state.load_broker(tmp_path)
    mac = Phone("dev_mac", "Mac mini")
    broker.devices.add(mac.device_id, mac.name, mac.public_key, mac.enc_public_key, "mac")
    phone = Phone("dev_phone", "iPhone")
    add_approver(broker.devices, mac, phone, "phone")
    api = admin_for(broker)
    app = MacApp(mac, broker.broker_id)
    app.open_session(api)
    return broker, api, app, tmp_path


def ok(answer: dict) -> dict:
    assert answer["ok"], answer
    return answer["data"]


def refused(answer: dict) -> str:
    assert not answer["ok"], answer
    return answer["error"]["code"]


LOGIN = json.dumps({"username": "gabe", "password": "hunter2-very-secret"}).encode()


def test_vault_put_list_remove_never_returns_secrets(rig):
    broker, api, app, home = rig
    out = ok(app.write(api, "vault.put", {"origin": "github.com", "label": "work"}, {"login": LOGIN, "totp": b"JBSWY3DPEHPK3PXP"}))
    assert out == {"origin": "https://github.com", "label": "work", "stored": ["password", "totp"]}

    listed = ok(app.ask(api, "vault.list"))
    text = json.dumps(listed)
    assert "hunter2" not in text and "gabe" not in text and "JBSWY3DP" not in text
    (account,) = listed["accounts"]
    assert account["origin"] == "https://github.com" and account["methods"] == ["password", "totp"]
    assert set(account["approvers"]) == {"dev_mac", "dev_phone"}

    assert ok(app.write(api, "vault.remove", {"origin": "https://github.com", "label": "work", "kind": "totp"}))["removed"] == 1
    events = [e["event"] for e in broker.audit.tail(6)]
    assert "vault.added" in events and "vault.removed" in events and "admin.vault.put" in events


def test_writes_are_refused_under_a_read_session(rig):
    broker, api, app, home = rig
    assert refused(app.ask(api, "vault.remove", {"origin": "https://github.com", "label": "x"}))
    assert refused(app.ask(api, "policy.block_add", {"origin": "https://bank.example"}))
    assert not broker.policy.blocked("https://bank.example")


def test_a_secret_sealed_for_another_call_or_field_does_not_open(rig):
    broker, api, app, home = rig
    other = sealed.seal(app.transport_key, LOGIN, sealed.admin_secret_info("some-other-call", "login")).model_dump()
    assert refused(app.write(api, "vault.put", {"origin": "https://github.com", "login": other})) == "bad_secret"
    # the right call, the wrong field
    assert refused(app.write(api, "vault.put", {"origin": "https://github.com"}, {"totp": b"x", "login": b"not json"})) in (
        "bad_secret",
    )
    assert broker.vault.accounts() == []


def test_vault_put_refuses_plain_http_and_takes_logins_from_phones(rig, tmp_path):
    broker, api, app, home = rig
    assert refused(app.write(api, "vault.put", {"origin": "http://example.com"}, {"login": LOGIN})) == "insecure"
    phone = MacApp(Phone("dev_phone2", "Other phone"), broker.broker_id)
    add_approver(broker.devices, app.phone, phone.phone, "phone")
    phone.open_session(api)
    out = ok(phone.write(api, "vault.put", {"origin": "https://github.com", "label": "phone"}, {"login": LOGIN}))
    assert out == {"origin": "https://github.com", "label": "phone", "stored": ["password"]}
    assert refused(phone.write(api, "vault.put", {"origin": "http://example.com"}, {"login": LOGIN})) == "insecure"


def test_policy_writes_go_through_the_parser_and_apply_at_once(rig):
    broker, api, app, home = rig
    out = ok(app.write(api, "policy.set_site", {"origin": "https://bank.example", "set": {"approvers": ["phone"], "approval": "grant", "max_grant_ttl": "2h"}}))
    assert out["effective"]["approvers"] == ["phone"]
    assert broker.policy.for_origin("https://bank.example").max_grant_ttl_s == 7200  # the live engine, in place
    assert PolicyEngine.load(home / "policy.toml").for_origin("https://bank.example").approval.value == "grant"

    before = (home / "policy.toml").read_text()
    for bad in ({"approvers": ["toaster"]}, {"same_machine": "yes"}, {"surprise": True}, {"approval": "sometimes"}):
        assert refused(app.write(api, "policy.set_site", {"origin": "https://bank.example", "set": bad})) in ("bad_policy", "bad_args")
    assert (home / "policy.toml").read_text() == before

    ok(app.write(api, "policy.set_site", {"origin": "https://bank.example", "unset": ["approvers"]}))
    got = ok(app.ask(api, "policy.get"))
    site = next(s for s in got["sites"] if s["origin"] == "https://bank.example")
    assert site["written"] == {"approval": "grant", "max_grant_ttl": "2h"}
    assert site["effective"]["approvers"] == ["mac", "phone"]


def test_hand_edited_policy_is_kept_once(rig):
    broker, api, app, home = rig
    (home / "policy.toml").write_text('# my notes\n[site."https://a.example"]\napproval = "always"\n')
    broker.policy.replace_with(PolicyEngine.load(home / "policy.toml"))
    ok(app.write(api, "policy.set_site", {"origin": "https://b.example", "set": {"same_machine": True}}))
    assert "# my notes" in (home / "policy.toml.hand-edited").read_text()
    loaded = PolicyEngine.load(home / "policy.toml")
    assert loaded.for_origin("https://b.example").same_machine and "https://a.example" in loaded.sites


def test_block_list(rig):
    broker, api, app, home = rig
    ok(app.write(api, "policy.block_add", {"origin": "https://payroll.example"}))
    assert broker.policy.blocked("https://payroll.example")
    assert ok(app.ask(api, "policy.get"))["blocked"] == ["https://payroll.example"]
    assert refused(app.write(api, "policy.set_default", {"set": {"blocked": True}})) == "bad_args"
    ok(app.write(api, "policy.block_remove", {"origin": "https://payroll.example"}))
    assert not broker.policy.blocked("https://payroll.example")


def test_health_and_pending_are_labels_only(rig):
    broker, api, app, home = rig
    health = ok(app.ask(api, "status.health"))
    assert health["relay"]["configured"] is False and health["waiting_approvals"] == 0
    assert ok(app.ask(api, "requests.pending")) == {"approvals": [], "handoffs": []}
    assert ok(app.ask(api, "chrome.status"))["available"] in (True, False)


def test_bad_arguments_are_refused(rig):
    broker, api, app, home = rig
    assert refused(app.write(api, "vault.remove", {"origin": "javascript:alert(1)", "label": "x"})) == "bad_args"
    assert refused(app.write(api, "grants.revoke", {"origin": 5})) == "bad_args"
    assert refused(app.write(api, "devices.grant_keys", {"device_id": "nope"})) == "not_found"


def test_policy_store_round_trips_every_settable_type(tmp_path):
    engine = PolicyEngine()
    store = PolicyStore(tmp_path / "policy.toml", engine)
    store.set_default({"approval": "grant", "max_grant_ttl": 1800, "methods": ["password", "totp", "session", "human"]})
    store.set_site("https://x.example/login", {"passkey_button": 'Use "passkey" \\ now', "same_machine": True, "blocked": True})
    loaded = PolicyEngine.load(tmp_path / "policy.toml")
    assert loaded.default.max_grant_ttl_s == 1800
    assert loaded.for_origin("https://x.example").passkey_button == 'Use "passkey" \\ now'
    assert engine.blocked("https://x.example")
    assert store.remove_site("https://x.example") and not engine.blocked("https://x.example")


def test_admin_vectors_are_what_the_broker_makes():
    """protocol/testvectors/admin-v1.json, which the Mac app's tests read, matches the code here."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).parent.parent
    path = root / "protocol" / "testvectors" / "admin-v1.json"
    def unsigned(text: str) -> dict:
        data = json.loads(text)
        data["call"].pop("sig")  # ECDSA signatures differ on every run; they are checked by verifying
        data["result"].pop("sig")
        return data

    before = unsigned(path.read_text())
    spec = importlib.util.spec_from_file_location("gen_admin", root / "protocol" / "gen_admin.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    original = path.read_text()
    try:
        gen.main()
        assert unsigned(path.read_text()) == before, "run python protocol/gen_admin.py and commit the result"
    finally:
        path.write_text(original)
    stored = json.loads(original)
    call = stored["call"]
    from agent_auth.admin_api.models import SignedAdminCall, SignedAdminResult, signable

    assert signing.verify(stored["device_public_key"], signable(SignedAdminCall.model_validate(call).call), call["sig"])
    result = SignedAdminResult.model_validate(stored["result"])
    assert signing.verify(stored["broker_public_key"], signable(result.result), result.sig)


def test_only_settings_this_broker_knows_are_settable(rig):
    from dataclasses import fields

    from agent_auth.policy.engine import SitePolicy

    broker, api, app, home = rig
    settable = ok(app.ask(api, "policy.get"))["settable"]
    assert "blocked" in settable and "max_grant_ttl" in settable
    have_chrome = "fill_in_browser" in {f.name for f in fields(SitePolicy)}
    assert ("fill_in_browser" in settable) == have_chrome
    if not have_chrome:
        before = (home / "policy.toml").read_text() if (home / "policy.toml").exists() else None
        code = refused(app.write(api, "policy.set_site", {"origin": "https://a.example", "set": {"fill_in_browser": True}}))
        assert code == "bad_policy"
        assert ((home / "policy.toml").read_text() if (home / "policy.toml").exists() else None) == before


CHROME_EXPORT = (
    b"name,url,username,password,note\n"
    b"gh,https://github.com/login,gabe,hunter2-github,\n"
    b"gl,https://gitlab.com/users/sign_in,gabe,hunter2-gitlab,\n"
)


def test_vault_import_previews_then_imports_only_named_sites(rig):
    broker, api, app, home = rig
    preview = ok(app.write(api, "vault.import", {}, {"file": CHROME_EXPORT}))
    assert preview["imported"] is False
    assert [s["origin"] for s in preview["preview"]["sites"]] == ["https://github.com", "https://gitlab.com"]
    assert "hunter2" not in json.dumps(preview) and "gabe" not in json.dumps(preview)
    assert broker.vault.accounts() == []

    assert refused(app.write(api, "vault.import", {"sites": ["https://github.com"]}, {"file": CHROME_EXPORT})) == "bad_args"
    assert refused(
        app.write(api, "vault.import", {"sites": ["https://bank.example"], "confirm": "import"}, {"file": CHROME_EXPORT})
    ) == "bad_args"

    done = ok(app.write(api, "vault.import", {"sites": ["https://github.com"], "confirm": "import"}, {"file": CHROME_EXPORT}))
    assert done["imported"] and done["counts"] == {"password": 1, "totp": 0, "passkey": 0, "skipped": 0, "logins": 1}
    assert done["sites"] == ["https://github.com"] and done["stored_logins"] == 1
    assert [(a.origin, a.label) for a in broker.vault.accounts()] == [("https://github.com", "gabe")]
    again = ok(app.write(api, "vault.import", {"sites": ["https://github.com"], "confirm": "import"}, {"file": CHROME_EXPORT}))
    assert again["counts"]["skipped"] == 1 and len(broker.vault.accounts()) == 1
    assert "vault.imported" in [e["event"] for e in broker.audit.tail(10)]


def test_vault_import_asks_for_a_protected_exports_password(rig):
    from test_import import _bw_encrypt, bitwarden_doc
    from agent_auth.vault.importers import bitwarden_keys

    broker, api, app, home = rig
    header = {"encrypted": True, "passwordProtected": True, "salt": "c2FsdA==", "kdfType": 0, "kdfIterations": 600000}
    enc, mac = bitwarden_keys(header, "export pw")
    doc = json.dumps(dict(header, encKeyValidation_DO_NOT_EDIT=_bw_encrypt(enc, mac, b"x"),
                          data=_bw_encrypt(enc, mac, json.dumps(bitwarden_doc()).encode()))).encode()
    assert refused(app.write(api, "vault.import", {}, {"file": doc})) == "needs_password"
    assert refused(app.write(api, "vault.import", {}, {"file": doc, "export_password": b"wrong"})) == "bad_export"
    out = ok(app.write(api, "vault.import", {}, {"file": doc, "export_password": b"export pw"}))
    assert [s["origin"] for s in out["preview"]["sites"]] == ["https://github.com"]


def test_vault_list_can_be_searched_paged_and_brief(rig):
    """A phone asks through a relay that caps an answer's size; hundreds of accounts must still be reachable."""
    broker, api, app, home = rig
    for site in ("alpha.example", "beta.example", "gamma.example"):
        ok(app.write(api, "vault.put", {"origin": site, "label": "me"}, {"login": LOGIN}))

    everything = ok(app.ask(api, "vault.list"))
    assert everything["total"] == 3 and "items" in everything["accounts"][0]

    page = ok(app.ask(api, "vault.list", {"brief": True, "limit": 2, "offset": 1}))
    assert [a["origin"] for a in page["accounts"]] == ["https://beta.example", "https://gamma.example"]
    assert page["total"] == 3 and all("items" not in a for a in page["accounts"])

    found = ok(app.ask(api, "vault.list", {"query": "GAMMA"}))
    assert found["total"] == 1 and found["accounts"][0]["origin"] == "https://gamma.example"

    for bad in ({"limit": 0}, {"limit": "2"}, {"limit": True}, {"limit": 5, "offset": -1}):
        assert refused(app.ask(api, "vault.list", bad)) == "bad_args"


def test_policy_get_can_leave_out_sites_without_rules_and_one_site_can_be_asked_for(rig):
    broker, api, app, home = rig
    ok(app.write(api, "vault.put", {"origin": "plain.example", "label": "me"}, {"login": LOGIN}))
    ok(app.write(api, "policy.set_site", {"origin": "https://bank.example", "set": {"approval": "grant"}}))

    assert {s["origin"] for s in ok(app.ask(api, "policy.get"))["sites"]} == {"https://bank.example", "https://plain.example"}
    assert [s["origin"] for s in ok(app.ask(api, "policy.get", {"custom_only": True}))["sites"]] == ["https://bank.example"]

    plain = ok(app.ask(api, "policy.site", {"origin": "plain.example"}))
    assert plain["custom"] is False and plain["written"] == {} and plain["accounts"] == ["me"]
    bank = ok(app.ask(api, "policy.site", {"origin": "https://bank.example"}))
    assert bank["custom"] is True and bank["written"] == {"approval": "grant"} and bank["effective"]["approval"] == "grant"


def test_chrome_status_says_whether_the_native_host_is_set_up(rig, tmp_path, monkeypatch):
    broker, api, app, home = rig
    from agent_auth import native_host

    monkeypatch.setattr(native_host, "HOME", tmp_path)
    monkeypatch.setattr(native_host, "manifest_dir", lambda browser, home=None: tmp_path / "hosts" / browser)
    assert ok(app.ask(api, "chrome.status"))["available"] is False

    (tmp_path / "chrome.json").write_text(json.dumps({"extension_ids": ["a" * 32]}))
    (tmp_path / "hosts" / "chrome").mkdir(parents=True)
    (tmp_path / "hosts" / "chrome" / f"{native_host.HOST_NAME}.json").write_text("{}")
    status = ok(app.ask(api, "chrome.status"))
    assert status["available"] is True and status["browsers"] == "chrome" and status["extensions_allowed"] == 1

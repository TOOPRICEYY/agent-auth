"""The admin API: who may see and change the broker from an approver app."""

from __future__ import annotations

import json
import secrets
import time

import httpx
import pytest

from agent_auth import sealed
from agent_auth.admin_api import AdminError, admin_for
from agent_auth.admin_api.core import MAX_SKEW_S
from agent_auth.admin_api.models import AdminCall, SignedAdminCall, SignedAdminResult, signable
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes
from agent_auth.approvals.models import AgentInfo, Method, SealedText, SignedDecision
from agent_auth.approvals.service import ApprovalDenied
from agent_auth.state import load_broker
from conftest import Phone, add_approver


class App:
    """Stands in for an approver app's admin client."""

    def __init__(self, phone: Phone, broker_id: str):
        self.phone = phone
        self.broker_id = broker_id
        self.transport_key: str | None = None
        self.session: str | None = None
        self.read_key = signing.generate_private_key()

    def call(self, op: str, args: dict | None = None, *, session: bool = False, clear: bool = False, **over) -> SignedAdminCall:
        now = int(time.time())
        cid = secrets.token_urlsafe(16)
        reply = self.read_key if session else signing.generate_private_key()
        fields = dict(
            id=cid,
            broker_id=self.broker_id,
            device_id=self.phone.device_id,
            issued_at=now,
            expires_at=now + 60,
            reply_key=signing.public_key_b64u(reply),
            session=self.session if session else None,
        )
        if clear:
            fields.update(op=op, args=args or {})
        else:
            box = sealed.seal(self.transport_key, canonical_bytes({"op": op, "args": args or {}}), sealed.admin_call_info(cid))
            fields["payload"] = SealedText(epk=box.epk, ct=box.ct)
        fields.update(over)
        call = AdminCall(**fields)
        signer = self.read_key if session else self.phone.key
        self._reply = reply
        return SignedAdminCall(call=call, sig=signing.sign(signer, signable(call)))

    def read(self, result: dict, broker_pub: str) -> dict:
        signed = SignedAdminResult.model_validate(result)
        assert signing.verify(broker_pub, signable(signed.result), signed.sig)
        plain = sealed.open_box(self._reply, sealed.SealedBox(epk=signed.result.box.epk, ct=signed.result.box.ct), sealed.admin_result_info(signed.result.call_id))
        return json.loads(plain)

    def open_session(self, api) -> dict:
        out = self.read(api.dispatch(self.call("session.open", {"read_key": signing.public_key_b64u(self.read_key)}, clear=True).model_dump(mode="json"), "relay"), signing.public_key_b64u(api.broker.key))
        assert out["ok"], out
        self.transport_key = out["data"]["transport_key"]
        self.session = out["data"]["session"]
        return out


@pytest.fixture
def rig(tmp_path, phone):
    broker = load_broker(tmp_path)
    broker.devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    api = admin_for(broker)
    app = App(phone, broker.broker_id)
    return broker, api, app


def run(api, app, signed) -> dict:
    return app.read(api.dispatch(signed.model_dump(mode="json"), "relay"), signing.public_key_b64u(api.broker.key))


def test_session_then_reads(rig):
    broker, api, app = rig
    opened = app.open_session(api)
    assert opened["data"]["broker_id"] == broker.broker_id
    out = run(api, app, app.call("devices.list", session=True))
    assert out["ok"] and out["data"]["devices"][0]["is_you"]
    status = run(api, app, app.call("status.get", session=True))
    assert status["data"]["lockout"]["locked"] is False
    assert "security.lockout" in status["data"]["ops"]


def test_a_session_outlives_a_restart_of_the_broker(rig, tmp_path):
    broker, api, app = rig
    app.open_session(api)
    kept = (tmp_path / "admin_sessions.json").read_text()
    assert app.session in kept and "PRIVATE" not in kept
    again = admin_for(load_broker(tmp_path))
    assert again is not api
    assert run(again, app, app.call("devices.list", session=True))["ok"]

    # Ended is ended, after the next restart too.
    again.end_sessions(app.phone.device_id)
    third = admin_for(load_broker(tmp_path))
    assert run(third, app, app.call("devices.list", session=True))["error"]["code"] == "session_expired"


@pytest.mark.parametrize("contents", ["", "[{", "{}", '[{"id": "rs_x"}]', "null"])
def test_a_damaged_sessions_file_only_costs_a_new_session(tmp_path, phone, contents):
    (tmp_path / "admin_sessions.json").write_text(contents)
    assert admin_for(load_broker(tmp_path)).sessions == {}


def test_session_cannot_write(rig):
    broker, api, app = rig
    app.open_session(api)
    out = run(api, app, app.call("security.lockout", {"hours": 1}, session=True))
    assert out == {"ok": False, "error": {"code": "needs_presence", "message": out["error"]["message"]}}
    assert not broker.lockout.locked()


def test_only_session_open_may_be_clear(rig):
    broker, api, app = rig
    app.open_session(api)
    out = run(api, app, app.call("devices.list", clear=True))
    assert out["error"]["code"] == "must_seal"


def test_replay_refused(rig):
    broker, api, app = rig
    app.open_session(api)
    signed = app.call("devices.list", session=True)
    assert run(api, app, signed)["ok"]
    assert run(api, app, signed)["error"]["code"] == "replay"


def test_the_same_call_arriving_twice_at_once_runs_once(rig):
    """The loopback route and the relay consumer run calls in worker threads; a copy racing the original is still a replay."""
    import threading

    broker, api, app = rig
    ids = [secrets.token_urlsafe(8) for _ in range(25)]
    for _ in range(5):
        start, admitted = threading.Barrier(8), []

        def admit(call_id):
            start.wait()
            try:
                api._use_nonce(call_id, int(time.time()) + 60)
                admitted.append(call_id)
            except AdminError:
                pass

        same = ids.pop()
        threads = [threading.Thread(target=admit, args=(same,)) for _ in range(4)]
        threads += [threading.Thread(target=admit, args=(ids.pop(),)) for _ in range(4)]  # distinct calls at the same moment
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert admitted.count(same) == 1 and len(admitted) == 5
    # Every admitted call is still remembered: no write lost another's record.
    for call_id in json.loads((broker.home / "admin_seen.json").read_text()):
        with pytest.raises(AdminError):
            api._use_nonce(call_id, int(time.time()) + 60)


def test_stale_and_wrong_broker(rig):
    broker, api, app = rig
    app.open_session(api)
    old = int(time.time()) - MAX_SKEW_S - 10
    assert run(api, app, app.call("devices.list", session=True, issued_at=old, expires_at=old + 60))["error"]["code"] == "expired"
    assert run(api, app, app.call("devices.list", session=True, broker_id="brk_other"))["error"]["code"] == "wrong_broker"


def test_forged_signature_and_unknown_device(rig, tmp_path):
    broker, api, app = rig
    app.open_session(api)
    signed = app.call("security.lockout", {"hours": 1})
    forged = SignedAdminCall(call=signed.call, sig=signing.sign(signing.generate_private_key(), signable(signed.call)))
    assert run(api, app, forged)["error"]["code"] == "bad_signature"
    stranger = App(Phone("dev_stranger"), broker.broker_id)
    stranger.transport_key = app.transport_key
    assert run(api, stranger, stranger.call("devices.list"))["error"]["code"] == "unknown_device"
    assert not broker.lockout.locked()


def test_session_ends_when_device_unpaired(rig):
    broker, api, app = rig
    other = Phone("dev_other", "Other")
    add_approver(broker.devices, app.phone, other)
    app.open_session(api)
    oapp = App(other, broker.broker_id)
    oapp.open_session(api)
    assert run(api, app, app.call("devices.unpair", {"device_id": "dev_other"}))["ok"]
    assert run(api, oapp, oapp.call("devices.list", session=True))["error"]["code"] == "unknown_device"


def test_cannot_unpair_last_key_holder(rig):
    """A device paired after an item was saved has an encryption key but not that item's key."""
    from agent_auth.vault.base import PasswordLogin, Secret

    broker, api, app = rig
    broker.vault.set_password("https://github.com", "work", PasswordLogin("me", Secret("pw")))
    late = Phone("dev_late", "Late phone")
    add_approver(broker.devices, app.phone, late)
    app.open_session(api)
    out = run(api, app, app.call("devices.unpair", {"device_id": app.phone.device_id}))
    assert out["error"]["code"] == "last_key_holder"
    assert "github.com" in out["error"]["message"]
    assert broker.devices.get(app.phone.device_id) is not None
    # The late phone holds nothing only it can open, so it may go.
    assert run(api, app, app.call("devices.unpair", {"device_id": "dev_late"}))["ok"]


def test_lockout_wins_over_a_waiting_approval(rig, phone):
    broker, api, app = rig
    signed = broker.approvals.build_request(
        origin="https://github.com", account="me", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s")
    )
    app.open_session(api)
    assert run(api, app, app.call("security.lockout", {"hours": 1}))["ok"]
    with pytest.raises(ApprovalDenied):
        broker.approvals.accept(signed, phone.decide(signed))


def test_rename(rig):
    broker, api, app = rig
    app.open_session(api)
    assert run(api, app, app.call("devices.rename", {"device_id": app.phone.device_id, "name": "Gabriel's iPhone"}))["ok"]
    renamed = broker.devices.get(app.phone.device_id)
    assert renamed.label == "Gabriel's iPhone" and renamed.name == app.phone.name  # the signed name is untouched


def test_renaming_an_endorsed_device_keeps_it_trusted(rig):
    broker, api, app = rig
    other = Phone("dev_other", "Other")
    add_approver(broker.devices, app.phone, other)
    app.open_session(api)
    assert run(api, app, app.call("devices.rename", {"device_id": "dev_other", "name": "Spare phone"}))["ok"]
    assert broker.devices.get("dev_other") is not None


def test_pending_device_is_listed_but_cannot_call(rig):
    broker, api, app = rig
    waiting = Phone("dev_waiting", "Unconfirmed")
    broker.devices.add(waiting.device_id, waiting.name, waiting.public_key, waiting.enc_public_key)
    app.open_session(api)
    rows = run(api, app, app.call("devices.list", session=True))["data"]["devices"]
    assert {r["device_id"]: r["pending"] for r in rows} == {app.phone.device_id: False, "dev_waiting": True}
    wapp = App(waiting, broker.broker_id)
    wapp.transport_key = app.transport_key
    refused = run(api, wapp, wapp.call("devices.list"))["error"]
    assert refused["code"] == "not_confirmed" and "devices --grant dev_waiting" in refused["message"]
    # Someone else naming the waiting id learns nothing about it.
    stranger = App(Phone("dev_waiting", "Impostor"), broker.broker_id)
    stranger.transport_key = app.transport_key
    assert run(api, stranger, stranger.call("devices.list"))["error"]["code"] == "unknown_device"


async def test_lockout_refuses_sign_ins(rig):
    broker, api, app = rig
    app.open_session(api)
    out = run(api, app, app.call("security.lockout", {"hours": 2}))
    assert out["ok"] and out["data"]["lockout"]["locked"]
    with pytest.raises(ApprovalDenied):
        await broker.approvals.request(
            origin="https://github.com", account="me", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s")
        )
    assert broker.approvals.find_grant("https://github.com", "me", Method.PASSWORD) is None
    assert run(api, app, app.call("security.unlock"))["ok"]
    assert not broker.lockout.locked()


def test_audit_page_and_verify(rig):
    broker, api, app = rig
    app.open_session(api)
    run(api, app, app.call("devices.rename", {"device_id": app.phone.device_id, "name": "x"}))
    page = run(api, app, app.call("audit.page", {"limit": 2}, session=True))["data"]
    assert page["entries"][0]["event"] == "admin.devices.rename"
    assert all("prev" not in e for e in page["entries"])
    v = run(api, app, app.call("audit.verify", session=True))["data"]
    assert v["intact"] and v["head"] == page["entries"][0]["hash"]


def test_admin_call_is_not_a_decision(rig):
    """Same device key signs both; neither parses as the other."""
    broker, api, app = rig
    app.open_session(api)
    signed = app.call("devices.list", session=True).model_dump(mode="json")
    with pytest.raises(Exception):
        SignedDecision.model_validate({"decision": signed["call"], "sig": signed["sig"]})
    with pytest.raises(AdminError):
        api.dispatch({"decision": {"v": 1}, "sig": "x"}, "relay")


relay_app = pytest.importorskip("agent_auth_relay.app")


async def test_over_relay(rig):
    from agent_auth.admin_api.relay_transport import serve

    broker, api, app = rig
    transport = httpx.ASGITransport(app=relay_app.create_app(providers={}))
    base = "http://relay.test"
    async with httpx.AsyncClient(transport=transport, base_url=base) as anon:
        box = (await anon.post("/v1/mailboxes")).json()
    mb = box["mailbox_id"]
    dev = httpx.AsyncClient(transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['device_token']}"})
    brk = httpx.AsyncClient(transport=transport, base_url=base, headers={"Authorization": f"Bearer {box['broker_token']}"})

    signed = app.call("session.open", {"read_key": signing.public_key_b64u(app.read_key)}, clear=True)
    r = await dev.post(f"/v1/mailboxes/{mb}/admin", json={"envelope": signed.model_dump(mode="json")})
    assert r.status_code == 202
    # The same call id cannot be queued twice.
    assert (await dev.post(f"/v1/mailboxes/{mb}/admin", json={"envelope": signed.model_dump(mode="json")})).status_code == 409
    # The device token cannot take calls; the broker token cannot post them.
    assert (await dev.get(f"/v1/mailboxes/{mb}/admin")).status_code == 403
    await serve(api, base, mb, box["broker_token"], client=brk, once=True)
    r = await dev.get(f"/v1/mailboxes/{mb}/admin/{signed.call.id}/result")
    assert r.status_code == 200
    out = app.read(r.json()["envelope"], signing.public_key_b64u(broker.key))
    assert out["ok"] and out["data"]["session"]
    # The app may have lost that answer on the way: asking again gives the same one, for a few minutes.
    again = await dev.get(f"/v1/mailboxes/{mb}/admin/{signed.call.id}/result")
    assert again.status_code == 200 and again.json() == r.json()


# -- owner-only: a later approver may tighten, never widen ----------------------


@pytest.fixture
def two(rig):
    """The first phone (the owner) and a second one it signed for."""
    broker, api, app = rig
    second = Phone("dev_second", "Second phone")
    add_approver(broker.devices, app.phone, second)
    app.open_session(api)
    other = App(second, broker.broker_id)
    other.open_session(api)
    pub = signing.public_key_b64u(broker.key)

    def run(who: App, op: str, args: dict | None = None) -> dict:
        return who.read(api.dispatch(who.call(op, args).model_dump(mode="json"), "relay"), pub)

    return broker, app, other, run


def test_a_later_approver_can_lock_but_only_the_owner_can_unlock(two):
    broker, owner, other, run = two
    assert run(other, "security.lockout", {"hours": 1})["ok"]
    refused = run(other, "security.unlock")
    assert not refused["ok"] and refused["error"]["code"] == "owner_only"
    assert broker.lockout.locked()
    assert run(owner, "security.unlock")["ok"] and not broker.lockout.locked()


def test_a_later_approver_can_tighten_policy_but_not_relax_it(two):
    broker, owner, other, run = two
    site = "https://bank.example"
    assert run(other, "policy.block_add", {"origin": site})["ok"]
    assert run(other, "policy.set_site", {"origin": site, "set": {"agent_fill": False, "approval": "always"}})["ok"]
    for op, args in (
        ("policy.block_remove", {"origin": site}),
        ("policy.remove_site", {"origin": site}),
        ("policy.set_site", {"origin": site, "set": {"same_machine": True}}),
        ("policy.set_site", {"origin": site, "set": {"blocked": False}}),
        ("policy.set_site", {"origin": site, "unset": ["blocked"]}),
        ("policy.set_site", {"origin": site, "set": {"approval": "never"}}),
        ("policy.set_site", {"origin": site, "set": {"same_machine": 0}}),
        ("policy.set_default", {"set": {"fill_in_browser": True}}),
        ("devices.pair_start", {}),
        ("devices.grant_keys", {"device_id": "dev_test"}),
        ("devices.unpair", {"device_id": "dev_test"}),
    ):
        out = run(other, op, args)
        assert not out["ok"] and out["error"]["code"] == "owner_only", (op, args, out)
    assert broker.policy.blocked(site)
    assert run(owner, "policy.block_remove", {"origin": site})["ok"] and not broker.policy.blocked(site)


def test_the_wait_after_no_answer_is_set_from_the_phone(two, tmp_path):
    broker, owner, other, run = two
    site = "https://bank.example"
    assert run(owner, "prompts.get")["data"] == {"unanswered_wait_s": 30, "default_s": 30, "min_s": 0, "max_s": 600,
                                                "answer_within_s": 600, "answer_default_s": 600, "answer_min_s": 60, "answer_max_s": 1800}
    assert run(other, "prompts.set", {"unanswered_wait_s": 600})["ok"]  # stricter: any approver
    broker.budget.unanswered(site)
    assert "nobody answered" in broker.budget.refusal(site)
    assert run(other, "prompts.set", {"unanswered_wait_s": 0})["error"]["code"] == "owner_only"
    for bad in (-1, 601, True, "30", None):
        assert run(owner, "prompts.set", {"unanswered_wait_s": bad})["error"]["code"] == "bad_args"
    assert "nobody answered" in broker.budget.refusal(site)

    assert run(owner, "prompts.set", {"unanswered_wait_s": 0})["data"]["unanswered_wait_s"] == 0
    assert broker.budget.refusal(site) is None  # the site that was waiting is let go too
    broker.budget.unanswered(site)
    assert broker.budget.refusal(site) is None
    row = [r for r in broker.audit.tail(20) if r["event"] == "prompts.changed"][-1]
    assert (row["before"]["unanswered_wait_s"], row["unanswered_wait_s"], row["device_id"]) == (600, 0, owner.phone.device_id)
    # Kept across a restart, and not lost when another setting is written.
    assert run(owner, "policy.set_site", {"origin": site, "set": {"approval": "always"}})["ok"]
    assert load_broker(tmp_path).policy.unanswered_wait_s == 0


def test_the_time_to_answer_is_the_owners_to_lengthen_and_counts_from_the_next_request(two, tmp_path):
    broker, owner, other, run = two
    ask = dict(origin="https://bank.example", account="work", methods=[Method.PASSWORD], agent=AgentInfo(client="t", session="s"))

    def lives() -> int:
        r = broker.approvals.build_request(**ask).request
        return r.expires_at - r.created_at

    assert lives() == 600
    assert run(other, "prompts.set", {"answer_within_s": 900})["error"]["code"] == "owner_only"
    for bad in (59, 1801, True, "600", None):
        assert run(owner, "prompts.set", {"answer_within_s": bad})["error"]["code"] == "bad_args"
    assert lives() == 600
    assert run(other, "prompts.set", {"answer_within_s": 60})["data"]["unanswered_wait_s"] == 30  # shorter is stricter
    assert lives() == 60
    # A page may name a shorter time (a passkey's), never one past the owner's.
    for asked, given in ((30.0, 30), (1195.0, 60)):
        r = broker.approvals.build_request(**ask, answer_within_s=asked).request
        assert r.expires_at - r.created_at == given
    # Both at once is one change: if either part is not theirs to make, neither happens.
    assert run(other, "prompts.set", {"answer_within_s": 90, "unanswered_wait_s": 60})["error"]["code"] == "owner_only"
    assert broker.policy.unanswered_wait_s == 30
    assert run(owner, "prompts.set", {"answer_within_s": 1800, "unanswered_wait_s": 60})["ok"]
    assert lives() == 1800
    again = load_broker(tmp_path).policy
    assert (again.answer_within_s, again.unanswered_wait_s) == (1800, 60)
    assert run(owner, "prompts.set", {})["error"]["code"] == "bad_args"


def test_a_read_session_cannot_change_the_wait(rig):
    broker, api, app = rig
    app.open_session(api)
    out = run(api, app, app.call("prompts.set", {"unanswered_wait_s": 0}, session=True))
    assert out["error"]["code"] == "needs_presence" and broker.policy.unanswered_wait_s == 30


def test_an_approver_can_remove_itself_and_the_owner_can_remove_anyone(two):
    broker, owner, other, run = two
    assert run(owner, "devices.list")["data"]["devices"][0]["is_owner"] is True
    assert run(other, "devices.unpair", {"device_id": "dev_second"})["ok"]
    assert broker.devices.get("dev_second") is None


def test_the_owner_role_passes_on_when_the_first_approver_is_removed(rig):
    broker, api, app = rig
    second = Phone("dev_second", "Second phone")
    add_approver(broker.devices, app.phone, second)
    assert broker.devices.owner_id() == "dev_test"
    broker.devices.remove("dev_test")
    assert broker.devices.owner_id() == "dev_second"


def test_a_removed_approver_cannot_sign_for_new_ones(rig, monkeypatch):
    """Its key still exists (a lost phone); what it signs after removal counts for nothing."""
    import json as _json

    from agent_auth.approvals.devices import endorsement

    broker, api, app = rig
    second, third = Phone("dev_second", "Second"), Phone("dev_third", "Third")
    add_approver(broker.devices, app.phone, second)
    add_approver(broker.devices, second, Phone("dev_keep", "Kept"))  # so second's record stays as a tombstone
    broker.devices.remove("dev_second")
    assert broker.devices.get("dev_keep") is not None  # signed for before the removal: still counts
    # Whoever holds the removed phone, and can write the file, adds a device of their own.
    path = broker.devices._path  # noqa: SLF001
    rows = _json.loads(path.read_text())
    at = int(time.time()) + 5
    row = dict(rows[-1], device_id=third.device_id, name=third.name, public_key=third.public_key,
               enc_public_key=third.enc_public_key, endorser_id="dev_second", endorsed_at=at)
    from agent_auth.approvals.devices import Device

    row["endorsement_sig"] = signing.sign(second.key, endorsement(Device(**row), "dev_second", at))
    path.write_text(_json.dumps(rows + [row]))
    assert broker.devices.get("dev_third") is None

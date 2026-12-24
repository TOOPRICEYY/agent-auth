"""The checks that decide whether a secret gets used."""

from __future__ import annotations

import asyncio
import time

import pytest

from agent_auth.approvals import signing
from agent_auth.approvals.models import AgentInfo, GrantScope, Method, SignedDecision, SignedRequest, Verdict
from agent_auth.approvals.service import (
    DENY_COOLDOWN_S,
    ApprovalDenied,
    ApprovalRejected,
    ApprovalService,
    ApprovalTimeout,
    ApprovalUnavailable,
)
from conftest import Phone

ORIGIN = "https://github.com"
AGENT = AgentInfo(client="test", session="demo")


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


class FakeChannel:
    """Delivers to an in-process phone, which answers with `respond`."""

    name = "fake"
    signed = True

    def __init__(self, respond):
        self.respond = respond
        self.delivered: list[SignedRequest] = []

    async def deliver(self, signed_request):
        self.delivered.append(signed_request)

    async def wait(self, request_id, timeout_s):
        return self.respond(next(r for r in self.delivered if r.request.id == request_id))

    async def cancel(self, request_id):
        pass


def service(devices, audit, channels=(), clock=None) -> ApprovalService:
    return ApprovalService(
        broker_id="brk_test",
        key=signing.generate_private_key(),
        devices=devices,
        channels=list(channels),
        audit=audit,
        clock=clock or time.time,
    )


def build(svc, **kw):
    return svc.build_request(
        origin=ORIGIN, account="work", methods=[Method.PASSWORD, Method.TOTP], agent=AGENT, **kw
    )


def test_request_is_signed_by_broker(devices, audit):
    svc = service(devices, audit)
    signed = build(svc)
    pub = signing.public_key_b64u(svc._key)
    assert signing.verify(pub, signed.request.model_dump(mode="json"), signed.sig)
    tampered = signed.request.model_copy(update={"origin": "https://evil.example"})
    assert not signing.verify(pub, tampered.model_dump(mode="json"), signed.sig)


def test_once_grant_is_scoped_and_never_shared(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc)
    grant = svc.accept(signed, phone.decide(signed))
    now = int(time.time())
    assert grant.scope is GrantScope.ONCE
    assert grant.covers(ORIGIN, "work", Method.PASSWORD, now)
    assert not grant.covers(ORIGIN, "work", Method.PASSKEY, now)  # method not in the request
    assert not grant.covers("https://gitlab.com", "work", Method.PASSWORD, now)
    assert not grant.covers(ORIGIN, "personal", Method.PASSWORD, now)
    # It belongs to the login that asked: nothing else can look it up.
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is None


def test_timed_grant_is_reusable(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc, max_ttl_s=3600)
    grant = svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=600))
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is grant
    assert svc.find_grant(ORIGIN, "work", Method.PASSKEY) is None


def test_unknown_device_is_rejected(devices, audit):
    svc = service(devices, audit)
    signed = build(svc)
    with pytest.raises(ApprovalRejected, match="unknown device"):
        svc.accept(signed, Phone(device_id="dev_stranger").decide(signed))


def test_right_device_id_wrong_key_is_rejected(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc)
    with pytest.raises(ApprovalRejected, match="signature"):
        svc.accept(signed, Phone(device_id=phone.device_id).decide(signed))


def test_tampered_decision_is_rejected(devices, audit, phone):
    """A relay flipping deny to approve must not work."""
    svc = service(devices, audit)
    signed = build(svc)
    denied = phone.decide(signed, Verdict.DENY)
    flipped = SignedDecision(
        decision=denied.decision.model_copy(update={"verdict": Verdict.APPROVE}), sig=denied.sig
    )
    with pytest.raises(ApprovalRejected, match="signature"):
        svc.accept(signed, flipped)


def test_approval_cannot_be_moved_to_another_request(devices, audit, phone):
    svc = service(devices, audit)
    harmless = build(svc)
    other = svc.build_request(origin="https://bank.example", account="main", methods=[Method.PASSWORD], agent=AGENT)
    approval = phone.decide(harmless)
    with pytest.raises(ApprovalRejected, match="different request"):
        svc.accept(other, approval)
    # Same id, different contents: only the hash catches this.
    forged = SignedRequest(request=other.request.model_copy(update={"id": harmless.request.id}), sig=other.sig)
    with pytest.raises(ApprovalRejected, match="does not match"):
        svc.accept(forged, approval)


def test_replay_is_rejected(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc)
    decision = phone.decide(signed)
    svc.accept(signed, decision)
    with pytest.raises(ApprovalRejected, match="replay"):
        svc.accept(signed, decision)


def test_late_decision_is_rejected(devices, audit, phone):
    clock = Clock()
    svc = service(devices, audit, clock=clock)
    signed = build(svc)
    decision = phone.decide(signed)
    clock.now = signed.request.expires_at
    with pytest.raises(ApprovalRejected, match="expired"):
        svc.accept(signed, decision)


def test_timed_grant_is_clamped_to_policy(devices, audit, phone):
    clock = Clock()
    svc = service(devices, audit, clock=clock)
    signed = build(svc, max_ttl_s=3600)
    grant = svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=8 * 3600))
    assert grant.expires_at == int(clock.now) + 3600
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is grant
    clock.now += 3601
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is None


def test_timed_grant_refused_when_policy_says_once(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc, max_ttl_s=0)
    with pytest.raises(ApprovalRejected, match="timed grant"):
        svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=3600))


async def test_end_to_end_approve(devices, audit, phone):
    channel = FakeChannel(lambda signed: phone.decide(signed))
    svc = service(devices, audit, [channel])
    grant = await svc.request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT, reason="open PR")
    assert grant.device_id == phone.device_id
    events = [row["event"] for row in audit.tail()]
    assert events == ["approval.requested", "approval.granted"]


async def test_deny_starts_a_cooldown(devices, audit, phone):
    clock = Clock()
    channel = FakeChannel(lambda signed: phone.decide(signed, Verdict.DENY, decided_at=int(clock.now)))
    svc = service(devices, audit, [channel], clock=clock)
    kwargs = dict(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT)
    with pytest.raises(ApprovalDenied):
        await svc.request(**kwargs)
    with pytest.raises(ApprovalDenied, match="denied recently"):
        await svc.request(**kwargs)
    assert len(channel.delivered) == 1  # the second ask never reached the phone
    clock.now += DENY_COOLDOWN_S + 1
    with pytest.raises(ApprovalDenied):
        await svc.request(**kwargs)
    assert len(channel.delivered) == 2


async def test_timeout(devices, audit):
    svc = service(devices, audit, [FakeChannel(lambda signed: None)])
    with pytest.raises(ApprovalTimeout):
        await svc.request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT)


async def test_no_channel_fails_closed(devices, audit):
    with pytest.raises(ApprovalUnavailable):
        await service(devices, audit).request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT)


def test_standing_grants_can_be_listed_and_ended_early(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc, max_ttl_s=3600)
    svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=600))
    (listed,) = svc.standing()
    assert listed["origin"] == ORIGIN and listed["account"] == "work" and 0 < listed["seconds_left"] <= 600
    assert "keys" not in listed  # a listing never carries key material
    assert svc.revoke_all() == 1
    assert svc.standing() == [] and svc.find_grant(ORIGIN, "work", Method.PASSWORD) is None


def test_removing_a_phone_ends_the_grants_it_gave(devices, audit, phone):
    svc = service(devices, audit)
    signed = build(svc, max_ttl_s=3600)
    svc.accept(signed, phone.decide(signed, scope=GrantScope.TIMED, ttl_s=600))
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is not None
    devices.remove(phone.device_id)
    assert svc.find_grant(ORIGIN, "work", Method.PASSWORD) is None and svc.standing() == []


def test_only_a_real_no_reaches_the_agent_as_denied():
    """An agent told "denied" stops and says the user refused. A phone that
    was out of reach, or no phone at all, is a different thing to tell them."""
    from agent_auth.approvals.service import (
        ApprovalDenied,
        ApprovalRejected,
        ApprovalTimeout,
        ApprovalUnavailable,
        outcome_of,
    )

    assert outcome_of(ApprovalDenied("no")) == "denied"
    assert outcome_of(ApprovalRejected("bad signature")) == "denied"
    assert outcome_of(ApprovalTimeout("nobody answered")) == "no_answer"
    assert outcome_of(ApprovalUnavailable("nobody is paired")) == "unavailable"


async def test_a_switch_of_account_is_logged_even_if_the_agent_leaves_during_the_clean_up(devices, audit, tmp_path):
    class Slow(FakeChannel):
        async def wait(self, request_id, timeout_s):
            await asyncio.sleep(60)

        async def cancel(self, request_id):
            await asyncio.sleep(60)

    channel = Slow(None)
    svc = service(devices, audit, [channel])
    asking = asyncio.create_task(svc.request(origin=ORIGIN, account="work", methods=[Method.PASSWORD], agent=AGENT))
    await asyncio.sleep(0.05)
    assert svc.switch(channel.delivered[0].request.id, "personal")
    await asyncio.sleep(0.05)
    asking.cancel()
    await asyncio.gather(asking, return_exceptions=True)
    assert "approval.switched" in (tmp_path / "audit.jsonl").read_text()

"""What every kind of request shares: who may answer it, and how a desk asks (approvals/asking.py).

The desk here is the smallest one there can be, so these tests also show what a new kind of request has to bring.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest
from pydantic import BaseModel

from agent_auth.approvals import signing
from agent_auth.approvals.asking import Desk, check_answer, request_hash
from agent_auth.approvals.channels.base import ChannelUnavailable, MalformedAnswer
from agent_auth.approvals.models import Verdict
from conftest import Phone

SITE = "https://site.example"


class Question(BaseModel):
    id: str = "q1"
    origin: str = SITE
    expires_at: int
    keys: list = []


class Reply(BaseModel):
    request_id: str
    request_hash: str
    device_id: str
    verdict: Verdict = Verdict.APPROVE


class Refused(Exception):
    pass


class Nobody(Exception):
    pass


class ToyDesk(Desk):
    log, unavailable, rejected = "toy", Nobody, Refused

    def __init__(self, **kw):
        super().__init__(**kw)
        self.out: list[str] = []

    def _out(self, request):
        self.out.append(request.id)

    def _over(self, request):
        self.out.remove(request.id)

    async def ask(self, question, budgets=()):
        def read(answer):
            check_answer(question, answer, self._devices, now=int(self._clock()), rejected=Refused, may_approve=self._may_approve)
            return answer.decision.verdict

        return await self._ask(SimpleNamespace(request=question), self._channels, list(budgets), 5, read)


class Channel:
    signed = True
    skips_answers = True

    def __init__(self, *answers, deliver=None, wait=None):
        self.answers, self.fail_deliver, self.fail_wait = answers, deliver, wait
        self.cancelled: list[str] = []

    async def deliver(self, signed):
        if self.fail_deliver:
            raise self.fail_deliver

    async def wait(self, request_id, timeout_s, admit):
        if self.fail_wait:
            raise self.fail_wait
        return next((a for a in self.answers if admit(a)), None)

    async def cancel(self, request_id):
        self.cancelled.append(request_id)


class Budget:
    def __init__(self):
        self.refunded, self.quiet = 0, []

    def refund(self):
        self.refunded += 1

    def unanswered(self, origin):
        self.quiet.append(origin)


def question(**kw) -> Question:
    return Question(**{"expires_at": int(time.time()) + 60, **kw})


def reply(phone: Phone, q: Question, **change):
    decision = Reply(**{"request_id": q.id, "request_hash": request_hash(q), "device_id": phone.device_id, **change})
    return SimpleNamespace(decision=decision, sig=signing.sign(phone.key, decision.model_dump(mode="json")))


@pytest.fixture
def desk(devices, audit):
    def make(*channels, **kw):
        return ToyDesk(broker_id="brk", key=signing.generate_private_key(), devices=devices, channels=list(channels), audit=audit, **kw)

    return make


@pytest.mark.parametrize("verdict", list(Verdict))
def test_an_answer_counts_only_from_a_known_approver_for_this_very_request_in_time(devices, phone, verdict):
    q = question()
    check = lambda answer, **kw: check_answer(q, answer, devices, **{"now": int(time.time()), "rejected": Refused, **kw})  # noqa: E731
    assert check(reply(phone, q, verdict=verdict)).device_id == phone.device_id

    with pytest.raises(Refused, match="unknown device"):
        check(reply(Phone("dev_stranger"), q, verdict=verdict))
    with pytest.raises(Refused, match="signature"):
        check(reply(Phone(phone.device_id), q, verdict=verdict))  # says it is the phone, signed by another key
    with pytest.raises(Refused, match="policy"):
        check(reply(phone, q, verdict=verdict), may_approve=lambda device, origin: origin != SITE)
    with pytest.raises(Refused, match="different request"):
        check(reply(phone, q, verdict=verdict, request_id="q2"))
    with pytest.raises(Refused, match="contents"):  # the same id, but other words were shown
        check(reply(phone, question(origin="https://other.example", expires_at=q.expires_at), verdict=verdict))
    with pytest.raises(Refused, match="expired"):
        check(reply(phone, q, verdict=verdict), now=q.expires_at)


async def test_the_first_answer_that_counts_is_read_and_the_request_taken_off_every_channel(desk, phone):
    q = question()
    silent, answered = Channel(), Channel(reply(Phone("dev_stranger"), q), reply(phone, q))
    d = desk(silent, answered)
    assert await d.ask(q) is Verdict.APPROVE
    assert silent.cancelled == answered.cancelled == [q.id] and d.out == []


async def test_nothing_that_goes_wrong_leaves_the_request_out(desk, phone):
    q = question()
    for channel, error in [
        (Channel(), Nobody),
        (Channel(deliver=ChannelUnavailable("no relay")), Nobody),
        (Channel(wait=MalformedAnswer("not a decision")), Refused),
        (Channel(wait=RuntimeError("a bug")), RuntimeError),
    ]:
        d = desk(channel)
        with pytest.raises(error):
            await d.ask(q)
        assert d.out == [] and channel.cancelled == [q.id]


async def test_a_prompt_is_given_back_only_if_no_phone_can_have_rung(desk):
    for may_have_rung, refunds in [(False, 1), (True, 0)]:
        own, shared = Budget(), Budget()
        d = desk(Channel(deliver=ChannelUnavailable("down", may_have_rung=may_have_rung)), budget=shared)
        with pytest.raises(Nobody):
            await d.ask(question(), [own, shared])
        assert own.refunded == shared.refunded == refunds and shared.quiet == []

    shared = Budget()
    with pytest.raises(Nobody, match="nobody answered"):
        await desk(Channel(), budget=shared).ask(question(), [shared])
    assert shared.quiet == [SITE] and shared.refunded == 0


async def test_an_asker_that_leaves_takes_its_request_with_it(desk):
    class Waits(Channel):
        async def wait(self, *a, **k):
            await asyncio.sleep(60)

    channel = Waits()
    d = desk(channel)
    asking = asyncio.create_task(d.ask(question()))
    await asyncio.sleep(0.05)
    assert d.out == ["q1"]
    asking.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asking
    assert d.out == [] and channel.cancelled == ["q1"]


def test_a_desk_for_the_persons_chrome_cannot_be_made_without_the_sites_policy(devices, audit):
    from agent_auth.approvals.fill import BrowserFills
    from agent_auth.approvals.handover import Handovers

    for kind in (BrowserFills, Handovers):
        with pytest.raises(TypeError, match="may_approve"):
            kind(broker_id="brk", key=signing.generate_private_key(), devices=devices, channels=[], audit=audit)


async def test_a_second_cancel_does_not_leave_the_request_on_the_phone(desk):
    """Closing Chrome cancels twice in a row: the page is gone, then the connection is. The second meets the taking down."""

    class Slow(Channel):
        async def wait(self, request_id, timeout_s, admit):
            await asyncio.sleep(60)

        async def cancel(self, request_id):
            taking_down.set()
            await asyncio.sleep(0.05)
            self.cancelled.append(request_id)

    taking_down = asyncio.Event()
    channels = Slow(), Slow()
    q = question()
    asked = asyncio.create_task(desk(*channels).ask(q))
    await asyncio.sleep(0.05)
    asked.cancel()
    await taking_down.wait()
    asked.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asked
    await asyncio.sleep(0.2)
    assert [c.cancelled for c in channels] == [[q.id], [q.id]]

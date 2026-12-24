"""An app that asks the relay to hold on until the list of waiting requests changes (services/relay, GET .../requests?wait=)."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest

relay_app = pytest.importorskip("agent_auth_relay.app")


class Box:
    def __init__(self, app):
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://relay")

    async def open(self):
        made = (await self.http.post("/v1/mailboxes")).json()
        self.at = f"/v1/mailboxes/{made['mailbox_id']}/requests"
        self.broker = {"Authorization": f"Bearer {made['broker_token']}"}
        self.device = {"Authorization": f"Bearer {made['device_token']}"}
        return self

    async def ask(self, name: str, lasts: float = 60):
        body = {"id": name, "expires_at": int(time.time() + lasts), "envelope": {"n": name}}
        assert (await self.http.post(self.at, json=body, headers=self.broker)).status_code == 202

    async def listed(self, **params) -> tuple[list[str], float]:
        began = time.monotonic()
        r = await self.http.get(self.at, params=params, headers=self.device)
        assert r.status_code == 200, r.text
        return [q["id"] for q in r.json()["requests"]], time.monotonic() - began

    async def while_waiting(self, does, **params):
        waiting = asyncio.create_task(self.listed(**params))
        await asyncio.sleep(0.1)
        assert not waiting.done()
        await does
        return await waiting


@pytest.fixture
async def box():
    b = await Box(relay_app.create_app(providers={})).open()
    yield b
    await b.http.aclose()


async def test_without_wait_the_answer_comes_at_once(box):
    assert (await box.listed())[0] == []
    await box.ask("a")
    names, took = await box.listed(seen="a")
    assert names == ["a"] and took < 1


async def test_a_new_request_ends_the_wait(box):
    names, took = await box.while_waiting(box.ask("a"), wait=20)
    assert names == ["a"] and took < 2
    names, took = await box.while_waiting(box.ask("b"), wait=20, seen="a")
    assert names == ["a", "b"] and took < 2


async def test_what_the_app_does_not_have_yet_is_not_waited_for(box):
    await box.ask("a")
    names, took = await box.listed(wait=20)
    assert names == ["a"] and took < 1


async def test_a_request_withdrawn_or_answered_ends_the_wait(box):
    await box.ask("a")
    await box.ask("b")
    names, took = await box.while_waiting(box.http.delete(f"{box.at}/a", headers=box.broker), wait=20, seen="a,b")
    assert names == ["b"] and took < 2
    answer = box.http.post(f"{box.at}/b/decision", json={"envelope": {}}, headers=box.device)
    names, took = await box.while_waiting(answer, wait=20, seen="b")
    assert names == [] and took < 2


async def test_an_answer_the_broker_passed_over_puts_the_request_back(box):
    await box.ask("a")
    await box.http.post(f"{box.at}/a/decision", json={"envelope": {}}, headers=box.device)
    names, took = await box.while_waiting(box.http.get(f"{box.at}/a/decision", params={"after": 1}, headers=box.broker), wait=20)
    assert names == ["a"] and took < 2


async def test_a_request_that_runs_out_ends_the_wait(box):
    await box.ask("a", lasts=2)
    names, took = await box.listed(wait=20, seen="a")
    assert names == [] and took < 5


async def test_nothing_new_is_answered_when_the_time_is_up(box):
    await box.ask("a")
    names, took = await box.listed(wait=1, seen="a")
    assert names == ["a"] and 0.9 < took < 3


async def test_only_an_app_may_wait_there(box):
    assert (await box.http.get(box.at, params={"wait": 5}, headers=box.broker)).status_code == 403

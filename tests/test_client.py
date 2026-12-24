"""The Python client (client.py): that every call is one the daemon takes, and how the ways it can fail are told."""

from __future__ import annotations

import inspect
import json
import subprocess
import sys

import httpx
import pytest

from agent_auth import client as c

SITE = "https://site.example/login"
CALLS = {
    "login": ("work", SITE),
    "sign_in": ("work", SITE),
    "complete_sign_in": ("work",),
    "browse": ("work",),
    "sessions": (),
    "revoke": ("work",),
    "sign_in_my_browser": (SITE,),
    "fill_in_my_browser": (SITE,),
    "accounts": (SITE,),
    "set_default_account": (SITE, "work"),
}
ANSWER = {"status": "signed_in", "detail": "done", "message": "said", "sessions": [], "accounts": [], "url": SITE, "text": "page"}


@pytest.fixture
def sent(monkeypatch):
    """What went to the daemon, whose answer is `sent.answer`: a response, or an exception to raise."""

    class Sent(list):
        answer = httpx.Response(200, json=ANSWER)

        def take(self, method, path, **kw):
            self.append((method, path, kw))
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    sent = Sent()

    async def later(self, method, path, **kw):
        return sent.take(method, path, **kw)

    monkeypatch.setattr(c, "auth_headers", dict)
    monkeypatch.setattr(c.DaemonClient, "request", lambda self, method, path, **kw: sent.take(method, path, **kw))
    monkeypatch.setattr(c.AsyncDaemonClient, "request", later)
    return sent


def test_every_call_is_listed_here():
    assert set(CALLS) == {name for name in vars(c._Calls) if not name.startswith("_")}


@pytest.mark.parametrize("name", CALLS)
async def test_a_call_is_one_the_daemon_takes_and_both_clients_make_the_same(sent, name):
    from starlette.routing import Match

    from agent_auth.daemon import app

    now = getattr(c.Client("robot"), name)(*CALLS[name])
    later = await getattr(c.AsyncClient("robot"), name)(*CALLS[name])
    assert now == later
    (method, path, kw), (method2, path2, kw2) = sent
    kw.pop("timeout")
    assert (method, path, kw) == (method2, path2, kw2)

    scope = {"type": "http", "method": method, "path": path, "headers": []}
    route = next(r for r in app.routes if r.matches(scope)[0] is Match.FULL)
    models = [p.annotation for p in inspect.signature(route.endpoint, eval_str=True).parameters.values() if hasattr(p.annotation, "model_validate")]
    if models:
        assert set(kw["json"]) <= set(models[0].model_fields), "the daemon would drop this without a word"
        models[0].model_validate(kw["json"])
    else:
        assert not kw.get("json")


async def test_what_is_waited_for_is_given_the_time_a_person_may_take(sent):
    from agent_auth.waiting import LONGEST_S

    for name, args in CALLS.items():
        getattr(c.Client(), name)(*args)
    waits = {name for name, (_, _, kw) in zip(CALLS, sent) if kw["timeout"] == LONGEST_S}
    assert waits == {"login", "sign_in_my_browser", "fill_in_my_browser"}


def test_a_session_name_cannot_lead_to_another_call(sent):
    c.Client().revoke("../accounts/default?x=")
    assert sent[0][1] == "/sessions/..%2Faccounts%2Fdefault%3Fx%3D"
    for dots in (".", ".."):
        with pytest.raises(c.Refused):
            c.Client().revoke(dots)
    assert len(sent) == 1


async def test_how_a_failure_is_told(sent):
    async def both(kind):
        with pytest.raises(kind) as now:
            c.Client().login("work", SITE)
        with pytest.raises(kind) as later:
            await c.AsyncClient().login("work", SITE)
        assert str(now.value) == str(later.value)
        return now.value

    sent.answer = httpx.Response(400, json={"detail": "url must be https"})
    assert str(await both(c.Refused)) == "url must be https"
    sent.answer = httpx.Response(500, text="Internal Server Error")
    assert str(await both(c.Refused)) == "Internal Server Error"
    sent.answer = httpx.ConnectError("no")
    assert not (await both(c.Unreachable)).may_be_waiting
    sent.answer = httpx.ReadTimeout("slow")
    assert (await both(c.Unreachable)).may_be_waiting


def test_an_outcome_reads_as_a_sentence():
    assert str(c.Outcome("denied", "the human said no")) == "denied: the human said no"
    assert str(c.Outcome("filled")) == "filled:"


def test_it_is_light_to_import():
    """An agent starts it each time, and it needs nothing of the broker."""
    code = "import sys, json, agent_auth.client; print(json.dumps(sorted(sys.modules)))"
    loaded = json.loads(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout)
    assert not {"fastapi", "playwright", "agent_auth.daemon", "agent_auth.approvals.models", "agent_auth.vault"} & set(loaded)

"""The agent names boxes and buttons on pages that agent-auth cannot read by itself, and the phone still decides."""

from __future__ import annotations

import pytest

pytest.importorskip("agent_auth_relay.app")

from test_extension_e2e import _SKIP, until  # noqa: E402
from test_extension_text_me import rig  # noqa: E402, F401

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


def show(rig, body):  # noqa: F811
    """The site's sign-in address, with a page of ours behind it."""
    rig.page.unroute_all()
    rig.page.route(f"{rig.site.origin}/named", lambda r: r.fulfill(content_type="text/html", body=body))
    rig.page.goto(f"{rig.site.origin}/named")


ODD = """<h1>Harbour office</h1><div><input id=a placeholder=Vessel><input id=b placeholder='Crew sign'><input id=p type=password placeholder='Watchword'>
<button onclick="document.title='wrong'">Sign in</button><button id=x onclick="if (b.value && p.value) document.body.innerHTML='<h1>Aboard</h1>'">Weigh anchor</button></div>"""


def test_a_sign_in_that_is_only_understood_with_the_agents_help(rig):  # noqa: F811
    show(rig, ODD)
    answer = rig.agent_asks(account="no-seed", fill="login", fields='{"username": "#b", "password": "#p", "button": "Weigh anchor"}')
    asked = rig.phone_answers().request
    assert asked.fields.differs and {p.what: p.label for p in asked.fields.parts} == {"username": "Crew sign", "password": "Watchword", "button": "Weigh anchor"}
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and rig.page.inner_text("body") == "Aboard", answer


@pytest.mark.parametrize("fields, words", [
    ('{"username": "#b", "password": "#a"}', "password: that is not a box for it"),
    ('{"password": "#nowhere"}', "password: nothing that can be seen"),
    ('{"password": "input"}', "password: more than one thing"),
    ('{"password": "#p", "button": "#p"}', "button: nothing"),
    ('{"button": "#x"}', "at least one of them"),
    ('{"password": "#p", "value": "x"}', "`fields` takes"),
    ("[1]", "`fields` takes"),
], ids=["wrong-box", "missing", "several", "no-button", "button-only", "unknown-key", "no-object"])
def test_wrong_names_are_told_to_the_agent_and_never_ring_the_phone(rig, fields, words):  # noqa: F811
    show(rig, ODD)
    answer = rig.agent_asks(account="no-seed", fill="login", fields=fields)
    until(lambda: answer, 40, "the agent's answer")
    assert words in answer["detail"] and "phone was not asked" in answer["detail"] and not rig.pending_ids(), answer
    assert rig.page.input_value("#p") == ""


def test_a_button_that_changes_while_the_phone_is_asked_is_not_pressed(rig):  # noqa: F811
    show(rig, ODD)
    answer = rig.agent_asks(account="no-seed", fill="login", fields='{"username": "#b", "password": "#p", "button": "#x"}')
    until(rig.pending_ids, 30, "the request")
    rig.page.evaluate("x.textContent = 'Give the ship away'")
    rig.phone_answers()
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "nothing_filled" and "not the same any more" in answer["detail"], answer
    assert rig.page.input_value("#p") == ""


def test_choices_that_only_the_agent_can_see(rig):  # noqa: F811
    show(rig, """<h1>Which boat is yours?</h1><div id=a>Gannet</div><div id=b>Puffin</div>
        <script>b.onclick = () => document.body.innerHTML = '<h1>Aboard</h1>'</script>""")
    answer = rig.agent_asks(account="no-seed", fill="step", fields='{"choices": ["#a", "#b"]}')
    asked = until(rig.pending, 30, "the question")[0].request
    assert [c.label for c in asked.ask.choices] == ["Gannet", "Puffin"] and "The agent, not agent-auth" in asked.ask.says
    rig.phone_answers(pick="c1")
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and rig.page.inner_text("body") == "Aboard", answer


def test_a_box_that_only_the_agent_can_name(rig):  # noqa: F811
    show(rig, """<h1>Night watch</h1><form onsubmit="document.body.innerHTML = '<h1>Aboard</h1>'; return false"><p>Speak, sailor</p><input id=w><button>Enter</button></form>""")
    answer = rig.agent_asks(account="no-seed", fill="step", fields='{"boxes": ["#w"], "button": "Enter"}')
    asked = until(rig.pending, 30, "the question")[0].request
    assert len(asked.ask.inputs) == 1 and not asked.ask.cut
    rig.phone_answers(answers={"i0": "salt and tar"})
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and "salt" not in str(answer) and rig.page.inner_text("body") == "Aboard", answer


def test_a_link_that_runs_a_script_is_pressed(rig):  # noqa: F811
    """As old ASP.NET pages have for a button. An extension's own press on one does nothing."""
    show(rig, """<h1>Caja</h1><form onsubmit="return false"><input id=u name=usr><input id=p type=password>
        <a id=go href="javascript:enter()">Entrar</a></form><script>function enter() { if (p.value) document.body.innerHTML = '<h1>Dentro</h1>'; }</script>""")
    answer = rig.agent_asks(account="no-seed", fill="login", fields='{"username": "#u", "password": "#p", "button": "#go"}')
    rig.phone_answers()
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and rig.page.inner_text("body") == "Dentro", answer


def test_a_name_first_page_uses_the_button_only_there(rig):  # noqa: F811
    show(rig, """<div id=app><h1>Sign in</h1><input id=u name=user><button class=go onclick="app.innerHTML = '<h1>Sign in</h1><input id=p type=password><button class=go onclick=&quot;did.textContent=1&quot;>Delete account</button><button onclick=&quot;app.innerHTML=p.value ? \\'Aboard\\' : \\'\\'&quot;>Sign in</button>'">Next</button></div><i id=did></i>""")
    answer = rig.agent_asks(account="no-seed", fill="login", fields='{"username": "#u", "button": ".go"}')
    rig.phone_answers()
    until(lambda: answer, 40, "the agent's answer")
    assert rig.page.inner_text("#did") == "" and rig.page.inner_text("#app") == "Aboard", answer


def test_a_right_answer_on_a_slow_page_is_not_asked_for_again(rig):  # noqa: F811
    show(rig, """<h1>Verify it's you</h1><form onsubmit="w.value = ''; setTimeout(() => document.body.innerHTML = '<h1>Aboard</h1>', 5000); return false"><label>First pet?<input id=w></label><button>Continue</button></form>""")
    answer = rig.agent_asks(account="no-seed", fill="step", fields='{"boxes": ["#w"], "button": "Continue"}')
    until(rig.pending, 30, "the question")
    rig.phone_answers(answers={"i0": "Rex"})
    until(lambda: answer, 40, "the agent's answer")
    assert answer["status"] == "filled" and not rig.pending_ids(), answer

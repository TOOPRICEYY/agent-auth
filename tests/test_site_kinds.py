"""Many kinds of sites, signed in to from agent-auth's page by somebody who touches only the phone.

Each is a page a site might show after the password. The phone here answers
whatever it is asked. Where a kind cannot be finished, the chat is told so, and
what the site wants, and never that it is signed in.
"""

from __future__ import annotations

import time

import pytest

from agent_auth.approvals.models import SignedFillRequest, SignedRequest
from failure_rig import FailureRig, titled
from test_extension_e2e import _SKIP

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]

SEND, CHECK = "/Authentication/SecondaryValidation/send", "/Authentication/SecondaryValidation/check"


def check(inside: str, words: str, heading: str = "Verify your identity") -> str:
    return titled("Portal", f'<h1>{heading}</h1><p>{words}</p><form method=post action="{CHECK}">{inside}</form><a href="/Authentication/Logout">Log out</a>')


def send(inside: str, words: str = "How should we send your code?", heading: str = "Verify your identity") -> str:
    return titled("Portal", f'<h1>{heading}</h1><p>{words}</p><form method=post action="{SEND}">{inside}</form>')


BOX = "<input name=code autocomplete=one-time-code><button>Verify</button>"
DIGITS = (
    "<div>" + "".join(f'<input class=d maxlength=1 size=1 inputmode=numeric aria-label="Digit {i}">' for i in range(1, 7)) + "</div><input type=hidden name=code>"
    "<script>const d=[...document.querySelectorAll('.d')];d.forEach((b,i)=>b.oninput=()=>{if(b.value&&d[i+1])d[i+1].focus();"
    "document.querySelector('[name=code]').value=d.map(x=>x.value).join('');if(d.every(x=>x.value))b.form.submit()})</script>"
)
# What the site shows after the password, and the account used ("plain" has no authenticator code stored).
FINISHED = {
    "a texted code, sent at once": (check(BOX, "We texted a code to (•••) •••-1234."), "work"),
    "an e-mailed code, sent at once": (check(BOX, "We sent a code by e-mail to g•••@mail.com."), "work"),
    "a code in six boxes": (check(DIGITS, "Enter the 6-digit code we texted you."), "work"),
    "a code from an app nothing is stored for": (check(BOX, "Enter the code from your authenticator app."), "plain"),
    "a code nobody explains": (check("<input id=otp name=code autocomplete=one-time-code><button>Go</button>", "", "One moment"), "plain"),
    "text or call": (send("<button name=way value=text>Text me at •••• 1234</button><button name=way value=call>Call me</button>"), "work"),
    "round buttons": (send("<label><input type=radio name=way value=text> Text message to •••• 1234</label><label><input type=radio name=way value=email> E-mail g•••@mail.com</label><button>Send code</button>"), "work"),
}
OK = "/Authentication/SecondaryValidation/ok"
# A page that waits for something done elsewhere looks now and then whether it was, as such pages do.
POLLS = "<script>setInterval(() => fetch('/approved').then((r) => r.text()).then((t) => { if (t === 'yes') location = '/home'; }), 500)</script>"


def go(inside: str, heading: str, words: str = "") -> str:
    return titled("Portal", f'<h1>{heading}</h1><p>{words}</p><form method=post action="{OK}">{inside}</form>')


# What the site shows, what its owner does on the phone (the answer typed, the choice picked, or DONE elsewhere), and what the site then got.
DONE = object()
MENU = "<nav><a href=#1>Visits</a> <a href=#2>Messages</a> <a href=#3>Results</a> <a href=#4>Billing</a> <a href=#5>Doctors</a> <a href=/Authentication/Logout>Log out</a></nav>"
ANSWERED = {
    "a security question": (check("<label>What was your first pet? <input name=answer></label><button>Continue</button>", "", "Security question"), {"i0": "Rex the dog"}, ("answer", "Rex the dog")),
    "a security question whose answer is hidden": (check("<label>What was your first pet? <input name=answer type=password></label><button>Continue</button>", "", "Security question"), {"i0": "Rex the dog"}, ("answer", "Rex the dog")),
    "two phone numbers": (send("<button name=way value=1>Text •••• 1234</button><button name=way value=2>Text •••• 9876</button>"), "9876", ("way", "2")),
    "only e-mail, once asked": (send("<button name=way value=email>Email a code to g•••@mail.com</button>"), "Email", ("way", "email")),
    "new terms": (go("<button name=terms value=yes>I agree</button><button name=terms value=no>Decline</button>", "We updated our terms", "Please accept our new terms to continue to your account."), "I agree", ("terms", "yes")),
    "a question about staying signed in": (go("<button name=stay value=yes>Yes</button><button name=stay value=no>No</button>", "Stay signed in?"), "No", ("stay", "no")),
    "in German": (send("<button name=way value=sms>SMS an •••• 1234</button>", "Wie möchten Sie den Code erhalten?", "Bestätigen Sie Ihre Identität"), "SMS", ("way", "sms")),
    "in Polish": (send("<button name=way value=sms>SMS na •••• 1234</button>", "Jak wysłać kod?", "Potwierdź tożsamość"), "SMS", ("way", "sms")),
    "beside the site's whole menu": (MENU + send("<button name=way value=1>Mobile ending 11</button><button name=way value=2>Mobile ending 22</button>", "Please choose how to receive your code before you can see your records.", "Hello Gabriel"), "22", ("way", "2")),
    "an e-mailed link": (titled("Portal", f"<h1>Check your email</h1><p>We sent a link to g•••@mail.com. Open it to go on.</p>{POLLS}"), DONE, None),
    "a number to match": (titled("Portal", f"<h1>Approve sign in request</h1><p>Open your Authenticator app and enter the number shown to sign in.</p><p style='font-size:40px'>42</p>{POLLS}"), DONE, None),
}
NOT_FINISHED = {
    "a security key": (titled("Portal", "<h1>Insert your security key</h1><p>Then touch it.</p>"), None),
    "a locked account": (titled("Portal", "<h1>Your account is locked</h1><p>Call us.</p>"), None),
    "a new password first": (titled("Portal", "<h1>Your password has expired</h1><form method=post action=/x>New password <input type=password name=a autocomplete=new-password> Again <input type=password name=b autocomplete=new-password><button>Save</button></form>"), "choose a new one"),
}


@pytest.fixture(scope="module")
def shared(tmp_path_factory):
    r = FailureRig.__new__(FailureRig)
    try:
        r.__init__(tmp_path_factory.mktemp("kinds"))
        yield r
    finally:
        r.close()


@pytest.fixture
def rig(shared):
    yield shared.fresh()
    shared.done()


def step(rig, asked: SignedFillRequest, does, seen: list) -> None:
    """The owner answers a step in the page's own words."""
    ask = asked.request.ask
    seen.append(ask)
    assert asked.request.own_browser and not asked.request.keys
    if ask.inputs:
        rig.text_me(asked, answers=does if isinstance(does, dict) else {ask.inputs[0].id: rig.site.code})
    elif does is DONE:
        rig.site.approve_all()  # in the site's own app, or by opening its link; the phone's screen is left alone
    else:
        rig.text_me(asked, pick=next(c.id for c in ask.choices if does is None or does in c.label))


def phone_only(rig, account: str, does=None, asks: list | None = None) -> str:
    """Press, then answer the phone until the page says how it ended."""
    page = rig.press(account=account)
    seen = {rig.phone_answers_session().request.id}
    until = time.time() + 100
    while time.time() < until:
        said = rig.said(page)
        if said and not said.startswith(("Asking for", "Waiting for")):
            return said
        for waiting in rig.relay.get(f"/v1/mailboxes/{rig.mailbox}/requests").json()["requests"]:
            request = waiting["envelope"]["request"]
            if request["id"] in seen:
                continue
            seen.add(request["id"])
            if request.get("kind") == "browser_fill":
                asked = SignedFillRequest.model_validate(waiting["envelope"])
                step(rig, asked, does, asks if asks is not None else []) if asked.request.ask else rig.text_me(asked)
            else:
                rig.enter(SignedRequest.model_validate(waiting["envelope"]), rig.site.code)
        time.sleep(0.2)
    raise AssertionError(f"never ended: {rig.said(page)}")


@pytest.mark.parametrize("name", FINISHED)
def test_finished_with_the_phone_alone(rig, name):
    rig.site.ways, account = FINISHED[name]
    said = phone_only(rig, account)
    assert ": signed in." in said, said
    assert rig.pending_ids() == []


@pytest.mark.parametrize("name", ANSWERED)
def test_a_step_in_the_pages_own_words_is_answered_on_the_phone(rig, name):
    rig.site.ways, does, got = ANSWERED[name]
    asks: list = []
    said = phone_only(rig, "plain", does, asks)
    print(name, "->", said, [a.model_dump() for a in asks])
    assert ": signed in." in said, said
    assert asks and "Rex" not in said and rig.pending_ids() == []
    if got:
        assert any(form.get(got[0]) == got[1] for _, form in rig.site.posts), rig.site.posts


@pytest.mark.parametrize("name", NOT_FINISHED)
def test_not_finished_and_said_so(rig, name):
    rig.site.ways, words = NOT_FINISHED[name]
    said = phone_only(rig, "work")
    print(name, "->", said)
    assert ": signed in." not in said and rig.pending_ids() == [], said
    assert (words or "") in said
    if words is None:
        assert any(w in said for w in ("not known whether this is signed in", "Not signed in", "could not sign in")), said

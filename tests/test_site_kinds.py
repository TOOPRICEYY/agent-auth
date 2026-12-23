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
NOT_FINISHED = {
    "a security question": (check("<label>What was your first pet? <input name=answer></label><button>Continue</button>", "", "Security question"), "security question"),
    "an e-mailed link": (titled("Portal", "<h1>Check your email</h1><p>We sent a link to g•••@mail.com. Open it to go on.</p>"), "link it sent by e-mail"),
    "a number to match": (titled("Portal", "<h1>Approve sign in request</h1><p>Open your Authenticator app and enter the number shown to sign in.</p><p style='font-size:40px'>42</p>"), "number that its page shows"),
    "a security key": (titled("Portal", "<h1>Insert your security key</h1><p>Then touch it.</p>"), None),
    "two phone numbers": (send("<button name=way value=1>Text •••• 1234</button><button name=way value=2>Text •••• 9876</button>"), "how to send"),
    "only e-mail, once asked": (send("<button name=way value=email>Email a code to g•••@mail.com</button>"), "how to send"),
    "a locked account": (titled("Portal", "<h1>Your account is locked</h1><p>Call us.</p>"), None),
    "a new password first": (titled("Portal", "<h1>Your password has expired</h1><form method=post action=/x>New password <input type=password name=a autocomplete=new-password> Again <input type=password name=b autocomplete=new-password><button>Save</button></form>"), "choose a new one"),
    "new terms": (titled("Portal", "<h1>We updated our terms</h1><button>I agree</button>"), None),
    "a question about staying signed in": (titled("Portal", "<h1>Stay signed in?</h1><button>Yes</button><button>No</button>"), None),
    "in German": (titled("Portal", "<h1>Bestätigen Sie Ihre Identität</h1><p>Wie möchten Sie den Code erhalten?</p><button>SMS an •••• 1234</button>"), None),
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


def phone_only(rig, account: str) -> str:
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
                rig.text_me(SignedFillRequest.model_validate(waiting["envelope"]))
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


@pytest.mark.parametrize("name", NOT_FINISHED)
def test_not_finished_and_said_so(rig, name):
    rig.site.ways, words = NOT_FINISHED[name]
    said = phone_only(rig, "work")
    print(name, "->", said)
    assert ": signed in." not in said and rig.pending_ids() == [], said
    assert (words or "") in said
    if words is None:
        assert any(w in said for w in ("not known whether this is signed in", "Not signed in", "could not sign in")), said

"""What the extension makes of the sign-in pages people actually meet.

Imitations, cut down to what decides the outcome, of the markup of well-known
sites and form libraries, and of ordinary pages that must be left alone. Each
runs onPage (chrome_extension/page.js) as an agent's fill does. They are from
knowledge of those pages, not copies of today's; the live site may differ.
"""

from __future__ import annotations

import pytest
from test_extension_page import CHROMIUM, SOURCE, browser  # noqa: F401 - the fixture

pytestmark = [pytest.mark.browser, pytest.mark.skipif(CHROMIUM is None, reason="no Chromium to run")]
ORIGIN = "https://login.example"
NAME = {"username": "g@x.io"}
LOGIN = {**NAME, "password": "pw-123"}
CODE = {"code": "482913"}


def btn(text: str, log: str = "", **attrs) -> str:
    more = " ".join(f'{k.replace("_", "-")}="{v}"' for k, v in attrs.items())
    return f"<button type=button {more} onclick=\"sent.push('{log or text}')\">{text}</button>"


# name: (html, what is asked to be filled, the one thing that must be sent, path, title). A form's post is recorded
# as "action field=value ..."; a scripted button as its log.
PAGES = {
    "google name": ('<h1>Sign in</h1><form method=post><input type=email name=identifier autocomplete="username webauthn" aria-label="Email or phone">'
                    '<input type=password name=hiddenPassword aria-hidden=true tabindex=-1></form>' + btn("Next") + btn("Create account"), NAME, "Next"),
    "google code": ('<h1>2-Step Verification</h1><form method=post><input type=tel name=totpPin aria-label="Enter code"></form>' + btn("Next") + btn("Try another way"), CODE, "Next"),
    "microsoft name": ('<form method=post action=/a><input type=email name=loginfmt autocomplete=username><input name=passwd type=password aria-hidden=true '
                       'style="position:fixed;width:0;height:0;opacity:0"><input type=submit value=Next></form>', NAME, "/a loginfmt=g@x.io passwd="),
    "microsoft password": ('<form method=post action=/a><div>g@x.io</div><input name=passwd type=password placeholder=Password><input type=submit value="Sign in"></form>', LOGIN, "/a passwd=pw-123"),
    "microsoft code": ('<form method=post action=/a><input type=tel name=otc placeholder=Code aria-label=Code autocomplete=off><input type=submit value=Verify></form>',
                       CODE, "/a otc=482913", "/common/login", "Sign in to your account"),
    "github": ('<form><input placeholder="Search or jump to" name=q></form><form action=/session method=post><input name=login autocomplete=username><input type=password name=password>'
               '<input type=submit name=commit value="Sign in"></form><button>Continue with Google</button>', LOGIN, "/session login=g@x.io password=pw-123 commit=Sign in"),
    "amazon name": ('<form method=post action=/a><h1>Sign in or create account</h1><input type=email name=email autocomplete="username webauthn"><input type=submit aria-labelledby=l><span id=l>Continue</span></form>',
                    NAME, "/a email=g@x.io"),
    "amazon code": ('<form method=post action=/a><h1>Two-Step Verification</h1><input type=tel name=otpCode autocomplete=off><input type=submit value="Sign in"></form>', CODE, "/a otpCode=482913"),
    "okta": ('<form method=post action=/a><input name=identifier autocomplete=username><input name=credentials.passcode type=password autocomplete=current-password>'
             '<span role=button aria-label="Show password">o</span><input type=submit value="Sign in"></form>', LOGIN, "/a identifier=g@x.io credentials.passcode=pw-123"),
    "auth0 name": ('<h1>Welcome</h1><p>Log in to Acme to continue</p><form method=post action=/a><input name=username autocomplete="username email"><button name=action value=default>Continue</button></form>'
                   '<form action=/g><button>Continue with Google</button></form>', NAME, "/a username=g@x.io action=default"),
    "azure b2c": ('<form id=f method=post action=/a><input type=email name="Email Address"><input type=password name=Password><button type=button aria-label="Show Password">Show</button></form>'
                  '<button type=submit form=f>Sign In</button>' + btn("Create Account"), LOGIN, "/a Email Address=g@x.io Password=pw-123"),
    "woocommerce": ('<form method=post action=/in><h2>Login</h2><input name=username><input type=password name=password><button>Log in</button></form>'
                    '<form method=post action=/new><h2>Register</h2><input type=email name=email><input type=password name=password autocomplete=new-password><button>Register</button></form>',
                    LOGIN, "/in username=g@x.io password=pw-123"),
    "dialog with its button outside the form": ('<h2>Login</h2><form><input name=email><input name=password type=password></form><div>' + btn("Login") + "</div>", LOGIN, "Login"),
    "no form, an unlabelled eye": ('<h1>Log in</h1><div><input placeholder=Email></div><div><input type=password><button onclick="sent.push(\'eye\')"><svg width=9 height=9></svg></button></div>'
                                   + btn("Log in"), LOGIN, "Log in"),
    "no form, a link for a button": ('<div><input placeholder=Username><input type=password><a href="#" onclick="sent.push(\'link\')">Log in</a></div>', LOGIN, "link"),
    "name already given and locked": ('<form method=post action=/a><input name=u value="g@x.io" readonly><input type=password name=p><button>Log in</button></form>', LOGIN, "/a u=g@x.io p=pw-123"),
    "the next step's password folded away": ('<h1>Sign in</h1><form method=post action=/a><input name=email autocomplete=username><div style="height:0;overflow:hidden"><input type=password name=password></div>'
                                             '<button>Continue</button></form>', LOGIN, "/a email=g@x.io password="),
    "zoom": ('<form method=post action=/a><input type=text name=account id=email autocomplete=off placeholder="Enter email, Zoom Mail or phone number"><input type=password name=password id=password>'
             '<button>Sign In</button></form>', LOGIN, "/a account=g@x.io password=pw-123"),
    "zoom name": ('<h1>Sign in</h1><form method=post action=/a><input type=text name=account id=email autocomplete=off placeholder="Enter email, Zoom Mail or phone number">'
                  '<button>Next</button></form>', NAME, "/a account=g@x.io"),
    "a newsletter under it": ('<h1>Sign in to Acme</h1><form method=post action=/a><input name=login><button>Continue</button></form><form method=post action=/s><input type=email name=mail '
                              'placeholder="Your email"><button>Sign up</button></form>', NAME, "/a login=g@x.io"),
}

# Pages where an agent's request must change nothing and send nothing, whatever it asks for.
LEAVE = {
    "newsletter": "<h1>Fresh bread</h1><form method=post action=/s><label>Email address<input type=email name=EMAIL></label><input type=submit value=Submit></form>",
    "register": "<h1>Create your account</h1><form method=post action=/register><input type=email name=email><input type=password name=password autocomplete=new-password><button>Create account</button></form>",
    "profile": "<h1>Edit profile</h1><form method=post action=/p><input name=username autocomplete=username><button>Save changes</button></form>",
    "security settings": "<h1>Login &amp; security</h1><form method=post action=/n><label>Display name<input name=dn></label><button>Save</button></form>",
    "cart": '<h1>Your cart</h1><form method=post action=/d><input name=discount placeholder="Discount code"><button>Apply</button></form>',
    "chat": '<h1>#general</h1><form method=post action=/m><input name=body placeholder="Write a message"><button>Post</button></form>',
}


def run(browser, html, what, path="/signin", title="t", wait_ms=1000):  # noqa: F811
    page = browser.new_page()
    page.route("**/*", lambda r: r.fulfill(body=f"<!doctype html><title>{title}</title><script>window.sent = []</script>{html}", content_type="text/html"))
    page.goto(ORIGIN + path)
    page.evaluate(
        """() => addEventListener("submit", (e) => { if (e.defaultPrevented || e.target.getAttribute("method") === "get") return; e.preventDefault();
             const data = [...new FormData(e.target, e.submitter)].map(([k, v]) => `${k}=${v}`);
             sent.push([new URL(e.target.getAttribute("action"), location).pathname, ...data].join(" ")); })"""
    )
    call = lambda step, arg: page.evaluate(f"(what) => {{ {SOURCE}; return onPage('{ORIGIN}', '{step}', what, {{ submit: true }}); }}", arg)  # noqa: E731
    look = call("look", {})
    answer = call("fill", what)
    page.wait_for_timeout(wait_ms)
    sent, after = page.evaluate("window.sent"), call("look", {})
    values = page.evaluate("[...document.querySelectorAll('input:not([type=submit])')].map((el) => el.value).filter(Boolean)")
    page.close()
    return look, answer, sent, after, values


@pytest.mark.parametrize("name", PAGES)
def test_the_right_fields_are_filled_and_sent_once(browser, name):  # noqa: F811
    html, what, expected, *where = PAGES[name]
    look, answer, sent, _, _ = run(browser, html, what, *where)
    assert sent == [expected], (look, answer)
    if "code" in what:
        assert look["code"] and not look["signIn"]  # not mistaken for being asked to sign in again
    else:
        assert look["signIn"] and not look["code"]


@pytest.mark.parametrize("name", LEAVE)
def test_an_ordinary_page_is_left_alone(browser, name):  # noqa: F811
    for what in (LOGIN, CODE):
        look, answer, sent, _, values = run(browser, LEAVE[name], what, "/", wait_ms=500)
        assert not answer["filled"] and sent == [] and values == [], (look, answer)
        assert not look["code"] and not look["password"] and not look["signIn"]


def test_what_the_page_stops_is_not_said_to_be_sent_and_does_not_stay(browser):  # noqa: F811
    form = '<form method={m} action=/a><input name=u><input name=p type=password>{more}<button {off}>Log in</button></form>'
    for html, why in (
        (form.format(m="post", more="<input type=checkbox required>", off=""), "incomplete"),
        (form.format(m="post", more="", off="disabled"), "asleep"),
        # Would have gone into the address, where history and logs keep it.
        (form.format(m="get", more="", off=""), "address"),
    ):
        _, _, sent, after, values = run(browser, html, LOGIN, wait_ms=1900)
        assert after["sent"]["how"] == "blocked" and after["sent"]["why"] == why and "pw-123" not in values
        assert sent == []

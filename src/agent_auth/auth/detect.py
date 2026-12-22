"""Work out which challenge a page is showing.

HEURISTIC, and the weakest part of the design by nature: there is no standard
way for a page to say "I want a TOTP code". We read the signals browsers and
password managers read (input types and `autocomplete` tokens from the HTML
spec) and fall back to wording. Anything ambiguous is UNKNOWN, which routes to
the human. A wrong guess here is a usability bug, not a security one: origin
pinning and approval are enforced elsewhere and do not depend on detection.

Expect to add per-site overrides (a small recipe file per origin) once real
sites are tested.
"""

from __future__ import annotations

import re
from typing import Any

from agent_auth.auth import settle
from agent_auth.auth.base import Challenge

PASSWORD = 'input[type="password"]:visible'
USERNAME = (
    'input[autocomplete~="username"]:visible, input[type="email"]:visible, '
    'input[name="username" i]:visible, input[name="login" i]:visible, input[name="email" i]:visible'
)
ONE_TIME_CODE = (
    'input[autocomplete~="one-time-code"]:visible, input[name*="otp" i]:visible, '
    'input[name*="totp" i]:visible, input[name*="verification" i]:visible, input[inputmode="numeric"]:visible'
)
CAPTCHA_FRAMES = 'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"]'

_SENT_CODE = re.compile(r"(text message|sms|we (sent|emailed|texted)|sent (you )?a code|check your (email|inbox))", re.I)
_AUTH_APP = re.compile(r"(authenticator|authentication app|two-factor app|totp)", re.I)
_PUSH = re.compile(r"(approve (the|this) (request|notification|sign[- ]in)|check your (phone|device)|duo push|tap yes on)", re.I)
_PASSKEY = re.compile(r"(passkey|security key|touch id|windows hello|face id)", re.I)
_LOGIN_URL = re.compile(r"/(log[-_]?in|sign[-_]?in|signin|auth|sso|session)(/|$|\?)", re.I)


async def _visible(page: Any, selector: str) -> bool:
    try:
        return await page.locator(selector).count() > 0
    except Exception:
        return False


async def detect(page: Any) -> Challenge:
    if await _visible(page, CAPTCHA_FRAMES):
        return Challenge.CAPTCHA
    if await _visible(page, PASSWORD):
        return Challenge.PASSWORD

    try:
        text = (await page.inner_text("body"))[:6000]
    except Exception:
        text = ""

    if await _visible(page, ONE_TIME_CODE):
        if _SENT_CODE.search(text):
            return Challenge.OTP
        if _AUTH_APP.search(text):
            return Challenge.TOTP
        return Challenge.UNKNOWN  # a code box, but we cannot tell which kind
    if _PUSH.search(text):
        return Challenge.PUSH_2FA
    if await _visible(page, USERNAME):
        # Identifier-first flows (Google, Microsoft): a username box, password next.
        return Challenge.PASSWORD
    if _PASSKEY.search(text) and _LOGIN_URL.search(page.url):
        return Challenge.PASSKEY
    if _LOGIN_URL.search(page.url):
        return Challenge.UNKNOWN
    return Challenge.NONE


# How long a page gets to finish drawing itself before "nothing here asks for a
# login" is believed, and how many identical looks in a row count as finished.
SETTLE_MS = 6000
STILL_LOADING_MS = 15000  # the same, for a page that is still waiting for its server
LOOK_MS = 300
QUIET_LOOKS = 3

_SNAPSHOT = """() => [
  location.href,
  document.body ? document.body.innerText.trim().length : 0,
  document.querySelectorAll('input, button, iframe, a').length,
]"""


async def _snapshot(page: Any) -> tuple | None:
    try:
        return tuple(await page.evaluate(_SNAPSHOT))
    except Exception:  # mid-navigation: there is no page to look at yet
        return None


async def detect_settled(page: Any) -> Challenge:
    """`detect`, but "no challenge" has to be earned.

    Every other answer rests on something seen on the page. NONE rests on
    seeing nothing, and a page that draws itself with JavaScript shows nothing
    for its first moments. Found live on webauthn.io: a look taken right after
    the HTML arrived reported "already signed in" on a logged-out page. UNKNOWN
    can rest on as little: a sign-in address with a spinner on it. So either
    is returned only once the page has stopped changing and is not blank. A
    page that never settles, or stays blank, is UNKNOWN, which goes to the
    human instead of telling the agent it is signed in. A page still waiting
    for its server has not settled, however still it looks: a spinner is not
    an answer.
    """
    waiting = settle.watch(page)
    await settle.quiet(page)
    last: tuple | None = None
    quiet = 0
    waited = 0
    while True:
        settle.check_open(page)
        challenge = await detect(page)
        if challenge not in (Challenge.NONE, Challenge.UNKNOWN):
            return challenge
        shot = await _snapshot(page)
        blank = shot is None or (shot[1] == 0 and shot[2] == 0)
        quiet = 0 if blank or waiting.busy() else quiet + 1 if shot == last else 1
        last = shot
        if quiet >= QUIET_LOOKS:
            return challenge
        if waited >= (max(SETTLE_MS, STILL_LOADING_MS) if waiting.busy() else SETTLE_MS):
            return Challenge.UNKNOWN
        await page.wait_for_timeout(LOOK_MS)
        waited += LOOK_MS

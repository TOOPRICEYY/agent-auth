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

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
from functools import cache
from importlib.resources import files
from typing import Any

from agent_auth.auth import settle
from agent_auth.auth.base import Challenge

PASSWORD = 'input[type="password"]:not([data-agent-auth-digit]):visible'
USERNAME = (
    'input[autocomplete~="username"]:visible, input[type="email"]:visible, '
    'input[name="username" i]:visible, input[name="login" i]:visible, input[name="email" i]:visible, '
    + ", ".join(
        f'input[{attr}="{word}" i]:visible'
        for word in ("user-name", "user_name", "userid", "user-id", "user_id", "loginid", "login-id", "login_id", "username")
        for attr in ("name", "id")
    )
    + ', input[id="email" i]:visible, input[name="account" i]:visible'  # zoom.us has both, and nothing else to go by
    + ', input[placeholder*="username" i]:visible, input[aria-label*="username" i]:visible'
)
ONE_TIME_CODE = (
    '[data-agent-auth-digit]:visible, '
    'input[autocomplete~="one-time-code"]:visible, input[name*="otp" i]:visible, '
    'input[name*="totp" i]:visible, input[name*="verification" i]:visible, input[inputmode="numeric"]:visible, '
    'input[name*="2fa" i]:visible, input[name*="mfa" i]:visible, input[id*="otp" i]:visible, '
    'input[aria-label*="security code" i]:visible, input[aria-label*="verification code" i]:visible, '
    'input[aria-label*="authentication code" i]:visible, input[placeholder*="verification code" i]:visible, '
    'input[placeholder*="6-digit" i]:visible, input[placeholder*="authentication code" i]:visible'
)
# Marks a row of boxes that take one digit of a code each, and says how many there are. Many such rows say
# nothing about what they are for. Boxes that do not say they take one character count when they are small, all
# of one size and on one line. The first may be longer, so that a whole code can be pasted into it, and the later
# ones may be switched off until it is their turn. (chrome_extension/page.js has the same for the person's Chrome.)
MARK_DIGITS = r"""() => {
  const below = (root, out = []) => { for (const el of root.children ?? []) { out.push(el); if (el.shadowRoot) below(el.shadowRoot, out); below(el, out); } return out; };
  const all = below(document);
  const boxes = all.filter((el) => { if (!el.matches("input") || el.readOnly || el.getAttribute("aria-hidden") === "true") return false;
    const b = el.getBoundingClientRect(), s = getComputedStyle(el);
    return ["text", "tel", "number", "password", "email"].includes(el.type) && b.width > 0 && b.height > 0 && b.right + scrollX > 0 && b.bottom + scrollY > 0 && s.visibility !== "hidden"; });
  const small = (el) => el.maxLength < 0 && el.getBoundingClientRect().width <= 110;
  const alike = (a, b) => { const p = a.getBoundingClientRect(), q = b.getBoundingClientRect(); return Math.abs(p.width - q.width) <= 2 && Math.abs(p.top - q.top) <= 2; };
  const next = (a, b) => b && (b.maxLength === 1 || (small(b) && alike(a, b)));
  let row = [];
  for (let i = 0; i < boxes.length && !row.length; i += 1) {
    if (boxes[i].disabled || !(boxes[i].maxLength === 1 || small(boxes[i]) || /one-time-code/.test(boxes[i].autocomplete))) continue;
    let n = 1;
    while (next(boxes[i + n - 1], boxes[i + n])) n += 1;
    if (n >= 4 && n <= 10) row = boxes.slice(i, i + n);
  }
  all.forEach((el) => el.removeAttribute("data-agent-auth-digit"));
  row.forEach((el) => el.setAttribute("data-agent-auth-digit", ""));
  return row.length;
}"""
# Run on a password box: marks the name box that goes with it and says whether there is one. Position
# decides more than names do: many sites call it something no list has. The page may hold other boxes that
# look just like one (a newsletter's e-mail box), so only the password's own form counts, or, with no
# form, the smallest part of the page around it that has a text box before it.
NAME_FOR = r"""(password) => {
  const below = (root, out = []) => { for (const el of root.children ?? []) { out.push(el); if (el.shadowRoot) below(el.shadowRoot, out); below(el, out); } return out; };
  const hint = (el) => [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label"), ...[...(el.labels ?? [])].map((l) => l.textContent)].join(" ").toLowerCase();
  const OTHER = /search|query|newsletter|subscri|coupon|promo|gift|referral|invite|postal|post.?code|\bzip\b|country|area.?code/;
  const usable = (el) => { const b = el.getBoundingClientRect(), s = getComputedStyle(el);
    return el.matches("input") && ["text", "email", "tel", ""].includes((el.getAttribute("type") ?? "").toLowerCase()) && !el.disabled && !el.readOnly
      && b.width > 0 && b.height > 0 && b.right + scrollX > 0 && b.bottom + scrollY > 0 && s.visibility !== "hidden" && !OTHER.test(hint(el)); };
  const pick = (all) => { const boxes = all.filter(usable), before = boxes.filter((el) => all.indexOf(el) < all.indexOf(password));
    return boxes.find((el) => /\b(username|email)\b/.test(el.autocomplete)) ?? before.findLast((el) => /user|email|login|account|ident/.test(hint(el))) ?? before.at(-1) ?? null; };
  let name = null;
  if (password.form) {
    // Its own boxes, also those outside it that name it (form="login"), in the order of the page.
    const own = new Set([...below(password.form), ...password.form.elements]);
    name = pick(below(password.getRootNode()).filter((el) => own.has(el)));
  }
  else for (let n = password.parentElement ?? password.getRootNode().host; n && !name; n = n.parentElement ?? n.getRootNode()?.host)
    name = pick([...(n.shadowRoot ? below(n.shadowRoot) : []), ...below(n)]);
  below(document).forEach((el) => el.removeAttribute("data-agent-auth-name"));
  name?.setAttribute("data-agent-auth-name", "");
  return Boolean(name);
}"""
# Something for a person to do: a box to tick or a puzzle, in sight. Many sites load the same frames only
# to watch (reCAPTCHA's badge in the corner says size=invisible) and let an ordinary sign-in through. Should
# one of those then ask after all, its puzzle comes into sight and the next look finds it.
CAPTCHA_ASKS = """() => [...document.querySelectorAll(
  'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"]')].some((el) => {
  const b = el.getBoundingClientRect();
  return !/[?&#]size=invisible(&|$)/.test(el.src) && b.width >= 100 && b.height >= 50
    && b.right + scrollX > 0 && b.bottom + scrollY > 0
    && el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
})"""

_SENT_CODE = re.compile(r"(text message|sms|we (sent|emailed|texted)|sent (you )?a code|check your (email|inbox))", re.I)
_AUTH_APP = re.compile(r"(authenticator|authentication (app|code)|two-factor (app|code)|2fa code|totp)", re.I)
_PUSH = re.compile(r"(approve (the |this |your |a )?(request|notification|sign[- ]?in|log[- ]?in)\b|check your (phone|device)|duo push|tap yes on|(enter|pick|tap|choose) the number (shown|below|you see))", re.I)
_PASSKEY = re.compile(r"(passkey|security key|touch id|windows hello|face id)", re.I)
_LOGIN_URL = re.compile(r"/(log[-_]?in|sign[-_]?in|signin|auth|sso|session)(/|$|\?)", re.I)


_OFFERS = """() => [...document.querySelectorAll("a, button, [role=button], [role=link]")]
  .map((el) => (el.innerText || "").trim()).filter((t) => t.length > 3)"""


@cache
def _standing() -> str:
    """The extension's own check for a second step, so that both browsers judge a page alike."""
    source = files("agent_auth").joinpath("chrome_extension/standing.js").read_text(encoding="utf-8")
    return "(" + source[source.index("export function standing"):].removeprefix("export ").strip() + ")"


async def _visible(page: Any, selector: str) -> bool:
    try:
        return await page.locator(selector).count() > 0
    except Exception:
        return False


# The addresses a page has called and had an answer from. background.js counts the same way in the tab (callsAnswered).
# A page keeps a list of 250 things it has loaded, and what comes after that is not on it.
CALLS_ANSWERED = """() => {
  const all = performance.getEntriesByType("resource");
  if (all.length >= 250 || document.readyState !== "complete") return null;  // still loading: it may make its calls after that
  return new Set(all.filter((e) => ["fetch", "xmlhttprequest"].includes(e.initiatorType)).map((e) => e.name.split("?")[0])).size;
}"""


async def calls_answered(page: Any) -> int | None:
    """How many, or None where that number would not show that the same page has heard all it is going to hear."""
    if settle.watch(page).told_later:
        return None
    try:
        return int(await page.evaluate(CALLS_ANSWERED))
    except Exception:  # between two pages, closed, still loading, or too many to count
        return None


async def looks_signed_in(page: Any) -> bool:
    """Whether a page that has settled says so itself, by the extension's own rule (chrome_extension/standing.js)."""
    try:
        return bool((await page.evaluate(_standing()))["signedIn"]) and not settle.watch(page).busy()
    except Exception:  # between two pages, or closed
        return False


async def asks_for_a_code(page: Any) -> bool:
    try:
        await page.evaluate(MARK_DIGITS)
    except Exception:  # mid-navigation
        return False
    return await _visible(page, ONE_TIME_CODE)


async def detect(page: Any, entered: bool = False) -> Challenge:
    """`entered`: this login has just put something in, so a question about a second step is about it."""
    try:
        if await page.evaluate(CAPTCHA_ASKS):
            return Challenge.CAPTCHA
    except Exception:  # mid-navigation
        pass
    try:
        await page.evaluate(MARK_DIGITS)
    except Exception:  # mid-navigation
        pass
    if await _visible(page, PASSWORD):
        return Challenge.PASSWORD

    try:
        text = (await page.inner_text("body"))[:6000]
    except Exception:
        text = ""

    if await _visible(page, ONE_TIME_CODE):
        # What the page says, without what it offers: a page asking for an
        # authenticator code often has a link "Send me an SMS instead".
        try:
            for offer in await page.evaluate(_OFFERS):
                text = text.replace(offer, " ")
        except Exception:
            pass
        if _SENT_CODE.search(text):
            return Challenge.OTP
        if _AUTH_APP.search(text):
            return Challenge.TOTP
        return Challenge.UNKNOWN  # a code box, but we cannot tell which kind
    try:
        at = await page.evaluate(_standing())
        # Otherwise, where one can sign out, it is somebody's security settings or a mail about a code.
        if at["second"] and (entered or not at["leaves"]):
            return Challenge.SECOND_STEP
    except Exception:  # mid-navigation
        pass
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
ENTERED_LOOK_MS = 150  # after something was sent: what the page fetches in answer is watched, so less is left to the clock
QUIET_LOOKS = 3
ENTERED_QUIET_LOOKS = 5  # shorter ones, but as long in all: a page can put a question up most of a second after its last call
A_WORD = 30  # characters: a page of "Loading…" and nothing to press is not drawn yet

_SNAPSHOT = """() => [
  location.href,
  document.body ? document.body.innerText.trim().length : 0,
  document.querySelectorAll('input, button, iframe, a').length,
  /(…|\\.\\.\\.)\\s*$|\\b(load|loading|wait|moment|laden|charg\\w*|cargando)\\b/i.test((document.body?.innerText ?? '').trim().slice(0, 60)),
]"""


async def _snapshot(page: Any) -> tuple | None:
    try:
        return tuple(await page.evaluate(_SNAPSHOT))
    except Exception:  # mid-navigation: there is no page to look at yet
        return None


async def detect_settled(page: Any, entered: bool = False) -> Challenge:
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
        challenge = await detect(page, entered)
        if challenge not in (Challenge.NONE, Challenge.UNKNOWN):
            return challenge
        shot = await _snapshot(page)
        blank = shot is None or (shot[2] == 0 and (shot[1] == 0 or (shot[1] <= A_WORD and shot[3])))
        quiet = 0 if blank or waiting.busy() else quiet + 1 if shot == last else 1
        last = shot
        if quiet >= (ENTERED_QUIET_LOOKS if entered else QUIET_LOOKS):
            return challenge
        if waited >= (max(SETTLE_MS, STILL_LOADING_MS) if waiting.busy() or (blank and waiting.asking()) else SETTLE_MS):
            return Challenge.UNKNOWN
        look_ms = ENTERED_LOOK_MS if entered else LOOK_MS
        await page.wait_for_timeout(look_ms)
        waited += look_ms

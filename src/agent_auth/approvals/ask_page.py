"""Asking for a sign-in from a page, for an agent that has only a browser.

Claude's Chrome extension can open pages and click. It cannot call agent-auth's
MCP tools, and it cannot press another extension's buttons: Chrome keeps
extensions out of each other's pages. So agent-auth has one page of its own, at
PATH on the daemon's loopback address, and the companion extension draws
the buttons on it (chrome_extension/ask.js).

The page itself has no power, which is what keeps this small:

  * What the daemon serves is the same few words for everyone. It names no
    site and no account, runs no script and cannot be framed. Fetching it, or
    following a link to it, starts nothing.
  * A press goes from the extension's own script, over the native host, to
    /browser/page/ask, which takes the extension's token. A web page cannot make
    that call, and neither can the agent's token.
  * The request is for the Chrome the button was pressed in: that Chrome's
    extension is what makes it.
  * Nothing here can put a password, a code or an answer into an open tab,
    because an agent that drives the browser could read it there and no guard
    is watching. Signing in, and what the site asks its owner on the way,
    happens in agent-auth's own browser or a private window. In a tab as it is,
    the owner can only choose among what the page offers, or say go on
    (Wish.in_open_tab, checked by the daemon at each step).
  * What an agent types here are names of boxes and buttons, never values, and
    they are checked as those of its tool are (approvals/fill.py, agents_fields).

Who pressed is not known: an agent, or a person at that Chrome. The phone is
told where the request came from (`asked_on`) and says no more than that.
"""

from __future__ import annotations

import re

PATH = "/agent-auth/sign-in"
ASKED_ON = "page"

# On top of the limit everything shares (policy/budget.py), so that a page an
# agent was talked into opening cannot spend all of it.
MAX_SHORT, MAX_LONG = 3, 12
DENY_QUIET_S = 600

HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>agent-auth: sign in</title></head>
<body>
<h1>agent-auth</h1>
<p>The agent-auth extension draws this page. If you can read this, it is not installed in this browser, or an older
version of it is: update agent-auth and reload the extension on chrome://extensions.</p>
</body>
</html>
"""

HEADERS = {
    # No script, no style, no request of any kind: the extension's own are not subject to this.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


_SAID_HERE = (
    ("Check the stored login (`agent-auth vault add` replaces it) or sign in by hand", "The user should check the login that is stored for this site"),
    ("or leave `fields` out", "or leave those boxes empty"),
    ("with fill=step", "with “Pass on what the site asks now”"),
    ("name it in `fields` as `boxes` or `choices`", "name its choices on this page"),
    ("What you named in `fields` could not be used: each entry of `boxes` and `choices`", "The choices you named could not be used: each"),
    ("A sign-in form is asked for with fill=login.", "For a sign-in form, use “Sign in”."),
    ("`fields`", "what was named"),
)


def for_the_page(detail: str) -> str:
    """How it ended, without advice to use tools that whoever reads the page does not have."""
    sentences = re.split(r"(?<=[.!?])\s+", detail.strip())
    kept = [s for s in sentences if "fill_in_my_browser" not in s and "sign_in_my_browser" not in s]
    for tool, here in _SAID_HERE:
        kept = [s.replace(tool, here) for s in kept]
    return re.sub(r" ?\(In “[^”]*”\.\)$", "", " ".join(kept))  # which Chrome: the one the page is in

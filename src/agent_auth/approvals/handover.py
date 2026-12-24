"""Signing the person's own Chrome in by handing it a session, not a password.

The agent-triggered fill (agent_fill.py) puts the password into a page the
agent can read. This does not. For one approval on the phone:

    phone   : releases the item keys to the broker (sealed to the request's
              reply key), exactly as for a login in the broker's own browser,
              and vouches for the extension: it approves only a browser key it
              has pinned with its camera, and MACs its answer under the secret
              it shares with that extension.
    broker  : signs in inside a throwaway profile of its own browser, takes
              the cookies that browser would send to the approved origin, and
              seals them to the extension's key *from* the one-time sender key
              named in the request the phone approved.
    extension: checks the phone's MAC, checks the box came from that sender
              key, sets the cookies in Chrome and reloads the tab.

What the agent ends up with is what it would have after any login it is
allowed to perform: a signed-in session. What it never has is the secret.

Why the sender key. A sealed box is anonymous, so without it anything on the
computer that can talk to the extension's native host could wait for a real
approval and substitute a session of its own choosing, signing your Chrome in
to *its* account on that site (and collecting whatever you then typed there).
The sender key is inside the request, the request's hash is inside the
decision, and the decision is under the phone's MAC, so the extension can tell
the session was made by the broker process that made the approved request.

What this trusts that a fill does not: the broker. It sees the session, as it
does for every login in its own browser. It still cannot read the vault
without the phone.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.asking import check_answer, open_keys
from agent_auth.approvals.canonical import canonical_bytes
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.fill import ChromeDesk, FillDenied, FillRejected, plain
from agent_auth.approvals.models import (
    FillBrowser,
    Grant,
    GrantScope,
    Method,
    SessionDecision,
    SessionRequest,
    SignedSessionDecision,
    SignedSessionRequest,
    Verdict,
    WrappedKey,
)
from agent_auth.policy.budget import ANSWER_WITHIN_S, PromptBudget

# What the broker may use to sign in on the way to a hand-over. A code relayed
# from the phone is left out: it would be a second question on the same screen.
SESSION_METHODS = frozenset({Method.PASSWORD, Method.TOTP, Method.PASSKEY})
DENY_COOLDOWN_S = 60
LOGIN_ROOM_S = 180  # how long the grant lives: the approval, then the sign-in itself
MAX_COOKIES = 150
MAX_SESSION_BYTES = 256 * 1024
MAX_STORED = 64 * 1024  # one localStorage value; a session token is far smaller, a cached catalogue is not

# Cookie fields the extension is given. Anything else a browser reports stays here.
_COOKIE_FIELDS = ("name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite")


class Pending:
    """A request on its way to the phone, with the two private keys only this process holds."""

    def __init__(self, signed: SignedSessionRequest, reply: ec.EllipticCurvePrivateKey, sender: ec.EllipticCurvePrivateKey):
        self.signed = signed
        self.reply = reply
        self.sender: ec.EllipticCurvePrivateKey | None = sender


def build_request(
    *,
    broker_id: str,
    key: ec.EllipticCurvePrivateKey,
    origin: str,
    account: str,
    methods: list[Method],
    browser: FillBrowser,
    keys: list[WrappedKey],
    now: int | None = None,
    asked_by: str = "agent",
    asked_on: str = "",
    reason: str = "",
    tab_title: str = "",
    answer_within_s: int = ANSWER_WITHIN_S,
) -> Pending:
    now = int(time.time()) if now is None else now
    reply, sender = signing.generate_private_key(), signing.generate_private_key()
    request = SessionRequest(
        kind="browser_session",
        id=secrets.token_urlsafe(16),
        broker_id=broker_id,
        created_at=now,
        expires_at=now + answer_within_s,
        origin=origin,
        account=account,
        methods=methods,
        browser=browser,
        reply_key=signing.public_key_b64u(reply),
        sender_key=signing.public_key_b64u(sender),
        keys=keys,
        asked_by=asked_by,
        asked_on=asked_on,
        reason=plain(reason)[:200],
        tab_title=plain(tab_title)[:120],
    )
    signed = SignedSessionRequest(request=request, sig=signing.sign(key, request.model_dump(mode="json")))
    return Pending(signed, reply, sender)


def mac_input(decision: SessionDecision | dict) -> bytes:
    """What `browser_mac` covers: the whole decision except the MAC itself."""
    body = decision.model_dump(mode="json") if isinstance(decision, SessionDecision) else dict(decision)
    body.pop("browser_mac", None)
    return canonical_bytes({"purpose": "agent-auth/session-mac/v1", "decision": body})


def accept(
    pending: Pending,
    signed_decision: SignedSessionDecision,
    devices: DeviceRegistry,
    may_approve: Callable[[Device, str], bool],
    now: int | None = None,
) -> Grant:
    """Verify the phone's answer and open the keys it released. Returns the grant the sign-in runs on."""
    now = int(time.time()) if now is None else now
    request, decision = pending.signed.request, signed_decision.decision
    device = check_answer(request, signed_decision, devices, now=now, rejected=FillRejected, may_approve=may_approve)
    if decision.verdict is Verdict.DENY:
        raise FillDenied("the sign-in was denied on the phone")
    if not decision.browser_mac:
        raise FillRejected("the answer carries no proof for the extension")
    released = open_keys(pending.reply, request, decision, FillRejected)
    if {k.item for k in request.keys} - set(released):
        raise FillRejected("the phone did not release every key this sign-in needs")
    return Grant(
        request_id=request.id,
        origin=request.origin,
        account=request.account,
        methods=request.methods,
        scope=GrantScope.ONCE,
        expires_at=now + LOGIN_ROOM_S,
        device_id=device.device_id,
        keys=released,
    )


def pick_cookies(cookies: list[dict]) -> list[dict]:
    """Reduce what the broker's browser reports to what the extension needs to set."""
    out = []
    for c in cookies:
        if not c.get("name") or c.get("partitionKey"):
            continue  # a partitioned cookie belongs to an embedding the other browser does not have
        out.append({k: c[k] for k in _COOKIE_FIELDS if k in c})
    return out


def pick_storage(items: list) -> list[list[str]]:
    """The site's localStorage, for sites that keep the session there and not in a cookie. Oversized values stay behind."""
    pairs = [i for i in items if isinstance(i, list) and len(i) == 2 and all(isinstance(x, str) for x in i)]
    return [p for p in pairs if len(p[0]) + len(p[1]) <= MAX_STORED]


def carries(texts: list[str], secret: str) -> bool:
    """Whether what is about to be handed over holds the password itself: some sites keep it in a cookie, as it is or as
    base64 of "name:password". The agent can read all of this once it is in Chrome. lib.js has the same check."""
    from base64 import b64encode
    from urllib.parse import quote, unquote_plus

    if len(secret) < 4:
        return False
    raw, marks = secret.encode(), [secret, json.dumps(secret)[1:-1], quote(secret, safe="")]
    for before in range(3):
        whole = b64encode(b"\0" * before + raw).decode().rstrip("=")
        # Only the characters made of the secret's own bits: those at either end depend on what stands beside it.
        marks.append(whole[-(-before * 8 // 6) : (before + len(raw)) * 8 // 6])
    for text in texts:
        once = unquote_plus(text)
        for form in (text, once, unquote_plus(once)):
            if any(m in form or m in form.replace("-", "+").replace("_", "/") for m in marks):
                return True
    return False


def seal_session(pending: Pending, cookies: list[dict], landed: str = "", storage: list[list[str]] | None = None) -> sealed.SealedBox:
    """Seal the session to the extension, from the sender key the phone's answer vouches for. Once."""
    request = pending.signed.request
    sender, pending.sender = pending.sender, None
    if sender is None:
        raise FillRejected("a session was already handed over for this request")
    # `landed` is where the sign-in ended up, for the tab to go to. It travels
    # inside the box because where to send a signed-in tab is not something to
    # take from whoever carried the box.
    session = {"v": 1, "origin": request.origin, "landed": landed, "cookies": cookies}
    if storage:
        session["storage"] = storage
    body = json.dumps(session, separators=(",", ":")).encode()
    if len(cookies) > MAX_COOKIES or len(body) > MAX_SESSION_BYTES:
        raise FillRejected("the session is too large to hand over")
    return sealed.seal_from(sender, request.browser.enc_public_key, body, sealed.session_info(request.id, request.origin))


class Handovers(ChromeDesk):
    """Asks the phone for a hand-over."""

    log = "handover"
    what = "sign-in"
    answer_model = SignedSessionDecision

    async def approve(
        self,
        *,
        origin: str,
        account: str,
        methods: list[Method],
        browser: FillBrowser,
        keys: list[WrappedKey],
        timeout_s: float | None = None,
        asked_by: str = "agent",
        asked_on: str = "",
        reason: str = "",
        tab_title: str = "",
        also_from: PromptBudget | None = None,
    ) -> tuple[Pending, SessionDecision, Grant]:
        """`also_from`: a limit of the asker's own, spent and given back along with the shared one."""
        unfit = not methods or bool(set(methods) - SESSION_METHODS)
        channels = self._may_ask(
            origin, account, browser, "a hand-over signs in with a password, an authenticator code or a passkey only" if unfit else None
        )
        budgets = self._spend(origin, also_from)
        pending = build_request(
            broker_id=self.broker_id, key=self._key, origin=origin, account=account, methods=methods,
            browser=browser, keys=keys, now=int(self._clock()), asked_by=asked_by, asked_on=asked_on, reason=reason, tab_title=tab_title,
            answer_within_s=self._answer_within_s(),
        )
        request = pending.signed.request
        timeout_s = timeout_s or request.expires_at - request.created_at
        self._audit.append(
            "handover.requested", request_id=request.id, origin=origin, account=account,
            methods=[m.value for m in methods], asked_by=asked_by, **({"asked_on": asked_on} if asked_on else {}),
        )

        def read(answer: SignedSessionDecision) -> tuple[Pending, SessionDecision, Grant]:
            self._use_once(request)
            try:
                grant = accept(pending, answer, self._devices, self._may_approve, int(self._clock()))
            except FillDenied:
                self._denied(request, answer, DENY_COOLDOWN_S)
                raise
            try:
                self._refuse_if_locked(request)
            except FillDenied:
                grant.keys.clear()
                raise
            self._audit.append("handover.approved", request_id=request.id, origin=origin, account=account, device=grant.device_id)
            return pending, answer.decision, grant

        return await self._ask(pending.signed, channels, budgets, timeout_s, read)

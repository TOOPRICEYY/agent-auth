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

import asyncio
import json
import secrets
import time
from collections.abc import Callable
from functools import partial

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.channels.base import ApprovalChannel, ChannelUnavailable, MalformedAnswer, cannot_serve, wait_counted
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.fill import FillDenied, FillRejected, FillUnavailable, check_browser, plain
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
from agent_auth.audit.log import AuditLog
from agent_auth.policy.budget import ANSWER_WITHIN_S, PromptBudget, spend_from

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
    device = devices.get(decision.device_id)
    if device is None:
        raise FillRejected("answer from an unknown device")
    if not signing.verify(device.public_key, decision.model_dump(mode="json"), signed_decision.sig):
        raise FillRejected("bad signature")
    if not may_approve(device, request.origin):
        raise FillRejected("policy does not accept this approver for this site")
    if decision.request_id != request.id:
        raise FillRejected("answer is for a different request")
    if decision.request_hash != sha256_b64u(canonical_bytes(request.model_dump(mode="json"))):
        raise FillRejected("answer does not match the request contents")
    if now >= request.expires_at:
        raise FillRejected("answer arrived after the request expired")
    if decision.verdict is Verdict.DENY:
        raise FillDenied("the sign-in was denied on the phone")
    if not decision.browser_mac:
        raise FillRejected("the answer carries no proof for the extension")
    needed = {k.item for k in request.keys}
    try:
        released = {
            k.item: sealed.open_box(
                pending.reply, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.reply_key_info(request.id, k.item)
            )
            for k in decision.keys
            if k.item in needed
        }
    except sealed.OpenError as e:
        raise FillRejected("approval arrived but its sealed contents did not open") from e
    if needed - set(released):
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


class Handovers:
    """Asks the phone for a hand-over: one at a time, quiet for a minute after a Deny."""

    def __init__(
        self,
        *,
        broker_id: str,
        key: ec.EllipticCurvePrivateKey,
        devices: DeviceRegistry,
        channels: list[ApprovalChannel] | Callable[[], list[ApprovalChannel]],
        audit: AuditLog,
        may_approve: Callable[[Device, str], bool],
        clock: Callable[[], float] = time.time,
        on_never: Callable[[str], None] | None = None,
        locked: Callable[[], bool] | None = None,
        budget=None,
        answer_within_s: Callable[[], int] = lambda: ANSWER_WITHIN_S,
    ):
        self._answer_within_s = answer_within_s  # how long a request waits for its answer; asked at each request
        self._locked = locked or (lambda: False)  # "deny everything" set from an approver app
        self._budget = budget  # how often the phone may be rung at all (agent_auth.policy.budget)
        self._broker_id = broker_id
        self._key = key
        self._devices = devices
        self._channel_source = channels
        self._audit = audit
        self._may_approve = may_approve
        self._clock = clock
        self._on_never = on_never
        self._busy = False
        self._asking = None  # the request on the phone now
        self._used: set[str] = set()
        self._cooldown: dict[tuple[str, str], int] = {}

    @property
    def _channels(self) -> list[ApprovalChannel]:
        source = self._channel_source
        return [c for c in (source() if callable(source) else source) if c.signed]

    def unanswered(self, request_id: str):
        asking = self._asking
        return asking if asking is not None and asking.id == request_id and request_id not in self._used else None

    def _counts(self, request, answer) -> bool:
        """Signed by an approver that counts, and of use? An answer from anything else is passed over, not obeyed."""
        decision = answer.decision
        device = self._devices.get(decision.device_id)
        if device is not None and signing.verify(device.public_key, decision.model_dump(mode="json"), answer.sig):
            why = cannot_serve(request, decision, self._devices)
            if why is None:
                return True
            self._audit.append("handover.ignored", request_id=decision.request_id, device=decision.device_id, why=why)
            return False
        self._audit.append("handover.ignored", request_id=decision.request_id, device=decision.device_id,
                           why="not an approver" if device is None else "bad signature")
        return False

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
        budgets = [b for b in (also_from, self._budget) if b is not None]
        channels = self._channels
        if not channels:
            raise FillUnavailable("no phone is paired for approvals; run `agent-auth pair`")
        if self._locked():
            raise FillDenied("agent-auth is locked from an approver app")
        if not methods or set(methods) - SESSION_METHODS:
            raise FillRejected("a hand-over signs in with a password, an authenticator code or a passkey only")
        check_browser(browser)
        now = int(self._clock())
        until = self._cooldown.get((origin, account), 0)
        if now < until:
            raise FillDenied(f"denied a moment ago; ask again in {until - now}s")
        if self._busy:
            raise FillUnavailable("another sign-in is waiting for the phone; answer or deny that one first")
        if why := spend_from(budgets, origin):
            self._audit.append("handover.over_budget", origin=origin)
            raise FillUnavailable(f"{why}. Do not retry; tell the user.")
        self._busy = True
        pending = build_request(
            broker_id=self._broker_id, key=self._key, origin=origin, account=account, methods=methods,
            browser=browser, keys=keys, now=now, asked_by=asked_by, asked_on=asked_on, reason=reason, tab_title=tab_title,
            answer_within_s=self._answer_within_s(),
        )
        request = self._asking = pending.signed.request
        timeout_s = timeout_s or request.expires_at - request.created_at
        self._audit.append(
            "handover.requested", request_id=request.id, origin=origin, account=account,
            methods=[m.value for m in methods], asked_by=asked_by, **({"asked_on": asked_on} if asked_on else {}),
        )
        try:
            try:
                await asyncio.gather(*(c.deliver(pending.signed) for c in channels))
            except ChannelUnavailable as e:
                if not e.may_have_rung:
                    for budget in budgets:
                        budget.refund()  # nothing rang
                raise
            waits = [
                asyncio.create_task(wait_counted(c, request.id, timeout_s, model=SignedSessionDecision, admit=partial(self._counts, request)))
                for c in channels
            ]
            try:
                for finished in asyncio.as_completed(waits):
                    answer = await finished
                    if answer is None:
                        continue
                    if request.id in self._used:
                        raise FillRejected("request already decided (replay)")
                    self._used.add(request.id)
                    try:
                        grant = accept(pending, answer, self._devices, self._may_approve, int(self._clock()))
                    except FillDenied:
                        self._cooldown[(origin, account)] = int(self._clock()) + DENY_COOLDOWN_S
                        # The signature was checked before the verdict was read, so this flag is the owner's own.
                        never = asked_by == "agent" and answer.decision.never_for_agent
                        self._audit.append("handover.denied", request_id=request.id, origin=origin, never_for_agent=never)
                        if never and self._on_never:
                            self._on_never(origin)
                        raise
                    if self._locked():
                        # Locked while the phone was asked: nothing is released, as for a login.
                        grant.keys.clear()
                        self._audit.append("handover.locked_out", request_id=request.id, origin=origin)
                        raise FillDenied("agent-auth was locked from an approver app while this was waiting")
                    self._audit.append(
                        "handover.approved", request_id=request.id, origin=origin, account=account, device=grant.device_id
                    )
                    return pending, answer.decision, grant
            finally:
                for task in waits:
                    task.cancel()
            self._audit.append("handover.timeout", request_id=request.id)
            if self._budget is not None:
                self._budget.unanswered(origin)
            raise FillUnavailable("nobody answered on the phone in time")
        except ChannelUnavailable as e:
            self._audit.append("handover.unavailable", request_id=request.id, why=str(e))
            raise FillUnavailable(str(e)) from e
        except MalformedAnswer as e:
            self._audit.append("handover.rejected", request_id=request.id, why=str(e))
            raise FillRejected(str(e)) from e
        except FillRejected as e:
            self._audit.append("handover.rejected", request_id=request.id, why=str(e))
            raise
        finally:
            self._busy, self._asking = False, None
            for channel in channels:
                try:
                    await channel.cancel(request.id)
                except Exception:
                    pass

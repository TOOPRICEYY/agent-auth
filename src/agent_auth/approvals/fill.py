"""Filling a login into the person's own Chrome, approved on their phone.

The agent's browser is one consumer of the vault; the person's everyday Chrome
is another. A companion extension sees which site the active tab is on, and
the person asks it to fill one account there. The broker turns that into a
signed request, the phone shows it, and on Approve:

    phone   : opens each item key (sealed to the phone, as stored) and seals it
              again to the extension's key. That key is one the phone pinned by
              scanning a code on the extension's options page; a key the
              computer merely names is refused.
    phone   : MACs the decision under a secret that was in the same code, so
              the extension can tell the phone wrote it. Anyone can seal to a
              public key; only the phone and the extension know that secret.
    broker  : checks the phone's signature like any approval, then hands the
              extension the decision and the item ciphertexts. It cannot open
              either, so neither can anything else on this computer that talks
              to the daemon, the agent included.
    extension: checks the MAC, opens the keys, decrypts the items and fills
              them into frames of the approved origin only.

What this buys: the secret never exists in plaintext anywhere on the computer
except inside Chrome, which is where it is going to be typed anyway. What it
does not: once filled, the page and any other extension that can read that
page can read the field. That is true of every password manager.
"""

from __future__ import annotations

import json
import re
import secrets
import time
import unicodedata
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth.approvals import signing
from agent_auth.approvals.asking import Desk, check_answer
from agent_auth.approvals.canonical import b64u_decode, canonical_bytes
from agent_auth.approvals.channels.base import ApprovalChannel
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.models import (
    ChosenFields,
    FillBrowser,
    FillDecision,
    FillRequest,
    Method,
    PageAsk,
    SealedCode,
    SignedFillDecision,
    SignedFillRequest,
    TextOffer,
    Verdict,
    WrappedKey,
)
from agent_auth.policy.budget import ANSWER_WITHIN_S, PromptBudget

FILL_METHODS = frozenset({Method.PASSWORD, Method.TOTP, Method.OTP})
# Shorter than the agent's ten minutes: here the person is the one asking, and
# a mistaken Deny should not lock them out of their own site for long. It is
# still long enough that something else on the computer asking over and over
# cannot wear them down.
DENY_COOLDOWN_S = 60

_CODE = re.compile(r"^\d{4}$")


class FillError(Exception):
    """Base class. The message is safe to show in the extension."""


class FillRejected(FillError):
    pass


class FillDenied(FillError):
    pass


class FillTextInstead(FillError):
    """Not this code: the owner wants the site to text one, and will then type that."""


class FillPicked(FillError):
    """One of the ways the page offers: that is pressed, and nothing was released."""

    def __init__(self, picked: str):
        super().__init__("the owner chose one of the ways the page offers")
        self.picked = picked


class FillUnavailable(FillError):
    pass


def check_browser(browser: FillBrowser) -> None:
    """Shape checks on what the extension sent. The phone checks the key itself."""
    if not _CODE.match(browser.code):
        raise FillRejected("the match code must be four digits")
    try:
        nonce = b64u_decode(browser.nonce)
        point = b64u_decode(browser.enc_public_key)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except (ValueError, TypeError) as e:
        raise FillRejected("the extension's key or nonce is malformed") from e
    if len(nonce) != 16 or len(point) != 65:
        raise FillRejected("the extension's key or nonce is malformed")


_ONLY_IF_SENT = frozenset({"asked_by", "never_for_agent", "login_origin", "link", "instead", "picked", "answers", "screen", "sends_to"})


def wire(decision: FillDecision) -> dict:
    """The decision as the phone sent it, which is what it signed and MACed.

    The later fields are on the wire only when the phone put them
    there; filling in their defaults would change the bytes under the
    signature of every phone that did not.
    """
    return decision.model_dump(mode="json", exclude=set(_ONLY_IF_SENT - decision.model_fields_set))


def mac_input(decision: FillDecision | dict) -> bytes:
    """What `browser_mac` covers: the whole decision except the MAC itself."""
    body = wire(decision) if isinstance(decision, FillDecision) else dict(decision)
    body.pop("browser_mac", None)
    return canonical_bytes({"purpose": "agent-auth/fill-mac/v1", "decision": body})


def plain(text: str) -> str:
    """Words from the page or the agent, as the phone may show them: one line, nothing invisible, nothing that turns the text around."""
    out: list[str] = []
    marks = 0
    for c in text:
        kind = unicodedata.category(c)
        if c.isspace():
            c = " "
        elif kind in ("Cc", "Cf", "Co", "Cs", "Cn") or _UNSEEN.match(c):
            continue
        marks = marks + 1 if kind in ("Mn", "Me") else 0
        if marks <= 2:  # an accent or two, not a line drawn through the word
            out.append(c)
    return " ".join("".join(out).split())


# Drawn as nothing though not a control character: fillers, variation selectors, the blank Braille cell.
_UNSEEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\u0335-\u0338\U000e0000-\U000e0fff]")


def page_ask(raw: dict) -> dict | None:
    """What the extension read off the page, cut to what a request may hold and cleaned; None where nothing of use is left."""
    cut = bool(raw.get("cut"))

    def words(value: object, most: int) -> str:
        nonlocal cut
        whole = plain(str(value or ""))
        cut = cut or len(whole) > most
        return whole[:most].rstrip()

    def entries(key: str) -> list[dict]:
        found = raw.get(key)
        return [e for e in found if isinstance(e, dict)][:9] if isinstance(found, list) else []

    says = [line for line in (plain(t) for t in str(raw.get("says") or "").splitlines()) if line]
    choices = [{"id": words(c.get("id"), 16), "label": words(c.get("label"), 120), "says": words(c.get("says"), 1000)} for c in entries("choices")]
    inputs = [
        {"id": words(i.get("id"), 16), "label": words(i.get("label"), 120), "keyboard": "number" if i.get("keyboard") == "number" else "text",
         "secret": bool(i.get("secret")), "max_length": min(max(n, 1), 64) if isinstance(n := i.get("max_length"), int) else 64}
        for i in entries("inputs")
    ]
    whole = "\n".join(says)
    ask = {"kind": words(raw.get("kind"), 24), "says": whole[:3000], "choices": choices, "inputs": inputs, "show": words(raw.get("show"), 20),
           "cut": cut or len(whole) > 3000}
    try:
        PageAsk(**ask)  # too many, two with one id, one without a name: not something to put to the owner
    except ValueError:
        return None
    return ask if choices or inputs or ask["kind"] == "wait" else None


def agents_fields(raw: str, step: bool) -> dict:
    """What the agent pointed out on the page, as JSON; ValueError with what is wrong with it. Names only, never a value to fill in."""
    if len(raw) > 4000:
        raise ValueError("`fields` is too long")
    try:
        given = json.loads(raw)
    except ValueError as e:
        raise ValueError("`fields` is not JSON") from e
    if not isinstance(given, dict) or not given or set(given) - {"username", "password", "code", "button", "boxes", "choices"}:
        raise ValueError("`fields` takes username, password, code, button, boxes and choices")
    needs = {"boxes", "choices"} if step else {"username", "password", "code"}
    if not needs & set(given) or set(given) - needs - {"button"}:
        raise ValueError(f"with this `fill`, `fields` takes {', '.join(sorted(needs))} (at least one of them) and button")
    for key, value in given.items():
        names = value if key in ("boxes", "choices") else [value]
        if not isinstance(names, list) or not 1 <= len(names) <= 8 or not all(isinstance(n, str) and 0 < len(n.strip()) <= 300 for n in names):
            raise ValueError(f"`fields.{key}` has to be " + ("a list of one to eight selectors or names" if key in ("boxes", "choices") else "one selector or name"))
    return given


def page_fields(raw: object) -> ChosenFields | None:
    """What the page calls the fields that the agent pointed out, read there by the extension."""
    if not isinstance(raw, dict) or not isinstance(raw.get("parts"), list):
        return None
    parts = [{"what": p.get("what"), "label": plain(str(p.get("label") or ""))[:120]} for p in raw["parts"][:8] if isinstance(p, dict)]
    try:
        return ChosenFields(differs=bool(raw.get("differs")), parts=parts) if parts else None
    except ValueError:
        return None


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
    asked_by: str = "person",
    reason: str = "",
    tab_title: str = "",
    answer_within_s: int = ANSWER_WITHIN_S,
    login_origin: str | None = None,
    link: str | None = None,
    code_origins: list[str] | None = None,
    follows: bool = False,
    codes: list[SealedCode] | None = None,
    can_text: bool = False,
    text_offer: TextOffer | None = None,
    texted: bool = False,
    again: bool = False,
    ask: PageAsk | None = None,
    fields: ChosenFields | None = None,
    own_browser: bool = False,
    sends_to: str | None = None,
) -> SignedFillRequest:
    now = int(time.time()) if now is None else now
    request = FillRequest(
        kind="browser_fill",
        id=secrets.token_urlsafe(16),
        broker_id=broker_id,
        created_at=now,
        expires_at=now + answer_within_s,
        origin=origin,
        account=account,
        methods=methods,
        browser=browser,
        wants_otp=Method.OTP in methods,
        keys=keys,
        asked_by=asked_by,
        reason=plain(reason)[:200],
        tab_title=plain(tab_title)[:120],
        login_origin=login_origin,
        link=link,
        code_origins=code_origins or None,
        follows=follows or None,
        codes=(codes or None) if Method.OTP in methods and text_offer is None and not texted else None,
        can_text=can_text or None,
        text_offer=text_offer,
        texted=texted or None,
        again=again or None,
        ask=ask,
        fields=fields,
        own_browser=own_browser or None,
        sends_to=sends_to,
    )
    return SignedFillRequest(request=request, sig=signing.sign(key, request.model_dump(mode="json")))


def accept(
    signed_request: SignedFillRequest,
    signed_decision: SignedFillDecision,
    devices: DeviceRegistry,
    may_approve: Callable[[Device, str], bool],
    now: int | None = None,
) -> FillDecision:
    """Verify the phone's answer. Returns the decision for the extension to open.

    The broker checks everything it can: who signed, for which request, in
    time, and that every key the fill needs is present. It cannot check the
    boxes or the MAC, which is the point; the extension does.
    """
    now = int(time.time()) if now is None else now
    request, decision = signed_request.request, signed_decision.decision
    allowed = lambda device, origin: may_approve(device, origin) and (not request.login_origin or may_approve(device, request.login_origin))  # noqa: E731
    device = check_answer(request, signed_decision, devices, now=now, rejected=FillRejected, may_approve=allowed, body=wire)
    if decision.verdict is Verdict.DENY and decision.instead == "text" and request.can_text:
        raise FillTextInstead("the owner wants the site to text a code")
    if decision.verdict is Verdict.DENY and decision.instead == "pick" and request.ask:
        if decision.screen != 2 or decision.picked not in {c.id for c in request.ask.choices}:
            raise FillRejected("the phone chose something the page did not offer")
        raise FillPicked(decision.picked)
    if decision.verdict is Verdict.DENY:
        raise FillDenied("the fill was denied on the phone")
    if (request.ask or request.fields) and decision.screen != 2:
        raise FillRejected("the phone app is too old to show what the page asks for; update it")
    if request.ask and request.ask.choices and not request.ask.inputs:
        raise FillRejected("the page offers several ways, and the phone did not choose one")
    if request.text_offer is not None and not request.ask:
        raise FillRejected("the site has not sent a code yet, so there was nothing to approve")
    if decision.asked_by != request.asked_by:
        # A phone that approved an agent's request without saying it knew the
        # agent asked showed its owner the wrong screen.
        raise FillRejected("the phone app is too old to show that the agent asked; update it")
    if decision.login_origin != request.login_origin:
        raise FillRejected("the phone app is too old to show that the login is stored for another address; update it")
    if decision.sends_to != request.sends_to:
        raise FillRejected("the page sends this to another address, and the phone app is too old to show that; update it")
    # A page that waits for something done elsewhere is only told to go on: nothing is released, and nothing linked.
    waits = request.ask is not None and not request.ask.inputs
    if request.link == "ask" and not waits:
        if decision.link is None or (Method.PASSWORD in request.methods and decision.link != "all"):
            raise FillRejected("the phone did not say what to link the two addresses for")
        if device.device_id != devices.owner_id():
            raise FillRejected("only the first approver paired with this computer can link addresses; approve it there")
    needed = {k.item for k in request.keys if k.device_id == device.device_id}
    if not waits and needed - {k.item for k in decision.keys}:
        raise FillRejected("the phone did not release every key this fill needs")
    inputs = [i.id for i in request.ask.inputs] if request.ask else []
    if inputs and decision.answers is not None:
        if sorted(a.id for a in decision.answers) != sorted(inputs):
            raise FillRejected("the phone did not fill in every box")
    elif inputs and (request.ask.kind != "code" or len(inputs) != 1):
        raise FillRejected("the phone did not fill in the boxes")
    elif request.wants_otp and not waits and decision.otp is None:
        raise FillRejected("no code came back from the phone")
    if not decision.browser_mac and not request.own_browser:
        raise FillRejected("the answer carries no proof for the extension")
    return decision


class ChromeDesk(Desk):
    """A Desk for what ends up in the person's own Chrome: one request at a time, with a short cooldown after a Deny."""

    unavailable = FillUnavailable
    rejected = FillRejected
    what: str  # what one of its requests is called

    def __init__(self, *, may_approve: Callable[[Device, str], bool], on_never: Callable[[str], None] | None = None, **kwargs):
        super().__init__(may_approve=may_approve, **kwargs)
        self._on_never = on_never  # the owner said: the agent may not ask on this site again
        self._asking = None  # the request on the phone now

    @property
    def _channels(self) -> list[ApprovalChannel]:
        return [c for c in super()._channels if c.signed]

    def unanswered(self, request_id: str):
        asking = self._asking
        return asking if asking is not None and asking.id == request_id and request_id not in self._used else None

    def _out(self, request) -> None:
        self._asking = request

    def _over(self, request) -> None:
        self._asking = None

    def _may_ask(self, origin: str, account: str, browser: FillBrowser, unfit: str | None) -> list[ApprovalChannel]:
        """The channels to ask over; raises if the request must not be made. `unfit`: what is wrong with it, if anything."""
        channels = self._channels
        if not channels:
            raise FillUnavailable("no phone is paired for approvals; run `agent-auth pair`")
        if self._locked():
            raise FillDenied("agent-auth is locked from an approver app")
        if unfit:
            raise FillRejected(unfit)
        check_browser(browser)
        if wait := self._cooling(origin, account):
            raise FillDenied(f"denied a moment ago; ask again in {wait}s")
        if self._asking is not None:
            # One at a time is what makes the match code meaningful: there is
            # never a second request on the phone to confuse with yours.
            raise FillUnavailable(f"another {self.what} is waiting for the phone; answer or deny that one first")
        return channels

    def _use_once(self, request) -> None:
        if request.id in self._used:
            raise FillRejected("request already decided (replay)")
        self._used.add(request.id)

    def _denied(self, request, answer, cooldown_s: float, **noted) -> None:
        """After `accept` raised FillDenied: it checked the signature before it looked at the verdict, so what else the answer says is the owner's own."""
        self._cooldown[(request.origin, request.account)] = int(self._clock()) + cooldown_s
        never = request.asked_by == "agent" and answer.decision.never_for_agent
        self._audit.append(f"{self.log}.denied", request_id=request.id, origin=request.origin, **noted, never_for_agent=never)
        if never and self._on_never:
            self._on_never(request.origin)

    def _refuse_if_locked(self, request) -> None:
        """Locked while the phone was asked: nothing is released, as for a login."""
        if self._locked():
            self._audit.append(f"{self.log}.locked_out", request_id=request.id, origin=request.origin)
            raise FillDenied("agent-auth was locked from an approver app while this was waiting")


class BrowserFills(ChromeDesk):
    """Asks the phone for a fill."""

    log = "fill"
    what = "fill"
    answer_model = SignedFillDecision
    body = staticmethod(wire)

    async def fill(
        self,
        *,
        origin: str,
        account: str,
        methods: list[Method],
        browser: FillBrowser,
        keys: list[WrappedKey],
        timeout_s: float | None = None,
        asked_by: str = "person",
        reason: str = "",
        tab_title: str = "",
        login_origin: str | None = None,
        link: str | None = None,
        code_origins: list[str] | None = None,
        follows: bool = False,
        codes: list[SealedCode] | None = None,
        can_text: bool = False,
        text_offer: TextOffer | None = None,
        texted: bool = False,
        again: bool = False,
        ask: PageAsk | None = None,
        fields: ChosenFields | None = None,
        own_browser: bool = False,
        also_from: PromptBudget | None = None,
        sends_to: str | None = None,
    ) -> tuple[SignedFillRequest, FillDecision]:
        """`also_from`: a limit of the asker's own, spent and given back along with the shared one.

        `own_browser`: `browser` is agent-auth's own, with a key made for this one question.
        """
        unfit = bool(set(methods) - FILL_METHODS) or not methods
        channels = self._may_ask(
            origin, account, browser, "only a password, an authenticator code or a code from the phone can be filled" if unfit else None
        )
        budgets = self._spend(origin, also_from)
        signed = build_request(
            broker_id=self.broker_id,
            key=self._key,
            origin=origin,
            account=account,
            methods=methods,
            browser=browser,
            keys=keys,
            now=int(self._clock()),
            asked_by=asked_by,
            reason=reason,
            tab_title=tab_title,
            answer_within_s=self._answer_within_s(),
            login_origin=login_origin,
            link=link,
            code_origins=code_origins,
            follows=follows,
            codes=codes,
            can_text=can_text,
            text_offer=text_offer,
            texted=texted,
            again=again,
            ask=ask,
            fields=fields,
            own_browser=own_browser,
            sends_to=sends_to,
        )
        request = signed.request
        timeout_s = timeout_s or request.expires_at - request.created_at
        self._audit.append(
            "fill.requested",
            request_id=request.id,
            origin=origin,
            account=account,
            methods=[m.value for m in methods],
            asked_by=asked_by,
        )

        def read(answer: SignedFillDecision) -> tuple[SignedFillRequest, FillDecision]:
            self._use_once(request)
            try:
                decision = accept(signed, answer, self._devices, self._may_approve, int(self._clock()))
            except FillPicked:
                self._audit.append("fill.picked", request_id=request.id, origin=origin)
                raise  # a choice, not a no: nothing has to cool down
            except FillTextInstead:
                self._audit.append("fill.text_instead", request_id=request.id, origin=origin)
                raise  # nor is this
            except FillDenied:
                self._denied(request, answer, DENY_COOLDOWN_S, asked_by=asked_by)
                raise
            self._refuse_if_locked(request)
            self._audit.append(
                "fill.approved",
                request_id=request.id,
                origin=origin,
                account=account,
                device=decision.device_id,
                asked_by=asked_by,
            )
            return signed, decision

        return await self._ask(signed, channels, budgets, timeout_s, read)

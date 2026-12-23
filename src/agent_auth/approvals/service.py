"""Turns "the agent wants to log in" into a verified, bounded Grant.

The rule this module exists to enforce: a secret is only ever used if a paired
phone signed a decision that names this exact request. Everything between the
broker and the phone (relay, push provider, network) is treated as hostile.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from functools import partial

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.accounts import AccountSwitched
from agent_auth.approvals.canonical import canonical_bytes, sha256_b64u
from agent_auth.approvals.channels.base import ApprovalChannel, ChannelUnavailable, MalformedAnswer, cannot_serve, wait_counted
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.fill import plain
from agent_auth.approvals.models import (
    AgentInfo,
    ApprovalRequest,
    Decision,
    Grant,
    GrantScope,
    Method,
    SignedDecision,
    SignedRequest,
    Verdict,
    WebAuthnRequest,
    WrappedKey,
    SealedCode,
)
from agent_auth.audit.log import AuditLog
from agent_auth.policy.budget import ANSWER_WITHIN_S, PromptBudget, spend_from

ONCE_S = 120  # how long a once-only approval may be used, from the moment it is given
# After a Deny, the same origin+account cannot ask again for this long. This is
# the defence against "push fatigue": an agent (or whoever is steering it)
# re-asking until the human taps Approve to make it stop.
DENY_COOLDOWN_S = 600
MAX_PENDING = 3


class ApprovalError(Exception):
    """Base class. The message is safe to show to the agent."""


class ApprovalDenied(ApprovalError):
    pass


class ApprovalTimeout(ApprovalError):
    pass


class ApprovalRejected(ApprovalError):
    """A decision arrived but failed verification. Treat as an attack signal."""


class ApprovalUnavailable(ApprovalError):
    pass


def outcome_of(error: ApprovalError) -> str:
    """The status an agent is given for a request that did not end in approval.

    Only a real "no" is `denied`. An agent told "denied" stops and tells the
    user they refused, which is wrong, and confusing, when the phone was simply
    out of reach or nobody is paired yet.
    """
    if isinstance(error, ApprovalTimeout):
        return "no_answer"
    if isinstance(error, ApprovalUnavailable):
        return "unavailable"
    return "denied"


class ApprovalService:
    def __init__(
        self,
        *,
        broker_id: str,
        key: ec.EllipticCurvePrivateKey,
        devices: DeviceRegistry,
        channels: list[ApprovalChannel] | Callable[[], list[ApprovalChannel]],
        audit: AuditLog,
        clock: Callable[[], float] = time.time,
        may_approve: Callable[[Device, str], bool] | None = None,
        locked: Callable[[], bool] | None = None,
        budget=None,
        answer_within_s: Callable[[], int] = lambda: ANSWER_WITHIN_S,
    ):
        self._answer_within_s = answer_within_s  # how long a request waits for its answer; asked at each request
        # How often the phone may be rung at all (agent_auth.policy.budget). None: no limit beyond this class's own.
        self._budget = budget
        # Lockout (agent_auth.policy.lockout): while it returns True, nothing is asked and no grant is used.
        self._locked = locked or (lambda: False)
        # Policy: which approvers a site accepts (PolicyEngine.may_approve).
        self._may_approve = may_approve or (lambda device, origin: True)
        self.broker_id = broker_id
        self._key = key
        self._devices = devices
        # A list, or something to call for the current list: the daemon uses the
        # latter so that pairing takes effect without restarting it.
        self._channel_source = channels if callable(channels) else (lambda: channels)
        self._audit = audit
        self._clock = clock
        self._grants: list[Grant] = []
        self._used: set[str] = set()  # request ids that already produced a decision
        self._cooldown: dict[tuple[str, str], int] = {}
        # One-time private keys, one per outstanding request, never written to disk.
        self._reply_keys: dict[str, ec.EllipticCurvePrivateKey] = {}
        self._pending = 0
        # Requests on their way to an approver now, for the admin apps' "waiting" list.
        self._inflight: dict[str, ApprovalRequest] = {}
        self._waits: dict[str, list[asyncio.Task]] = {}  # by request id: what listens for its answer
        self._switched: dict[str, str] = {}  # by request id: the account the owner chose instead

    # -- grants ---------------------------------------------------------

    def find_grant(self, origin: str, account: str, method: Method, items: set[str] | None = None) -> Grant | None:
        """A live *timed* grant covering this use, if the human gave one.

        Once-only grants are never stored here. They are returned to the login
        that asked and live only in that login's own state, so a second login
        running at the same time cannot ride on an approval that named a
        different session.

        `items` are the vault items the use needs. A grant holds the keys the
        phone released when it was given; if a secret was replaced since, the
        grant no longer opens it and is passed over, so the caller asks again.
        """
        if self._locked():
            return None
        now = int(self._clock())
        for grant in self._live():
            if grant.covers(origin, account, method, now) and (items or set()) <= set(grant.keys):
                return grant
        return None

    def _live(self) -> list[Grant]:
        """Standing grants that still count.

        A grant ends when its time is up, and also when the approver that gave
        it is no longer paired or no longer accepted for that site: removing a
        phone, or tightening policy, must take effect now and not whenever the
        grants it left behind happen to run out.
        """
        now = int(self._clock())
        kept = []
        for grant in self._grants:
            device = self._devices.get(grant.device_id)
            if now < grant.expires_at and device is not None and self._may_approve(device, grant.origin):
                kept.append(grant)
        self._grants = kept
        return kept

    def standing(self) -> list[dict]:
        """What is currently approved ahead of time, without any key material."""
        now = int(self._clock())
        return [
            {
                "origin": g.origin,
                "account": g.account,
                "methods": [m.value for m in g.methods],
                "device_id": g.device_id,
                "seconds_left": g.expires_at - now,
            }
            for g in self._live()
        ]

    def waiting(self) -> list[dict]:
        """Requests sent to the approvers and not yet answered. Labels only."""
        now = int(self._clock())
        return [
            {
                "request_id": r.id,
                "origin": r.origin,
                "account": r.account,
                "methods": [m.value for m in r.methods],
                "agent": r.agent.model_dump(),
                "reason": r.reason,
                "seconds_left": max(0, r.expires_at - now),
            }
            for r in self._inflight.values()
        ]

    def unanswered(self, request_id: str) -> ApprovalRequest | None:
        return None if request_id in self._used or request_id not in self._waits else self._inflight.get(request_id)

    def switch(self, request_id: str, account: str) -> bool:
        """End this request, if it still waits; whoever made it gets AccountSwitched (approvals/accounts.py)."""
        if self.unanswered(request_id) is None or request_id in self._switched:
            return False
        self._switched[request_id] = account
        for task in self._waits[request_id]:
            task.cancel()
        return True

    def revoke(self, origin: str, account: str | None = None) -> int:
        """End the standing grants for one site (and account), now."""
        kept = [g for g in self._grants if not (g.origin == origin and (account is None or g.account == account))]
        n = len(self._grants) - len(kept)
        self._grants = kept
        if n:
            self._audit.append("grants.revoked", count=n, origin=origin, **({"account": account} if account else {}))
        return n

    def revoke_all(self) -> int:
        """End every standing grant now. The released keys go with them."""
        n = len(self._grants)
        self._grants.clear()
        self._audit.append("grants.revoked", count=n)
        return n

    # -- request / decision ---------------------------------------------

    def build_request(
        self,
        *,
        origin: str,
        account: str,
        methods: list[Method],
        agent: AgentInfo,
        reason: str = "",
        max_ttl_s: int = 0,
        wants_otp: bool = False,
        keys: list[WrappedKey] | None = None,
        codes: list[SealedCode] | None = None,
        reply_private: ec.EllipticCurvePrivateKey | None = None,
        webauthn: WebAuthnRequest | None = None,
        answer_within_s: float | None = None,
    ) -> SignedRequest:
        now, most = int(self._clock()), self._answer_within_s()
        if webauthn is not None:
            # A passkey signature answers one challenge, so there is nothing a
            # standing grant could reuse, and the key lives on the approver,
            # so there are no vault keys to release.
            max_ttl_s, keys = 0, []
        # A fresh key pair per request. Whatever the phone releases is sealed
        # to it, so the relay cannot read released keys or codes, and a reply
        # captured from one request is useless for any other.
        reply_private = reply_private or signing.generate_private_key()
        request = ApprovalRequest(
            id=secrets.token_urlsafe(16),
            broker_id=self.broker_id,
            created_at=now,
            expires_at=now + int(min(answer_within_s or most, most)),
            origin=origin,
            account=account,
            methods=methods,
            agent=agent,
            reason=plain(reason)[:280],
            max_ttl_s=max_ttl_s,
            wants_otp=wants_otp,
            reply_key=signing.public_key_b64u(reply_private),
            keys=keys or [],
            webauthn=webauthn,
            codes=(codes or None) if wants_otp else None,
        )
        self._reply_keys[request.id] = reply_private
        return SignedRequest(request=request, sig=signing.sign(self._key, request.model_dump(mode="json")))

    def accept(self, signed_request: SignedRequest, signed_decision: SignedDecision) -> Grant:
        """Verify a decision against the request it claims to answer.

        Pure and synchronous on purpose: this is the security-critical check and
        it is what tests/test_approvals.py exercises. Raises ApprovalRejected
        for anything malformed, ApprovalDenied for a valid Deny.
        """
        request = signed_request.request
        decision: Decision = signed_decision.decision
        now = int(self._clock())
        if self._locked():
            # A lockout set while this request was waiting wins over the answer.
            self._reply_keys.pop(request.id, None)
            self._audit.append("approval.locked_out", request_id=request.id, origin=request.origin, account=request.account)
            raise ApprovalDenied("agent-auth was locked from an approver app while this request was waiting")

        device = self._devices.get(decision.device_id)
        if device is None:
            raise ApprovalRejected("decision from an unknown device")
        if not signing.verify(device.public_key, decision.model_dump(mode="json"), signed_decision.sig):
            raise ApprovalRejected("bad decision signature")
        if not self._may_approve(device, request.origin):
            # Checked for a Deny too: an approver that may not say yes to a
            # site should not be able to lock it out for ten minutes either.
            raise ApprovalRejected("policy does not accept this approver for this site")
        if decision.request_id != request.id:
            raise ApprovalRejected("decision is for a different request")
        if decision.request_hash != sha256_b64u(canonical_bytes(request.model_dump(mode="json"))):
            raise ApprovalRejected("decision does not match the request contents")
        if request.id in self._used:
            raise ApprovalRejected("request already decided (replay)")
        if now >= request.expires_at:
            raise ApprovalRejected("decision arrived after the request expired")
        if decision.decided_at < request.created_at - 60:
            raise ApprovalRejected("decision predates the request")

        self._used.add(request.id)
        reply_private = self._reply_keys.pop(request.id, None)
        if decision.verdict is Verdict.DENY:
            self._cooldown[(request.origin, request.account)] = now + DENY_COOLDOWN_S
            self._audit.append("approval.denied", request_id=request.id, origin=request.origin, device=device.device_id)
            raise ApprovalDenied("the human denied this login")

        if request.webauthn is not None:
            if decision.device_id != request.webauthn.device_id:
                # Only the approver holding the key can sign. Another one saying
                # yes would be a yes with no signature behind it.
                raise ApprovalRejected("only the approver that holds this passkey can approve it")
            if decision.webauthn is None:
                raise ApprovalRejected("approval arrived without the passkey result; update the approver app")
        elif decision.webauthn is not None:
            raise ApprovalRejected("approval carries a passkey result nobody asked for")

        released, otp = self._open_reply(request, decision, reply_private)

        if decision.scope is GrantScope.TIMED:
            ttl = max(0, min(decision.ttl_s, request.max_ttl_s))
            if ttl == 0:
                raise ApprovalRejected("timed grant not permitted for this request")
            expires = now + ttl
        else:
            # A once-only grant still needs a lifetime: long enough to finish the
            # login it was asked for, short enough to be useless afterwards.
            expires = now + ONCE_S

        grant = Grant(
            request_id=request.id,
            origin=request.origin,
            account=request.account,
            methods=request.methods,
            scope=decision.scope,
            expires_at=expires,
            device_id=device.device_id,
            otp=otp,
            keys=released,
            webauthn=decision.webauthn,
        )
        if grant.scope is GrantScope.TIMED:
            self._grants.append(grant)
        self._audit.append(
            "approval.granted",
            request_id=request.id,
            origin=request.origin,
            account=request.account,
            methods=[m.value for m in request.methods],
            scope=decision.scope.value,
            expires_at=expires,
            device=device.device_id,
        )
        return grant

    @staticmethod
    def _open_reply(
        request: ApprovalRequest, decision: Decision, reply_private: ec.EllipticCurvePrivateKey | None
    ) -> tuple[dict[str, bytes], str | None]:
        """Open what the phone sealed to this request's one-time key."""
        needed = {k.item for k in request.keys}
        if not needed and decision.otp is None:
            return {}, None
        if reply_private is None:
            raise ApprovalRejected("no reply key is held for this request")
        try:
            released = {
                k.item: sealed.open_box(
                    reply_private, sealed.SealedBox(epk=k.epk, ct=k.ct), sealed.reply_key_info(request.id, k.item)
                )
                for k in decision.keys
                if k.item in needed
            }
            otp = None
            if decision.otp is not None:
                box = sealed.SealedBox(epk=decision.otp.epk, ct=decision.otp.ct)
                otp = sealed.open_box(reply_private, box, sealed.otp_info(request.id)).decode()
        except (sealed.OpenError, UnicodeDecodeError) as e:
            raise ApprovalRejected("approval arrived but its sealed contents did not open") from e
        missing = needed - set(released)
        if missing:
            raise ApprovalRejected(f"approval did not release {len(missing)} of the keys this login needs")
        return released, otp

    @property
    def _channels(self) -> list[ApprovalChannel]:
        return self._channel_source()

    def _counts(self, request, signed_decision: SignedDecision) -> bool:
        """Signed by an approver that counts, and of use? An answer from anything else is passed over, not obeyed."""
        decision = signed_decision.decision
        device = self._devices.get(decision.device_id)
        if device is not None and signing.verify(device.public_key, decision.model_dump(mode="json"), signed_decision.sig):
            why = cannot_serve(request, decision, self._devices)
            if why is None:
                return True
            self._audit.append("approval.ignored", request_id=decision.request_id, device=decision.device_id, why=why)
            return False
        self._audit.append("approval.ignored", request_id=decision.request_id, device=decision.device_id,
                           why="not an approver" if device is None else "bad signature")
        return False

    async def request(self, *, timeout_s: float | None = None, also_from: PromptBudget | None = None, **kwargs) -> Grant:
        """Ask the human and wait: as long as the owner set, or `timeout_s` if that is shorter. Returns a Grant or raises an ApprovalError.

        `also_from`: a limit of the asker's own, spent and given back along with the shared one.
        """
        budgets = [b for b in (also_from, self._budget) if b is not None]
        if self._locked():
            self._audit.append("approval.locked_out", origin=kwargs.get("origin", ""), account=kwargs.get("account", ""))
            raise ApprovalDenied("agent-auth is locked from an approver app; every sign-in is refused until it is lifted")
        if not self._channels:
            raise ApprovalUnavailable("no approval channel configured; run `agent-auth pair`")
        signed_channels = [c for c in self._channels if c.signed]
        if not signed_channels:
            # Unsigned channels need their own acceptance path and a policy
            # opt-in. Not built yet; refuse rather than weaken the check.
            raise ApprovalUnavailable("only unsigned approval channels are configured")

        # Every refusal comes before the request is built: building one makes
        # a reply key and holds it, and a refused request must leave nothing.
        now = int(self._clock())
        until = self._cooldown.get((kwargs.get("origin", ""), kwargs.get("account", "")), 0)
        if now < until:
            raise ApprovalDenied(f"denied recently; this account can ask again in {until - now}s")
        if self._pending >= MAX_PENDING:
            raise ApprovalUnavailable("too many approval requests are already waiting")
        if why := spend_from(budgets, kwargs.get("origin", "")):
            self._audit.append("approval.over_budget", origin=kwargs.get("origin", ""))
            raise ApprovalUnavailable(f"{why}. Do not retry; tell the user.")
        signed_request = self.build_request(answer_within_s=timeout_s, **kwargs)
        request = signed_request.request
        timeout_s = request.expires_at - request.created_at

        self._pending += 1
        self._inflight[request.id] = request
        self._audit.append(
            "approval.requested",
            request_id=request.id,
            origin=request.origin,
            account=request.account,
            methods=[m.value for m in request.methods],
            agent=request.agent.model_dump(),
        )
        try:
            try:
                await asyncio.gather(*(c.deliver(signed_request) for c in signed_channels))
            except ChannelUnavailable as e:
                if not e.may_have_rung:
                    for budget in budgets:
                        budget.refund()  # nothing rang
                raise
            waits = [asyncio.create_task(wait_counted(c, request.id, timeout_s, admit=partial(self._counts, request))) for c in signed_channels]
            self._waits[request.id] = waits
            try:
                for finished in asyncio.as_completed(waits):
                    try:
                        signed_decision = await finished
                    except asyncio.CancelledError:
                        if request.id not in self._switched or asyncio.current_task().cancelling():
                            raise  # whoever asked has gone
                    if request.id in self._switched:
                        self._audit.append("approval.switched", request_id=request.id, origin=request.origin, account=request.account)
                        raise AccountSwitched(self._switched[request.id])
                    if signed_decision is not None:
                        return self.accept(signed_request, signed_decision)
            finally:
                for task in waits:
                    task.cancel()
            self._audit.append("approval.timeout", request_id=request.id)
            if self._budget is not None:
                self._budget.unanswered(request.origin)
            raise ApprovalTimeout("nobody answered the approval request in time")
        except ChannelUnavailable as e:
            self._audit.append("approval.unavailable", request_id=request.id, why=str(e))
            raise ApprovalUnavailable(str(e)) from e
        except MalformedAnswer as e:
            self._audit.append("approval.rejected", request_id=request.id, why=str(e))
            raise ApprovalRejected(str(e)) from e
        except ApprovalRejected as e:
            self._audit.append("approval.rejected", request_id=request.id, why=str(e))
            raise
        finally:
            self._pending -= 1
            self._inflight.pop(request.id, None)
            self._waits.pop(request.id, None)
            self._switched.pop(request.id, None)
            self._reply_keys.pop(request.id, None)
            for channel in signed_channels:
                try:
                    await channel.cancel(request.id)
                except Exception:
                    pass

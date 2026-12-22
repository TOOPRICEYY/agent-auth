"""The admin dispatcher: verify a SignedAdminCall, run its op, seal the answer.

Every transport (relay mailbox, the daemon's loopback route) hands the raw
envelope to `AdminAPI.dispatch` and sends back whatever it returns. The checks
all live here, so no transport can skip one:

1. Shape: the envelope parses with extra fields forbidden and kind="admin_call".
2. Broker: broker_id is this broker.
3. Time: issued within MAX_SKEW_S of now, not expired, window <= MAX_WINDOW_S.
4. Replay: the call id has not been seen (kept until it would have expired).
5. Caller: device_id is a paired device. A read session must belong to it,
   be unexpired, and its read key must have made the signature; otherwise the
   device's own signing key must have.
6. Op: known; a session may run only read ops; ops in the clear only for
   session.open; the op's own device-kind rule.

User presence: the apps only sign with the device key after Face ID / Touch ID
(the phone's key is stored behind biometrics; the Mac's is a Secure Enclave
key with .userPresence). The broker cannot see that, so a mutation's real
guarantee is "signed by a paired device's key", the same as an approval.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from agent_auth import sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes
from agent_auth.approvals.devices import Device
from agent_auth.approvals.models import SealedText
from agent_auth.admin_api.models import AdminCall, AdminResult, SignedAdminCall, SignedAdminResult, signable

_NONCE_LOCK = threading.Lock()

MAX_SKEW_S = 120
MAX_WINDOW_S = 300
MAX_SESSION_S = 15 * 60
MAX_SESSIONS_PER_DEVICE = 4
CLEAR_OPS = frozenset({"session.open"})
# Bumped when ops are added or change shape, so an app can tell what a broker supports.
ADMIN_OPS_VERSION = 1


class Scope(str, Enum):
    READ = "read"  # labels and metadata only; allowed under a read session
    WRITE = "write"  # changes something; needs the device key on this very call


class AdminError(Exception):
    """An answer the caller gets as {ok: false, error: {code, message}}."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Ctx:
    """Who is calling and how. Handlers use it to audit and to refuse by device kind."""

    device: Device
    transport: str  # "relay" | "local"
    call_id: str
    session: str | None
    api: "AdminAPI"

    @property
    def device_id(self) -> str:
        return self.device.device_id

    @property
    def kind(self) -> str:
        return self.device.kind


Handler = Callable[[Any, dict, Ctx], dict]


@dataclass(frozen=True)
class Op:
    name: str
    scope: Scope
    handler: Handler
    kinds: frozenset[str] | None = None  # device kinds allowed; None = any
    summary: str = ""
    # Only the owner (DeviceRegistry.owner_id) may run it. For ops that widen
    # what the broker allows: any approver may tighten, lock and revoke, but a
    # second phone or a Mac paired later does not get to add approvers, lift
    # a lockout or relax a site's rules on its own.
    owner: bool = False


REGISTRY: dict[str, Op] = {}


def require_owner(broker, ctx: "Ctx", what: str) -> None:
    """Refuse unless the caller is the owner. For ops where it depends on the arguments."""
    if ctx.device_id != broker.devices.owner_id():
        raise AdminError("owner_only", f"only the first approver paired with this computer can {what}")


def op(name: str, scope: Scope, *, kinds: tuple[str, ...] | None = None, summary: str = "", owner: bool = False):
    """Register a handler: handler(broker, args, ctx) -> dict. Raise AdminError to refuse."""

    def wrap(fn: Handler) -> Handler:
        if name in REGISTRY:
            raise RuntimeError(f"admin op {name!r} registered twice")
        REGISTRY[name] = Op(
            name, scope, fn, frozenset(kinds) if kinds else None, summary or (fn.__doc__ or "").strip().split("\n")[0], owner
        )
        return fn

    return wrap


@dataclass
class ReadSession:
    id: str
    device_id: str
    read_key: str
    expires_at: int


@dataclass
class AdminAPI:
    broker: Any  # agent_auth.state.Broker
    home: Path
    clock: Callable[[], float] = time.time
    sessions: dict[str, ReadSession] = field(default_factory=dict)

    def __post_init__(self) -> None:
        from agent_auth.state import load_transport_key

        self._transport_key: ec.EllipticCurvePrivateKey = load_transport_key(self.home)
        self._seen_path = self.home / "admin_seen.json"
        self._sessions_path = self.home / "admin_sessions.json"
        self._sessions_lock = threading.Lock()
        self._load_sessions()

    # -- public ----------------------------------------------------------

    @property
    def transport_key(self) -> str:
        return signing.public_key_b64u(self._transport_key)

    def dispatch(self, raw: dict | str | bytes, transport: str) -> dict:
        """Verify and run one call. Returns a SignedAdminResult as JSON, or raises AdminError
        when the envelope is too broken to know whom to answer."""
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
            signed = SignedAdminCall.model_validate(data)
        except (ValueError, ValidationError) as e:
            raise AdminError("malformed", "not an admin call") from e
        call = signed.call
        try:
            ctx, admin_op, args = self._admit(signed, transport)
            data_out = admin_op.handler(self.broker, args, ctx)
            if admin_op.scope is Scope.WRITE or admin_op.name == "session.open":
                self.broker.audit.append(f"admin.{admin_op.name}", device_id=ctx.device_id, transport=transport, ok=True)
            body = {"ok": True, "data": data_out}
        except AdminError as e:
            body = {"ok": False, "error": {"code": e.code, "message": e.message}}
            if e.code not in ("malformed", "replay", "expired", "unknown_device", "bad_signature"):
                self.broker.audit.append("admin.refused", device_id=call.device_id, code=e.code, transport=transport)
        return self._answer(call, body).model_dump(mode="json")

    def refuse(self, raw: dict | str | bytes, code: str, message: str) -> dict:
        """An error answer to a call, for when its real answer cannot be delivered (too big for the relay).

        Sealed and signed like any answer. The call was already admitted by
        `dispatch`, so nothing is checked again here.
        """
        try:
            data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
            call = SignedAdminCall.model_validate(data).call
        except (ValueError, ValidationError) as e:
            raise AdminError("malformed", "not an admin call") from e
        return self._answer(call, {"ok": False, "error": {"code": code, "message": message}}).model_dump(mode="json")

    # -- checks ----------------------------------------------------------

    def _admit(self, signed: SignedAdminCall, transport: str) -> tuple[Ctx, Op, dict]:
        call = signed.call
        now = int(self.clock())
        if call.broker_id != self.broker.broker_id:
            raise AdminError("wrong_broker", "this call is for another computer")
        if abs(call.issued_at - now) > MAX_SKEW_S:
            raise AdminError("expired", "call time is too far from the computer's clock")
        if call.expires_at <= now or call.expires_at - call.issued_at > MAX_WINDOW_S:
            raise AdminError("expired", "call has expired")
        device = self.broker.devices.get(call.device_id)
        if device is None:
            waiting = getattr(self.broker.devices, "known", lambda _: None)(call.device_id)
            # Said only to the device itself (its own key signed this), so a
            # stranger cannot use it to learn which ids are waiting.
            if (
                waiting is not None
                and not getattr(waiting, "removed", False)
                and call.session is None
                and signing.verify(waiting.public_key, signable(call), signed.sig)
            ):
                raise AdminError(
                    "not_confirmed",
                    "this device is paired but not an approver yet: confirm it with a phone that already approves "
                    f"(on the computer: agent-auth devices --grant {call.device_id})",
                )
            raise AdminError("unknown_device", "this device is not paired with this computer")

        if call.session is not None:
            session = self._session(call.session, device.device_id)
            signer = session.read_key
        else:
            session = None
            signer = device.public_key
        if not signing.verify(signer, signable(call), signed.sig):
            raise AdminError("bad_signature", "signature does not verify")
        # Only after the signature: an unsigned call must not use up an id.
        self._use_nonce(call.id, call.expires_at + MAX_SKEW_S)

        op_name, args = self._open(call)
        admin_op = REGISTRY.get(op_name)
        if admin_op is None:
            raise AdminError("unknown_op", f"unknown op {op_name!r}")
        if call.op is not None and op_name not in CLEAR_OPS:
            raise AdminError("must_seal", f"{op_name} must be sealed to the transport key")
        if session is not None and admin_op.scope is not Scope.READ:
            raise AdminError("needs_presence", f"{op_name} changes something; sign it with the device key")
        if admin_op.kinds is not None and device.kind not in admin_op.kinds:
            raise AdminError("wrong_kind", f"{op_name} is not allowed from a {device.kind}")
        if admin_op.owner and device.device_id != self.broker.devices.owner_id():
            raise AdminError(
                "owner_only",
                "only the first approver paired with this computer can do this",
            )
        return Ctx(device, transport, call.id, call.session, self), admin_op, args

    def _open(self, call: AdminCall) -> tuple[str, dict]:
        if call.payload is not None:
            if call.op is not None or call.args is not None:
                raise AdminError("malformed", "both a sealed payload and a clear op")
            try:
                plain = sealed.open_box(
                    self._transport_key,
                    sealed.SealedBox(epk=call.payload.epk, ct=call.payload.ct),
                    sealed.admin_call_info(call.id),
                )
                inner = json.loads(plain)
            except (sealed.OpenError, ValueError) as e:
                raise AdminError("bad_payload", "sealed payload did not open") from e
            if not isinstance(inner, dict) or not isinstance(inner.get("op"), str) or not isinstance(inner.get("args", {}), dict):
                raise AdminError("bad_payload", "payload is not {op, args}")
            return inner["op"], inner.get("args", {})
        if call.op is None:
            raise AdminError("malformed", "no op")
        return call.op, call.args or {}

    def _session(self, session_id: str, device_id: str) -> ReadSession:
        now = int(self.clock())
        with self._sessions_lock:
            for sid in [s for s, v in self.sessions.items() if v.expires_at <= now]:
                self.sessions.pop(sid, None)
        session = self.sessions.get(session_id)
        if session is None or session.device_id != device_id:
            raise AdminError("session_expired", "read session has ended; open a new one")
        return session

    def _use_nonce(self, call_id: str, keep_until: int) -> None:
        # Admission must be one step: two copies of a call arriving together
        # (the loopback route and the relay consumer run in worker threads,
        # and the CLI is another process) must not both pass. A thread lock
        # covers this process, an flock on the file every process.
        import fcntl

        with _NONCE_LOCK:
            fd = os.open(self._seen_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                with os.fdopen(os.dup(fd), "r") as f:
                    raw = f.read()
                try:
                    seen = json.loads(raw) if raw else {}
                except ValueError:
                    seen = {}
                now = int(self.clock())
                seen = {k: v for k, v in seen.items() if isinstance(v, int) and v > now}
                if call_id in seen:
                    raise AdminError("replay", "this call was already used")
                seen[call_id] = keep_until
                data = json.dumps(seen).encode()
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                os.write(fd, data)
                os.fsync(fd)
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)  # releases the flock

    # -- answer ----------------------------------------------------------

    def _answer(self, call: AdminCall, body: dict) -> SignedAdminResult:
        try:
            box = sealed.seal(call.reply_key, canonical_bytes(body), sealed.admin_result_info(call.id))
        except Exception as e:  # a reply key that is not a P-256 point
            raise AdminError("malformed", "reply_key is not a P-256 public key") from e
        result = AdminResult(
            call_id=call.id,
            broker_id=self.broker.broker_id,
            issued_at=int(self.clock()),
            box=SealedText(epk=box.epk, ct=box.ct),
        )
        return SignedAdminResult(result=result, sig=signing.sign(self.broker.key, signable(result)))

    # -- sessions (used by the session.open op) ------------------------------

    # Kept on disk so an upgrade or a crash does not ask for Face ID again. The
    # file holds public keys: reading it lets nobody make a call.

    def _load_sessions(self) -> None:
        try:
            rows = json.loads(self._sessions_path.read_text())
            now = int(self.clock())
            loaded = [ReadSession(str(r["id"]), str(r["device_id"]), str(r["read_key"]), int(r["expires_at"])) for r in rows]
            self.sessions.update({s.id: s for s in loaded if now < s.expires_at <= now + MAX_SESSION_S})
        except (OSError, ValueError, TypeError, KeyError):
            pass  # none, or unusable: the apps open new ones

    def _save_sessions(self) -> None:
        from agent_auth.files import write_private

        try:
            write_private(self._sessions_path, json.dumps([vars(s) for s in list(self.sessions.values())]))
        except OSError:
            pass  # a full disk costs a Face ID after the next restart, nothing more

    def open_session(self, device_id: str, read_key: str, ttl_s: int) -> ReadSession:
        signing.load_public_key(read_key)  # raises on a bad point
        now = int(self.clock())
        session = ReadSession("rs_" + secrets.token_urlsafe(12), device_id, read_key, now + max(30, min(ttl_s, MAX_SESSION_S)))
        with self._sessions_lock:
            mine = sorted((s for s in self.sessions.values() if s.device_id == device_id), key=lambda s: s.expires_at)
            for old in mine[: max(0, len(mine) - MAX_SESSIONS_PER_DEVICE + 1)]:
                self.sessions.pop(old.id, None)
            self.sessions[session.id] = session
            self._save_sessions()
        return session

    def end_sessions(self, device_id: str) -> None:
        with self._sessions_lock:
            for sid in [s for s, v in self.sessions.items() if v.device_id == device_id]:
                self.sessions.pop(sid, None)
            self._save_sessions()


_instances: dict[int, AdminAPI] = {}


def admin_for(broker) -> AdminAPI:
    """One AdminAPI per broker object (so read sessions persist across calls in a process)."""
    api = _instances.get(id(broker))
    if api is None or api.broker is not broker:
        from agent_auth import ensure_home

        api = AdminAPI(broker, broker.home or ensure_home())
        _instances[id(broker)] = api
    return api

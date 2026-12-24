"""Builds the broker's long-lived objects from ~/.agent-auth.

Files (all 0600, all local):
  broker.json      broker id
  broker_key.pem   P-256 key that signs approval requests   TODO: OS keystore
  devices.json     paired phones and their public keys
  relay.json       relay URL, mailbox id and tokens (set by `agent-auth pair`)
  vault.json       encrypted secrets; their keys are sealed to the phone, not stored here
  policy.toml      per-site rules, written by the human
  audit.jsonl      hash-chained log
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import HOME, ensure_home
from agent_auth.approvals import ask_page, signing
from agent_auth.approvals.channels.base import ApprovalChannel
from agent_auth.approvals.channels.relay import RelayChannel
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.agent_fill import AgentFills
from agent_auth.approvals.fill import BrowserFills
from agent_auth.approvals.handover import Handovers
from agent_auth.approvals.accounts import DefaultAccounts
from agent_auth.approvals.links import Links
from agent_auth.approvals.service import ApprovalService
from agent_auth.approvals.turned_away import TurnedAway
from agent_auth.audit.log import AuditLog
from agent_auth.auth.orchestrator import Orchestrator
from agent_auth.policy.engine import PolicyEngine
from agent_auth.policy.budget import PromptBudget
from agent_auth.policy.lockout import Lockout
from agent_auth.vault.base import Vault
from agent_auth.vault.local import LocalVault


@dataclass
class Broker:
    broker_id: str
    key: ec.EllipticCurvePrivateKey
    devices: DeviceRegistry
    audit: AuditLog
    policy: PolicyEngine
    vault: Vault
    approvals: ApprovalService
    orchestrator: Orchestrator
    fills: BrowserFills
    agent_fills: AgentFills
    handovers: Handovers
    home: Path | None = None
    lockout: Lockout | None = None
    budget: PromptBudget | None = None
    links: Links | None = None
    defaults: DefaultAccounts | None = None
    turned_away: TurnedAway | None = None  # sites that do not take a sign-in made in our own browser (approvals/turned_away.py)
    page_budget: PromptBudget | None = None  # what the sign-in page may ask, within that (approvals/ask_page.py)


def _private(path: Path, data: bytes) -> None:
    from agent_auth.files import write_private

    write_private(path, data)


def load_identity(home: Path) -> tuple[str, ec.EllipticCurvePrivateKey]:
    from agent_auth.files import locked

    id_path, key_path = home / "broker.json", home / "broker_key.pem"
    # Under a lock: the daemon and `agent-auth pair` can both be first. Each
    # would make an identity, and a phone paired with one of them would refuse
    # everything the other signs.
    with locked(id_path):
        return _identity(id_path, key_path)


def _identity(id_path: Path, key_path: Path) -> tuple[str, ec.EllipticCurvePrivateKey]:
    if id_path.exists() and key_path.exists():
        return json.loads(id_path.read_text())["broker_id"], signing.private_key_from_pem(key_path.read_bytes())
    broker_id = "brk_" + secrets.token_urlsafe(9)
    key = signing.generate_private_key()
    _private(id_path, json.dumps({"broker_id": broker_id}).encode())
    _private(key_path, signing.private_key_to_pem(key))
    return broker_id, key


def load_transport_key(home: Path) -> ec.EllipticCurvePrivateKey:
    """The broker's encryption key: admin calls and secrets sent to the broker are sealed to it.

    Separate from the signing key in broker_key.pem, for the same reason the
    phone has two keys: one key, one job.
    """
    from agent_auth.files import locked

    path = home / "broker_transport_key.pem"
    with locked(path):
        if path.exists():
            return signing.private_key_from_pem(path.read_bytes())
        key = signing.generate_private_key()
        _private(path, signing.private_key_to_pem(key))
        return key


def load_relay_config(home: Path) -> dict | None:
    path = home / "relay.json"
    return json.loads(path.read_text()) if path.exists() else None


def save_relay_config(home: Path, config: dict) -> None:
    _private(home / "relay.json", json.dumps(config, indent=2).encode())


class _CurrentRelay:
    """The relay channel for relay.json as it is now.

    `agent-auth pair` writes that file while the daemon is running. Reading it
    again when it changes means a newly paired phone is asked at the next
    login, with no restart; in separate-user mode a restart would take sudo.
    """

    def __init__(self, home: Path):
        self._path = home / "relay.json"
        self._seen: tuple[int, int] | None = None
        self._channels: list[ApprovalChannel] = []

    def __call__(self) -> list[ApprovalChannel]:
        try:
            st = self._path.stat()
            now = (st.st_mtime_ns, st.st_size)
        except OSError:
            now = None
        if now != self._seen:
            self._seen = now
            relay = load_relay_config(self._path.parent) if now else None
            self._channels = (
                [RelayChannel(relay.get("local_url") or relay["base_url"], relay["mailbox_id"], relay["broker_token"], kept=self._path.parent / "on-the-phone.json")] if relay else []
            )
        return self._channels


def load_broker(home: Path | None = None, *, vault: Vault | None = None) -> Broker:
    home = home or ensure_home()
    broker_id, key = load_identity(home)
    devices = DeviceRegistry(home / "devices.json")
    audit = AuditLog(home / "audit.jsonl")
    policy = PolicyEngine.following(home / "policy.toml")
    vault = vault or LocalVault(home / "vault.json", devices, policy.may_approve)

    channels = _CurrentRelay(home)

    lockout = Lockout(home / "lockout.json")
    budget = PromptBudget(home / "prompts.json", quiet_s=lambda: policy.unanswered_wait_s)
    page_budget = PromptBudget(
        home / "page-prompts.json", quiet_s=lambda: ask_page.DENY_QUIET_S, max_short=ask_page.MAX_SHORT, max_long=ask_page.MAX_LONG,
        quiet_because="the last request for this site from this page was denied",
    )
    answer_within_s = lambda: policy.answer_within_s  # noqa: E731 (asked each time: the owner can change it)
    approvals = ApprovalService(
        broker_id=broker_id,
        key=key,
        devices=devices,
        channels=channels,
        audit=audit,
        may_approve=policy.may_approve,
        locked=lockout.locked,
        budget=budget,
        answer_within_s=answer_within_s,
    )
    links = Links(home / "links.json", audit)
    orchestrator = Orchestrator(vault=vault, policy=policy, approvals=approvals, audit=audit, links=links)
    agent_fills = AgentFills(home / "agent-fill-blocked.json", audit, answer_within_s=answer_within_s)
    fills = BrowserFills(
        broker_id=broker_id,
        key=key,
        devices=devices,
        channels=channels,
        audit=audit,
        may_approve=policy.may_approve,
        on_never=agent_fills.block,
        locked=lockout.locked,
        budget=budget,
        answer_within_s=answer_within_s,
    )
    handovers = Handovers(
        broker_id=broker_id,
        key=key,
        devices=devices,
        channels=channels,
        audit=audit,
        may_approve=policy.may_approve,
        on_never=agent_fills.block,
        locked=lockout.locked,
        budget=budget,
        answer_within_s=answer_within_s,
    )
    return Broker(broker_id, key, devices, audit, policy, vault, approvals, orchestrator, fills, agent_fills, handovers, home, lockout, budget, links,
                  DefaultAccounts(home / "default-accounts.json", vault.accounts, audit), TurnedAway(home / "turned-away.json"), page_budget)


__all__ = ["Broker", "HOME", "load_broker", "load_identity", "load_transport_key", "load_relay_config", "save_relay_config"]

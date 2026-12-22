"""Enclave mode: the agent's passkey is held by an approver, which signs each time.

Opt-in, per passkey (`agent-auth passkey add --enclave <approver>`). The
default stays vault mode (auth/passkey.py), where the key is sealed in the
vault and loaded into Chrome's virtual authenticator after an approval.

Compared with vault mode:

  * The private key is generated inside the approver's Secure Enclave and can
    never be read out, by the broker, by the app, or by anyone with the vault.
    A compromised broker can at most get the signatures you approve, one
    challenge at a time; it can never take the key away and use it later.
  * The approver must be online for every sign-in, and approves each one with
    a biometric. No standing grants: a signature answers one challenge only.
  * The key cannot be backed up or moved. Each approver enrols its own, and
    losing the approver means enrolling again on the site.

The approval request carries the ceremony (rp_id and the exact clientDataJSON),
so the approval and the signature are one signed exchange. Everything the
approver sends back is checked here before the page sees it.
"""

from __future__ import annotations

from typing import Any

from agent_auth.approvals.models import AgentInfo, Method, WebAuthnOp, WebAuthnRequest
from agent_auth.approvals.service import ApprovalError, ApprovalService
from agent_auth.policy.budget import MAX_ANSWER_WITHIN_S
from agent_auth.audit.log import AuditLog
from agent_auth.auth.webauthn_bridge import WebAuthnBridge, WebAuthnCall
from agent_auth.vault.base import EnclavePasskey
from agent_auth import webauthn as wa

NOT_ALLOWED = ("NotAllowedError", "The operation either timed out or was not allowed.")


class EnclaveRefused(Exception):
    """The ceremony cannot go ahead. The message is safe to show the agent."""


def rp_id_matches(rp_id: str, origin: str) -> bool:
    from agent_auth.auth.passkey import rp_id_matches as match

    return match(rp_id, origin)


def _host(origin: str) -> str:
    from urllib.parse import urlsplit

    return (urlsplit(origin).hostname or "").lower()


def _approval_timeout(options: dict) -> float | None:
    # The page gives up after its own timeout; asking for longer is pointless.
    page_ms = options.get("timeout") or 0
    if isinstance(page_ms, int) and page_ms > 0:
        return float(max(20, min(MAX_ANSWER_WITHIN_S, page_ms // 1000 - 5)))
    return None  # as long as the owner set


def _ids(entries: Any) -> list[str]:
    return [c["id"] for c in entries if isinstance(c, dict) and isinstance(c.get("id"), str)] if isinstance(entries, list) else []


async def answer_get(
    bridge: WebAuthnBridge,
    call: WebAuthnCall,
    *,
    origin: str,
    account: str,
    passkeys: list[EnclavePasskey],
    approvals: ApprovalService,
    agent: AgentInfo,
    reason: str,
) -> None:
    """Sign the page's challenge with a key on the approver, or refuse the page.

    Raises EnclaveRefused or ApprovalError; the page is told no in both cases.
    """
    try:
        if call.origin != origin:
            raise EnclaveRefused(f"the passkey request came from {call.origin}, not {origin}")
        rp_id = (call.options.get("rpId") or _host(origin)).lower()
        if not rp_id_matches(rp_id, origin):
            raise EnclaveRefused(f"the page asked for a passkey for {rp_id}, which {origin} may not use")
        allowed = set(_ids(call.options.get("allowCredentials")))
        usable = [p for p in passkeys if p.rp_id == rp_id and (not allowed or p.credential_id in allowed)]
        if not usable:
            raise EnclaveRefused("the site did not ask for the agent's passkey")
        # One approver per request: the one holding the first matching key.
        holder = usable[0].holder
        mine = {p.credential_id: p for p in usable if p.holder == holder}
        try:
            client_data = wa.client_data_json("webauthn.get", str(call.options.get("challenge", "")), origin)
        except wa.WebAuthnError as e:
            raise EnclaveRefused(f"the page's passkey request is unusable: {e}") from e

        grant = await approvals.request(
            origin=origin,
            account=account,
            methods=[Method.PASSKEY],
            agent=agent,
            reason=reason,
            webauthn=WebAuthnRequest(
                op=WebAuthnOp.GET,
                device_id=holder,
                rp_id=rp_id,
                client_data_json=wa.b64u(client_data),
                credential_ids=sorted(mine),
            ),
            timeout_s=_approval_timeout(call.options),
        )
        result = grant.webauthn
        passkey = mine.get(result.credential_id) if result else None
        if result is None or passkey is None:
            raise EnclaveRefused("the approver answered with a passkey it was not asked for")
        auth_data = wa.unb64u(result.authenticator_data)
        try:
            wa.check_auth_data(wa.parse_auth_data(auth_data), rp_id, creating=False)
            # Checked here, before the page sees it, so a faulty or lying
            # approver shows up as a clear failure rather than a site error.
            wa.verify_assertion(wa.unb64u(passkey.public_key), auth_data, client_data, wa.unb64u(result.signature))
        except wa.WebAuthnError as e:
            raise EnclaveRefused(f"the approver's passkey answer was rejected: {e}") from e
    except (EnclaveRefused, ApprovalError):
        await bridge.reject(call, *NOT_ALLOWED)
        raise

    delivered = await bridge.resolve(
        call,
        {
            "kind": "get",
            "id": passkey.credential_id,
            "rawId": passkey.credential_id,
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": wa.b64u(client_data),
                "authenticatorData": result.authenticator_data,
                "signature": result.signature,
                "userHandle": passkey.user_handle,
            },
        },
    )
    if not delivered:
        # The page cancelled the request (or navigated) while the approver was
        # signing. The signature answers that challenge only, so it is spent.
        raise EnclaveRefused("the page withdrew its passkey request before the approval arrived")


async def answer_create(
    bridge: WebAuthnBridge,
    call: WebAuthnCall,
    *,
    origin: str,
    account: str,
    holder: str,
    existing: list[EnclavePasskey],
    approvals: ApprovalService,
    agent: AgentInfo,
    reason: str,
) -> EnclavePasskey:
    """Have `holder` make a new key for the page's registration, and return its public record."""
    try:
        if call.origin != origin:
            raise EnclaveRefused(f"the registration came from {call.origin}, not {origin}")
        rp = call.options.get("rp") if isinstance(call.options.get("rp"), dict) else {}
        rp_id = (rp.get("id") or _host(origin)).lower()
        if not rp_id_matches(rp_id, origin):
            raise EnclaveRefused(f"the page tried to register a passkey for {rp_id}, which {origin} may not use")
        algs = [p.get("alg") for p in call.options.get("pubKeyCredParams") or [] if isinstance(p, dict)]
        if algs and wa.ES256 not in algs:
            await bridge.reject(call, "NotSupportedError", "The authenticator only supports ES256.")
            raise EnclaveRefused("the site does not accept P-256 passkeys, the only kind a Secure Enclave makes")
        if set(_ids(call.options.get("excludeCredentials"))) & {p.credential_id for p in existing if p.holder == holder}:
            await bridge.reject(call, "InvalidStateError", "The authenticator already holds a passkey for this account.")
            raise EnclaveRefused("that approver already holds a passkey for this account on the site")
        user = call.options.get("user") if isinstance(call.options.get("user"), dict) else {}
        user_handle = str(user.get("id", ""))
        user_name = str(user.get("name", ""))[:256]
        if not user_handle:
            raise EnclaveRefused("the site's registration names no user")
        try:
            client_data = wa.client_data_json("webauthn.create", str(call.options.get("challenge", "")), origin)
            wa.unb64u(user_handle)
        except wa.WebAuthnError as e:
            raise EnclaveRefused(f"the page's registration is unusable: {e}") from e

        grant = await approvals.request(
            origin=origin,
            account=account,
            methods=[Method.PASSKEY],
            agent=agent,
            reason=reason,
            webauthn=WebAuthnRequest(
                op=WebAuthnOp.CREATE,
                device_id=holder,
                rp_id=rp_id,
                client_data_json=wa.b64u(client_data),
                user_name=user_name,
            ),
            timeout_s=_approval_timeout(call.options),
        )
        result = grant.webauthn
        if result is None:
            raise EnclaveRefused("the approver did not return a new passkey")
        auth_data = wa.unb64u(result.authenticator_data)
        try:
            parsed = wa.parse_auth_data(auth_data)
            wa.check_auth_data(parsed, rp_id, creating=True)
            if parsed.credential_id != wa.unb64u(result.credential_id):
                raise wa.WebAuthnError("credential id differs from the one in the authenticator data")
            if parsed.public_point != wa.unb64u(result.public_key):
                raise wa.WebAuthnError("public key differs from the one in the authenticator data")
            spki = wa.spki_der(parsed.public_point)
        except (wa.WebAuthnError, ValueError) as e:
            raise EnclaveRefused(f"the approver's new passkey was rejected: {e}") from e
    except (EnclaveRefused, ApprovalError):
        await bridge.reject(call, *NOT_ALLOWED)  # ignored if already refused above
        raise

    passkey = EnclavePasskey(
        credential_id=result.credential_id,
        rp_id=rp_id,
        user_handle=user_handle,
        holder=holder,
        public_key=result.public_key,
        user_name=user_name,
    )
    delivered = await bridge.resolve(
        call,
        {
            "kind": "create",
            "id": passkey.credential_id,
            "rawId": passkey.credential_id,
            "clientExtensionResults": {"credProps": {"rk": True}},
            "response": {
                "clientDataJSON": wa.b64u(client_data),
                "attestationObject": wa.b64u(wa.attestation_object(auth_data)),
                "authenticatorData": result.authenticator_data,
                "publicKey": wa.b64u(spki),
                "publicKeyAlgorithm": wa.ES256,
                "transports": ["internal"],
            },
        },
    )
    if not delivered:
        # The site never received the new key, so nothing points at it. The
        # approver keeps an unused key; it can be deleted there.
        raise EnclaveRefused("the page withdrew its registration before the approval arrived; nothing was stored")
    return passkey


async def enrol(
    page: Any,
    *,
    origin: str,
    account: str,
    holder: str,
    existing: list[EnclavePasskey],
    approvals: ApprovalService,
    audit: AuditLog,
    wait_s: float,
) -> EnclavePasskey | None:
    """Wait for the person to press the site's "add a passkey" button, then have `holder` make the key."""
    async with WebAuthnBridge(page) as bridge:
        call = await bridge.next_call(wait_s, "create")
        if call is None:
            return None
        passkey = await answer_create(
            bridge,
            call,
            origin=origin,
            account=account,
            holder=holder,
            existing=existing,
            approvals=approvals,
            agent=AgentInfo(client="agent-auth", session="passkey-enrolment"),
            reason="Create the agent's passkey for this site, held on this approver",
        )
        audit.append("passkey.enclave_created", origin=origin, account=account, rp_id=passkey.rp_id, holder=holder)
        # Give the page a moment to send the new key to the site before the
        # bridge is removed; the registration itself is already answered.
        await page.wait_for_timeout(1500)
        return passkey

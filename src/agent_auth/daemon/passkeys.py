"""Passkeys: signing with one for the page in the user's Chrome, and making a new one for a session."""

from __future__ import annotations

from fastapi import HTTPException, Request
from pydantic import BaseModel

from agent_auth.daemon import browsing, callers, core, logins


class PasskeyAskIn(BaseModel):
    url: str
    agent_request: str
    challenge: str
    rp_id: str
    allow: list[str] = []
    page: str = ""  # the path of the page that asks
    tab_title: str = ""


@core.app.post("/browser/passkey")
async def browser_passkey(body: PasskeyAskIn, request: Request):
    return await callers._while_chrome_waits(request, body.agent_request, _browser_passkey(body))


async def _browser_passkey(body: PasskeyAskIn):
    """The extension bringing the page's passkey question. Answers with a signed assertion, or why not."""
    from agent_auth.approvals.agent_fill import AgentFillRefused
    from agent_auth.approvals.models import AgentInfo, Method
    from agent_auth.approvals.service import ApprovalDenied, ApprovalError
    from agent_auth.auth.passkey import rp_id_matches
    from agent_auth.auth.webauthn import WebAuthnError, assertion, credential_id_b64u

    origin, site = logins._fill_site(body.url)
    broker = core._broker()
    if not site.fill_in_browser or not site.agent_fill or not site.allows(Method.PASSKEY):
        return {"status": "off", "detail": f"passkeys for the agent are off for {origin}"}
    try:
        wish = broker.agent_fills.claim_kind(body.agent_request, origin, "passkey")
    except AgentFillRefused as e:
        return {"status": e.status, "detail": str(e)}

    def ended(status: str, detail: str) -> dict:
        broker.agent_fills.finish(wish.id, status, detail)
        return {"status": status, "detail": detail}

    rp_id = body.rp_id.lower().strip(".")
    if not rp_id_matches(rp_id, origin):
        return ended("rejected", f"the page asked for a passkey for {rp_id}, which is not {origin}'s to ask for")
    account = next((a for a in broker.vault.accounts(origin) if a.label == wish.account), None)
    if account is None or rp_id not in account.passkey_rp_ids:
        return ended("refused", f"no agent passkey for {rp_id} is stored for {origin} [{wish.account}]")

    came = (
        "Asked from the agent-auth page in your own Chrome, by an agent or by someone there."
        if wish.asked_on
        else "Asked by the agent, for a page in your own Chrome."
    )
    where = logins._page_note(origin, origin + body.page if body.page else wish.url, "", in_a_tab=True)
    tab = f" The page calls itself “{body.tab_title[:80]}”." if body.tab_title else ""
    try:
        keys = broker.vault.key_requests(origin, account.label, [Method.PASSKEY])
        # Always the phone, never an earlier grant, and never a lasting one:
        # like a fill, each passkey into the person's Chrome is its own Approve.
        grant = await broker.approvals.request(
            origin=origin,
            account=account.label,
            methods=[Method.PASSKEY],
            agent=AgentInfo(client="chrome-extension", session="your-chrome"),
            reason=f"{where} {came}{tab} The agent says: {wish.reason}".strip()[:360],
            max_ttl_s=0,
            keys=keys,
            also_from=callers._page_budget(wish),
        )
    except ApprovalDenied as e:
        return ended("denied", str(e))
    except ApprovalError as e:
        return ended("unavailable", str(e))
    try:
        unlocked = broker.vault.unlock(origin, account.label, [Method.PASSKEY], grant.keys)
        allow = set(body.allow)
        creds = [c for c in unlocked.passkeys if c.rp_id == rp_id and (not allow or credential_id_b64u(c) in allow)]
        if not creds:
            return ended("refused", "the page asked for a passkey other than the agent's")
        cred = creds[0]
        # Recorded before signing, for the reason given in auth/passkey.py: the vault must never be behind.
        count = cred.sign_count + 1
        broker.vault.bump_sign_count(cred.credential_id, count)
        signed = assertion(cred, origin=origin, rp_id=rp_id, challenge_b64u=body.challenge, sign_count=count)
    except WebAuthnError as e:
        return ended("rejected", str(e))
    except Exception as e:
        return ended("failed", f"could not sign: {type(e).__name__}")
    finally:
        grant.keys.clear()
    broker.audit.append("passkey.signed", origin=origin, account=account.label, rp_id=rp_id, asked_by="agent")
    # Not a secret: good for this page's challenge, on this site, once.
    return {"status": "approved", "credential": signed}


class EnrolIn(BaseModel):
    url: str
    account: str = "default"
    wait_s: int = 120
    # Enclave mode: the approver (device id or name) that makes and keeps the
    # key. Empty means the default, vault mode.
    enclave: str = ""


@core.app.post("/sessions/{name}/passkey")
async def enrol_passkey(name: str, body: EnrolIn):
    """Capture a passkey the human registers for the agent, and store it in the vault.

    The human does the registering: they must already be signed in and they
    press the site's own "add a passkey" button in the window this opens. For
    that one page, Chrome's built-in software authenticator answers instead of
    Touch ID or a security key, and the new key goes into the vault sealed to
    the paired approvers. Using it later still needs an approval.

    Reached by `agent-auth passkey add`, not by an MCP tool.
    """
    from agent_auth.auth.passkey import enroll, rp_id_matches
    from agent_auth.policy.engine import is_secure_origin, origin_of
    from agent_auth.vault.local import NoDevice

    name = browsing._check_name(name)
    try:
        origin = origin_of(body.url)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not is_secure_origin(origin):
        raise HTTPException(400, f"{origin} is not HTTPS; passkeys do not work there")
    if why := browsing._windows_unavailable():
        return {"status": "failed", "detail": f"{why} Registering a passkey needs that window."}

    holder = None
    if body.enclave:
        broker = core._broker()
        holder = next(
            (d for d in broker.devices.list() if body.enclave in (d.device_id, d.name)),
            None,
        )
        if holder is None:
            raise HTTPException(400, f"no paired approver is called {body.enclave!r}; see `agent-auth devices`")
        if not broker.policy.may_approve(holder, origin):
            raise HTTPException(400, f"policy does not accept {holder.name} as an approver for {origin}")

    with browsing._holding(name, "a passkey registration", secret=True):
        return await _enrol(name, origin, body, holder)


async def _enrol(name: str, origin: str, body: EnrolIn, holder) -> dict:
    from agent_auth.auth.passkey import enroll, rp_id_matches
    from agent_auth.vault.local import NoDevice

    ctx = await browsing._ctx_for(name, headless=False)
    page = await browsing._page_for(ctx, fresh=True)
    await browsing._goto(page, body.url)
    if holder is not None:
        return await _enrol_enclave(page, origin, body, holder)
    credential = await enroll(page, wait_ms=max(5, min(body.wait_s, 600)) * 1000)
    if credential is None:
        return {"status": "timeout", "detail": "no passkey was registered in the window before time ran out"}
    if not rp_id_matches(credential.rp_id, origin):
        # The page registered a key for some other site (an embedded identity
        # provider, say). Storing it under this origin would be wrong.
        return {"status": "failed", "detail": f"the passkey was registered for {credential.rp_id}, not for {origin}"}
    broker = core._broker()
    try:
        broker.vault.save_passkey(origin, body.account, credential)
    except NoDevice as e:
        return {"status": "failed", "detail": str(e)}
    broker.audit.append("vault.added", origin=origin, account=body.account, kinds=["passkey"], rp_id=credential.rp_id)
    return {"status": "stored", "detail": f"passkey for {credential.rp_id} stored as {origin} [{body.account}]"}


async def _enrol_enclave(page, origin: str, body: EnrolIn, holder) -> dict:
    """Enclave mode: the approver makes the key and keeps it; the vault records only its public half."""
    from agent_auth.approvals.service import ApprovalError
    from agent_auth.auth.enclave_passkey import EnclaveRefused, enrol

    broker = core._broker()
    try:
        passkey = await enrol(
            page,
            origin=origin,
            account=body.account,
            holder=holder.device_id,
            existing=broker.vault.enclave_passkeys(origin, body.account),
            approvals=broker.approvals,
            audit=broker.audit,
            wait_s=max(5, min(body.wait_s, 600)),
        )
    except (EnclaveRefused, ApprovalError) as e:
        return {"status": "failed", "detail": str(e)}
    if passkey is None:
        return {"status": "timeout", "detail": "no passkey was registered in the window before time ran out"}
    broker.vault.save_enclave_passkey(origin, body.account, passkey)
    broker.audit.append(
        "vault.added", origin=origin, account=body.account, kinds=["passkey"], rp_id=passkey.rp_id, held_by=holder.device_id
    )
    return {
        "status": "stored",
        "detail": f"passkey for {passkey.rp_id} created on {holder.name} and recorded as {origin} [{body.account}]",
        "enclave": holder.name,
    }

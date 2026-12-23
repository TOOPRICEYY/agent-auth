"""Regenerate protocol/schemas and the broker-side test vector.

    python protocol/gen.py

The Python models are the source of truth for the wire format. This writes
their JSON Schemas, plus a signed request made with a fixed, public test key so
the phone's implementation can prove it verifies what the broker signs.
The phone-side vector (testvectors/device-v1.json) is written by
`GEN_VECTORS=1 npm test` in apps/mobile.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_auth import pairing, sealed
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import b64u_decode, b64u_encode, canonical_bytes, sha256_b64u
from agent_auth.approvals.models import (
    AgentInfo,
    ApprovalRequest,
    FillBrowser,
    FillRequest,
    Method,
    SignedDecision,
    SignedFillDecision,
    SignedFillRequest,
    NewDevice,
    SessionRequest,
    SignedRequest,
    SignedSessionDecision,
    SignedSessionRequest,
    SignedTransferDecision,
    SignedTransferRequest,
    TransferItem,
    TransferRequest,
    WebAuthnOp,
    WebAuthnRequest,
    WrappedKey,
)
from agent_auth import webauthn as wa

HERE = Path(__file__).parent
TEST_KEY = ec.derive_private_key(0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF, ec.SECP256R1())


def _fixed(first: int) -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    """A public, fixed key: 32 consecutive byte values starting at `first`."""
    raw = bytes(range(first, first + 32))
    return raw, ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())


# The phone's encryption key, the request's one-time reply key, and one vault
# item key. All public test values, so both languages can check every step.
DEVICE_ENC_RAW, DEVICE_ENC = _fixed(101)
REPLY_RAW, REPLY = _fixed(151)
NEW_DEVICE_RAW, NEW_DEVICE = _fixed(61)  # a second phone's encryption key
HANDOFF_BROKER_RAW, HANDOFF_BROKER = _fixed(11)  # the computer's one-time hand-off key
HANDOFF_PHONE_RAW, HANDOFF_PHONE = _fixed(171)  # the phone's one-time hand-off key
_, EPHEMERAL = _fixed(201)
BROWSER_RAW, BROWSER = _fixed(31)  # the Chrome extension's encryption key
BROWSER_PIN = bytes(range(90, 122))
_, SENDER = _fixed(11)  # the one-time key a session is sealed from
ITEM_KEY = bytes(range(32, 64))
ORIGIN = "https://github.com"
ACCOUNT = "work – “Gabriel”"  # non-ASCII on purpose


def main() -> None:
    from agent_auth import handoff

    for model in (
        SignedRequest,
        SignedDecision,
        SignedTransferRequest,
        SignedTransferDecision,  # includes the endorsement
        SignedFillRequest,
        SignedFillDecision,
        SignedSessionRequest,
        SignedSessionDecision,
        handoff.SignedHandoffRequest,
        handoff.SignedHandoffDecision,
    ):
        path = HERE / "schemas" / f"{model.__name__}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n")

    wrapped = sealed._seal(
        signing.public_key_b64u(DEVICE_ENC),
        ITEM_KEY,
        sealed.vault_key_info(ORIGIN, ACCOUNT, "itm_test"),
        EPHEMERAL,
        bytes(range(12)),
    )
    request = ApprovalRequest(
        id="req_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        account=ACCOUNT,
        methods=[Method.PASSWORD, Method.TOTP],
        agent=AgentInfo(client="claude-code", session="demo"),
        reason='Open a PR. He said: "ship it" \\ é 日本',
        max_ttl_s=3600,
        wants_otp=False,
        reply_key=signing.public_key_b64u(REPLY),
        keys=[
            WrappedKey(item="itm_test", device_id="dev_test", epk=wrapped.epk, ct=wrapped.ct),
            # Sealed to a second phone. dev_test must leave it alone.
            WrappedKey(item="itm_test", device_id="dev_other", epk=wrapped.epk, ct="AAAA"),
        ],
    )
    body = request.model_dump(mode="json")
    device = {
        "device_id": "dev_test",
        "name": "Test phone",
        "public_key": "BPUBLICKEY",
        "enc_public_key": signing.public_key_b64u(DEVICE_ENC),
        "kind": "phone",
        "machine_id": "",
    }
    secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTMyYnl0"
    new_device = NewDevice(device_id="dev_new", name="New phone", enc_public_key=signing.public_key_b64u(NEW_DEVICE))
    transfer = TransferRequest(
        kind="key_transfer",
        id="xfer_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_300,
        device_id="dev_test",
        new_device=new_device,
        items=[TransferItem(item="itm_test", origin=ORIGIN, account=ACCOUNT, epk=wrapped.epk, ct=wrapped.ct)],
    ).model_dump(mode="json")
    card = {
        "v": 1,
        "device_id": "dev_new",
        "name": "New phone",
        "public_key": "BPUBLICKEY",
        "enc_public_key": new_device.enc_public_key,
        "kind": "phone",
        "machine_id": "",
    }
    fill = FillRequest(
        kind="browser_fill",
        id="fill_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        account=ACCOUNT,
        methods=[Method.PASSWORD],
        browser=FillBrowser(
            enc_public_key=signing.public_key_b64u(BROWSER), nonce=b64u_encode(bytes(range(16))), code="4831"
        ),
        keys=[
            WrappedKey(item="itm_test", device_id="dev_test", epk=wrapped.epk, ct=wrapped.ct),
            WrappedKey(item="itm_test", device_id="dev_other", epk=wrapped.epk, ct="AAAA"),
        ],
    )
    agent_fill = fill.model_copy(
        update={
            "id": "fill_test_0002",
            "asked_by": "agent",
            "reason": "Signing in to read your invoices.",
            "tab_title": "Sign in – Example",
        }
    ).model_dump(mode="json")
    # Steps in the page's own words: boxes, ways to choose from, a wait. The agent's request is what they go on from.
    def step(n: int, **more) -> dict:
        base = {**agent_fill, "id": f"fill_test_000{n}", "methods": ["otp"], "wants_otp": True, "keys": [], "follows": True}
        return FillRequest(**{**base, **more}).model_dump(mode="json")

    asks = {
        "question": step(3, ask={"kind": "question", "says": "Verify it’s you\nAnswer both", "inputs": [
            {"id": "i0", "label": "First pet?", "secret": True}, {"id": "i1", "label": "Characters 2 and 5", "keyboard": "number", "max_length": 2}]}),
        "ways": step(4, ask={"kind": "ways", "says": "How should we send it?", "cut": True, "choices": [
            {"id": "c0", "label": "Text •••12 → Continue", "says": "Message rates may apply."}, {"id": "c1", "label": "E-Mail g•••@x.example → Continue"}]}),
        "wait": step(5, ask={"kind": "wait", "says": "Tap 47 in the app", "show": "47"}),
        "fields": step(6, fields={"differs": True, "parts": [{"what": "code", "label": "Kód"}, {"what": "button", "label": "Tovább"}]}),
        "sends_to": step(7, sends_to="https://auth.example.net"),
    }
    fill = fill.model_dump(mode="json")
    session = SessionRequest(
        kind="browser_session",
        id="sess_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        account=ACCOUNT,
        methods=[Method.PASSWORD, Method.TOTP],
        browser=FillBrowser(**fill["browser"]),
        reply_key=signing.public_key_b64u(REPLY),
        sender_key=signing.public_key_b64u(SENDER),
        keys=[
            WrappedKey(item="itm_test", device_id="dev_test", epk=wrapped.epk, ct=wrapped.ct),
            WrappedKey(item="itm_test", device_id="dev_other", epk=wrapped.epk, ct="AAAA"),
        ],
        asked_by="agent",
        asked_on="page",
        reason="Signing in to read your invoices.",
        tab_title="Sign in – Example",
    ).model_dump(mode="json")
    session_body = {
        "v": 1,
        "origin": ORIGIN,
        "landed": ORIGIN + "/home",
        "cookies": [
            {"name": "sid", "value": "s3ss10n – é", "domain": "github.com", "path": "/", "expires": -1,
             "httpOnly": True, "secure": True, "sameSite": "Lax"},
            {"name": "org", "value": "1", "domain": ".github.com", "path": "/", "expires": 1900000000,
             "httpOnly": False, "secure": True, "sameSite": "None"},
        ],
    }
    session_box = sealed._seal(
        session["browser"]["enc_public_key"],
        json.dumps(session_body, separators=(",", ":"), ensure_ascii=False).encode(),
        sealed.session_info(session["id"], ORIGIN),
        SENDER,
        bytes(range(40, 52)),
    )
    login = {"username": "gabriel", "password": "hunter2 – “quoted” 日本"}
    item_nonce = bytes(range(100, 112))
    item_ct = item_nonce + AESGCM(ITEM_KEY).encrypt(
        item_nonce, json.dumps(login).encode(), sealed.item_info(ORIGIN, ACCOUNT, "itm_test")
    )
    browser_card = {"v": 1, "name": "Chrome", "enc_public_key": fill["browser"]["enc_public_key"], "pin": b64u_encode(BROWSER_PIN)}
    vector = {
        "note": "Every key in this file is a fixed, public test value. Never use them for anything.",
        "broker_public_key": signing.public_key_b64u(TEST_KEY),
        "request": body,
        "canonical": canonical_bytes(body).decode(),
        "request_hash": sha256_b64u(canonical_bytes(body)),
        "sig": signing.sign(TEST_KEY, body),
        "device_enc_secret": b64u_encode(DEVICE_ENC_RAW),
        "reply_secret": b64u_encode(REPLY_RAW),
        "item_key": b64u_encode(ITEM_KEY),
        "transfer": {
            "request": transfer,
            "sig": signing.sign(TEST_KEY, transfer),
            "new_device_secret": b64u_encode(NEW_DEVICE_RAW),
            "new_device_card": "agentauth://device#" + b64u_encode(json.dumps(card, separators=(",", ":")).encode()),
        },
        "fill": {
            "request": fill,
            "sig": signing.sign(TEST_KEY, fill),
            "browser_secret": b64u_encode(BROWSER_RAW),
            "browser_card": "agentauth://browser#"
            + b64u_encode(json.dumps(browser_card, separators=(",", ":"), ensure_ascii=False).encode()),
            "items": [{"item": "itm_test", "kind": "password", "ct": b64u_encode(item_ct)}],
            "login": login,
            "agent_request": agent_fill,
            "agent_sig": signing.sign(TEST_KEY, agent_fill),
            "asks": {name: {"request": body, "sig": signing.sign(TEST_KEY, body)} for name, body in asks.items()},
        },
        "session": {
            "request": session,
            "sig": signing.sign(TEST_KEY, session),
            "box": session_box.model_dump(),
            "body": session_body,
        },
        "pairing": {"secret": secret, "device": device, "proof": pairing.proof(secret, **device)},
        "handoff": _handoff_vector(),
        "webauthn": _webauthn_vectors(),
    }
    (HERE / "testvectors" / "broker-v1.json").write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


def _handoff_vector() -> dict:
    from agent_auth import handoff

    request = handoff.HandoffRequest(
        kind="handoff",
        id="hnd_test_0001",
        broker_id="brk_test",
        created_at=1_800_000_000,
        expires_at=1_800_000_120,
        origin=ORIGIN,
        session="demo",
        reason="Sign in so I can open the PR – “quoted” é",
        agent=AgentInfo(client="claude-code", session="demo"),
        stream_key=signing.public_key_b64u(HANDOFF_BROKER),
    )
    body = request.model_dump(mode="json")
    h = handoff.request_hash(request)
    keys = handoff.stream_keys(HANDOFF_BROKER, signing.public_key_b64u(HANDOFF_PHONE), h)
    down = handoff.Stream.broker(request.id, keys)
    _, frame = down.seal({"t": "frame", "url": ORIGIN + "/login", "w": 2, "h": 1, "jpeg": "/9j/"})
    return {
        "request": body,
        "sig": signing.sign(TEST_KEY, body),
        "request_hash": h,
        "phone_stream_secret": b64u_encode(HANDOFF_PHONE_RAW),
        "keys": [b64u_encode(keys[0]), b64u_encode(keys[1])],
        "frame": frame,
    }


def _webauthn_vectors() -> dict:
    """Enclave-mode ceremonies, and what an approver must build (or refuse) for each.

    The approver's own passkey key is fixed here (PASSKEY_RAW) only so every
    implementation can produce byte-identical authenticator data.
    """
    passkey_raw, passkey = _fixed(11)
    point = signing.public_key_b64u(passkey)
    credential_id = bytes(range(200, 232))
    challenge = b64u_encode(bytes(range(32)))

    def ceremony(op: WebAuthnOp, *, origin: str = ORIGIN, rp_id: str = "github.com", device_id: str = "dev_test",
                 client_data: bytes | None = None, ids: list[str] | None = None, rid: str = "req_wa_get") -> dict:
        kind = "webauthn." + op.value
        request = ApprovalRequest(
            id=rid,
            broker_id="brk_test",
            created_at=1_800_000_000,
            expires_at=1_800_000_120,
            origin=origin,
            account=ACCOUNT,
            methods=[Method.PASSKEY],
            agent=AgentInfo(client="claude-code", session="demo"),
            reply_key=signing.public_key_b64u(REPLY),
            webauthn=WebAuthnRequest(
                op=op,
                device_id=device_id,
                rp_id=rp_id,
                client_data_json=b64u_encode(client_data or wa.client_data_json(kind, challenge, ORIGIN)),
                credential_ids=ids if ids is not None else ([b64u_encode(credential_id)] if op is WebAuthnOp.GET else []),
                user_name="gabriel" if op is WebAuthnOp.CREATE else "",
            ),
        ).model_dump(mode="json")
        return {"request": request, "sig": signing.sign(TEST_KEY, request)}

    get = ceremony(WebAuthnOp.GET)
    create = ceremony(WebAuthnOp.CREATE, rid="req_wa_create")
    get_auth = wa.auth_data("github.com", wa.UP | wa.UV, 0)
    get_cdj = b64u_decode(get["request"]["webauthn"]["client_data_json"])
    create_auth = wa.auth_data("github.com", wa.UP | wa.UV | wa.AT, 0, wa.attested_credential(credential_id, b64u_decode(point)))
    bad_cdj = lambda **kw: json.dumps(  # noqa: E731
        {"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False} | kw,
        separators=(",", ":"),
    ).encode()
    return {
        "note": "passkey_secret is a fixed, public test key standing in for one held in a Secure Enclave.",
        "passkey_secret": b64u_encode(passkey_raw),
        "passkey_public_key": point,
        "credential_id": b64u_encode(credential_id),
        "stored": {"credential_id": b64u_encode(credential_id), "rp_id": "github.com", "origin": ORIGIN},
        "get": get | {
            "authenticator_data": b64u_encode(get_auth),
            "message": b64u_encode(get_auth + hashlib.sha256(get_cdj).digest()),
        },
        "create": create | {"authenticator_data": b64u_encode(create_auth)},
        # Each must be refused by an approver before it touches a key.
        "refuse": {
            "origin_differs": ceremony(WebAuthnOp.GET, client_data=bad_cdj(origin="https://github.com.evil.example")),
            "wrong_type": ceremony(WebAuthnOp.GET, client_data=bad_cdj(type="webauthn.create")),
            "cross_origin": ceremony(WebAuthnOp.GET, client_data=bad_cdj(crossOrigin=True)),
            "rp_id_foreign": ceremony(WebAuthnOp.GET, rp_id="evil.example"),
            "rp_id_suffix_trick": ceremony(WebAuthnOp.GET, rp_id="hub.com"),
            "other_device": ceremony(WebAuthnOp.GET, device_id="dev_other"),
            "not_held": ceremony(WebAuthnOp.GET, ids=["AAAAAAAAAAAAAAAAAAAAAA"]),
            "insecure_origin": ceremony(
                WebAuthnOp.GET, origin="http://github.com",
                client_data=bad_cdj(origin="http://github.com"),
            ),
            "short_challenge": ceremony(WebAuthnOp.GET, client_data=bad_cdj(challenge="AAAA")),
        },
    }


def admin_vectors() -> None:
    """broker-admin-v1.json: an admin result the app must open, and ones it must refuse (protocol/ADMIN.md)."""
    from agent_auth.admin_api.models import AdminResult, SignedAdminResult, signable
    from agent_auth.approvals.models import SealedText

    transport_raw, transport = _fixed(11)
    reply_raw, _ = _fixed(171)
    reply_pub = signing.public_key_b64u(_fixed(171)[1])
    call_id = "AAAAAAAAAAAAAAAAAAAAAAAA"
    body = {"ok": True, "data": {"devices": [{"device_id": "dev_test", "name": ACCOUNT, "kind": "phone"}]}}

    def result(cid: str, *, key=TEST_KEY, broker_id: str = "brk_test") -> dict:
        _, esk = _fixed(211)
        box = sealed._seal(reply_pub, canonical_bytes(body), sealed.admin_result_info(cid), esk, bytes(range(12)))
        r = AdminResult(call_id=cid, broker_id=broker_id, issued_at=1_800_000_000, box=SealedText(epk=box.epk, ct=box.ct))
        return SignedAdminResult(result=r, sig=signing.sign(key, signable(r))).model_dump(mode="json")

    vector = {
        "note": "Fixed, public test keys. Never use them for anything else.",
        "broker_id": "brk_test",
        "broker_public_key": signing.public_key_b64u(TEST_KEY),
        "transport_secret": b64u_encode(transport_raw),
        "transport_public_key": signing.public_key_b64u(transport),
        "reply_secret": b64u_encode(reply_raw),
        "call_id": call_id,
        "body": body,
        "result": result(call_id),
        "refuse": {
            "other_call": result("BBBBBBBBBBBBBBBBBBBBBBBB"),
            "other_broker": result(call_id, broker_id="brk_other"),
            "not_broker_signed": result(call_id, key=_fixed(221)[1]),
        },
    }
    (HERE / "testvectors" / "broker-admin-v1.json").write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
    admin_vectors()

"""Pushing straight to Apple: the provider token, what is sent, and what the relay accepts as a target."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

push = pytest.importorskip("agent_auth_relay.push")
relay_app = pytest.importorskip("agent_auth_relay.app")

KEY_ID, TEAM, TOPIC = "ABCDE12345", "7GXNZJMGPD", "com.example.agentauth"
DEVICE = "a1" * 32


@pytest.fixture
def key():
    private = ec.generate_private_key(ec.SECP256R1())
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return private, pem


def b64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def test_the_provider_token_is_an_es256_jwt_apple_can_check_and_is_reused_for_a_while(key):
    private, pem = key
    now = [1_800_000_000.0]
    signer = push.ApnsKey(pem, KEY_ID, TEAM, clock=lambda: now[0])
    token = signer.token()
    head, claims, sig = token.split(".")
    assert json.loads(b64u(head)) == {"alg": "ES256", "kid": KEY_ID}
    assert json.loads(b64u(claims)) == {"iss": TEAM, "iat": 1_800_000_000}
    raw = b64u(sig)
    assert len(raw) == 64  # JOSE wants r || s, not DER
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    private.public_key().verify(der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
    now[0] += 49 * 60
    assert signer.token() == token  # Apple throttles providers that make a new one for every push
    now[0] += 2 * 60
    assert signer.token() != token


def test_a_key_that_is_not_an_apns_key_is_refused(key):
    _, pem = key
    with pytest.raises(ValueError):
        push.ApnsKey(pem, "short", TEAM)
    rsa_pem = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(ValueError):
        push.ApnsKey(rsa_pem, KEY_ID, TEAM)


def test_from_env_takes_the_key_id_from_apples_file_name_and_runs_both_environments(key, tmp_path, monkeypatch):
    _, pem = key
    p8 = tmp_path / f"AuthKey_{KEY_ID}.p8"
    p8.write_bytes(pem)
    monkeypatch.setenv("RELAY_PUSH", "apns,expo")
    monkeypatch.setenv("APNS_KEY_FILE", str(p8))
    monkeypatch.setenv("APNS_TEAM_ID", TEAM)
    monkeypatch.setenv("APNS_TOPIC", TOPIC)
    providers = push.from_env()
    assert set(providers) == {"none", "expo", "apns", "apns-sandbox"}
    assert providers["apns"].host == "https://api.push.apple.com"
    assert providers["apns-sandbox"].host == "https://api.sandbox.push.apple.com"
    assert providers["apns"]._key.key_id == KEY_ID
    # Half configured, APNs stays off and the relay still starts with the rest.
    monkeypatch.delenv("APNS_TEAM_ID")
    assert set(push.from_env()) == {"none", "expo"}


async def test_the_push_is_a_doorbell_sent_the_way_apns_wants(key):
    _, pem = key
    seen = []

    def apple(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client = httpx.AsyncClient(transport=httpx.MockTransport(apple))
    provider = push.ApnsPush(push.ApnsKey(pem, KEY_ID, TEAM), TOPIC, sandbox=True, client=client)
    await provider.send(DEVICE, "req_1", 120)
    [r] = seen
    assert str(r.url) == f"https://api.sandbox.push.apple.com/3/device/{DEVICE}"
    assert r.headers["apns-topic"] == TOPIC and r.headers["apns-push-type"] == "alert"
    assert r.headers["apns-priority"] == "10" and r.headers["authorization"].startswith("bearer ey")
    body = json.loads(r.content)
    # Nothing about the login: no site, no account, no agent. Only the id the phone fetches by.
    assert body == {
        "aps": {"alert": {"title": push.TITLE, "body": push.BODY}, "sound": "default", "category": "approval"},
        "request_id": "req_1",
    }


async def test_an_expired_provider_token_is_remade_once_and_other_refusals_are_reported(key):
    _, pem = key
    answers = [httpx.Response(403, json={"reason": "ExpiredProviderToken"}), httpx.Response(200)]
    tokens = []

    def apple(request):
        tokens.append(request.headers["authorization"])
        return answers.pop(0)

    signer = push.ApnsKey(pem, KEY_ID, TEAM)
    provider = push.ApnsPush(signer, TOPIC, client=httpx.AsyncClient(transport=httpx.MockTransport(apple)))
    await provider.send(DEVICE, "req_1", 60)
    assert len(tokens) == 2

    provider = push.ApnsPush(
        signer, TOPIC, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(400, json={"reason": "BadDeviceToken"})))
    )
    with pytest.raises(RuntimeError, match="BadDeviceToken"):
        await provider.send(DEVICE, "req_1", 60)
    # A target that is not a device token never becomes part of a URL.
    with pytest.raises(ValueError):
        await provider.send("../../3/device/x", "req_1", 60)


async def test_the_relay_takes_only_a_device_token_for_apns(key):
    _, pem = key
    apns = push.ApnsPush(push.ApnsKey(pem, KEY_ID, TEAM), TOPIC)
    app = relay_app.create_app(providers={"none": push.NoPush(), "apns": apns})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://relay.test") as http:
        box = (await http.post("/v1/mailboxes")).json()
        url = f"/v1/mailboxes/{box['mailbox_id']}/push-target"
        auth = {"Authorization": f"Bearer {box['device_token']}"}
        assert (await http.put(url, json={"provider": "apns", "target": "not/hex"}, headers=auth)).status_code == 400
        assert (await http.put(url, json={"provider": "apns-sandbox", "target": DEVICE}, headers=auth)).status_code == 400
        assert (await http.put(url, json={"provider": "apns", "target": DEVICE}, headers=auth)).status_code == 204


# -- installing it: the key goes to the relay's own directory, the service definition names only where --------


def test_the_installer_keeps_the_key_for_the_relay_alone_and_the_service_names_only_its_path(key, tmp_path, capsys):
    from agent_auth import relay_service

    _, pem = key
    downloaded = tmp_path / f"AuthKey_{KEY_ID}.p8"
    downloaded.write_bytes(pem)
    state = tmp_path / "relay"
    state.mkdir(mode=0o700)
    settings = relay_service.keep_apns_key(state, downloaded, TEAM, TOPIC)
    kept = state / f"AuthKey_{KEY_ID}.p8"
    assert settings == {"key_file": str(kept), "key_id": KEY_ID, "team_id": TEAM, "topic": TOPIC}
    assert kept.read_bytes() == pem and (kept.stat().st_mode & 0o777) == 0o600
    assert relay_service.saved_apns(state) == settings  # a later install without the options keeps push on
    # A new topic given without the key again is remembered, not lost on the next plain reinstall.
    moved = relay_service.update_apns(state, settings, topic="com.example.other")
    assert relay_service.saved_apns(state) == moved == {**settings, "topic": "com.example.other"}
    assert relay_service.update_apns(state, moved) == moved
    (state / relay_service.APNS_CONFIG).write_text(json.dumps(settings))
    env = relay_service.relay_env(port=8787, state=state / "m.json", token_file=state / "t", push="apns", apns=settings)
    assert env["APNS_KEY_FILE"] == str(kept) and env["APNS_TEAM_ID"] == TEAM and env["APNS_TOPIC"] == TOPIC
    unit = relay_service.systemd_unit(["x"], env, state_dir=state, user="agentauthrelay")
    assert "PRIVATE KEY" not in unit and pem.decode().splitlines()[1] not in unit

    # The separate-user installer's view of the same thing.
    assert relay_service._main(["unit", "--kind", "systemd", "--program", "x", "--user", "r", "--home", str(state),
                                "--push", "apns", "--apns-key-id", KEY_ID, "--apns-team", TEAM]) == 0
    printed = capsys.readouterr().out
    assert f'APNS_KEY_FILE={kept}' in printed and "APNS_TOPIC=com.gabrielprice.agentauth" in printed
    assert relay_service._main(["check-apns", "--key", str(kept), "--team", TEAM]) == 0
    assert capsys.readouterr().out.strip() == KEY_ID


def test_the_installer_refuses_a_key_it_cannot_use(key, tmp_path):
    from agent_auth import relay_service

    _, pem = key
    renamed = tmp_path / "push.p8"
    renamed.write_bytes(pem)
    with pytest.raises(relay_service.RelayProblem, match="AuthKey_"):
        relay_service.check_apns_key(renamed, TEAM)
    assert relay_service.check_apns_key(renamed, TEAM, KEY_ID)[1] == KEY_ID
    junk = tmp_path / f"AuthKey_{KEY_ID}.p8"
    junk.write_text("not a key")
    with pytest.raises(relay_service.RelayProblem, match="not a usable APNs key"):
        relay_service.check_apns_key(junk, TEAM)

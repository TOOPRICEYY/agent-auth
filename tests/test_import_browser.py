"""An imported passkey works in a real Chromium: the export's key and counter load as-is.

Skipped when no Chromium is available (set AGENT_AUTH_TEST_CHROMIUM).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct


import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent_auth import sealed
from agent_auth.approvals.models import Method
from agent_auth.auth.base import AuthContext, Challenge
from agent_auth.auth.passkey import PasskeyMethod
from agent_auth.policy.engine import PolicyEngine
from agent_auth.vault.importers import parse
from agent_auth.vault.local import LocalVault
from conftest import chromium_path
from test_browser_login import page, site  # noqa: F401  (fixtures)
from test_import import bitwarden_doc, fido_entry

pytestmark = [pytest.mark.browser, pytest.mark.skipif(chromium_path() is None, reason="no Chromium available")]


async def test_imported_bitwarden_passkey_signs_in(site, page, devices, phone, tmp_path):  # noqa: F811
    key = ec.generate_private_key(ec.SECP256R1())
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    doc = bitwarden_doc([fido_entry(pkcs8, "b64." + base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("="), "12", rp="localhost")])
    doc["items"][0]["login"]["uris"] = [{"uri": site.origin + "/passkey"}]
    (entry,) = parse(json.dumps(doc).encode()).entries
    assert entry.origin == site.origin

    vault = LocalVault(tmp_path / "vault.json", devices)
    vault.save_passkey(entry.origin, entry.label, entry.passkeys[0])
    (wrapped,) = vault.key_requests(entry.origin, entry.label, [Method.PASSKEY])
    item_key = sealed.open_box(
        phone.enc_key, sealed.SealedBox(epk=wrapped.epk, ct=wrapped.ct), sealed.vault_key_info(entry.origin, entry.label, wrapped.item)
    )
    account = vault.accounts()[0]
    ctx = AuthContext(session="demo", page=page, origin=site.origin, account=account, vault=vault, policy=PolicyEngine())
    ctx.secrets = vault.unlock(entry.origin, entry.label, [Method.PASSKEY], {wrapped.item: item_key})

    await page.goto(site.origin + "/passkey")
    await PasskeyMethod().perform(ctx, Challenge.PASSKEY)
    assert await page.title() == "asserted"
    assertion = await page.evaluate("window.assertion")
    auth_data = base64.b64decode(assertion["authData"])
    client_data = base64.b64decode(assertion["clientDataJSON"])
    key.public_key().verify(
        base64.b64decode(assertion["signature"]), auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
    )
    assert struct.unpack(">I", auth_data[33:37])[0] == 13  # the exported counter, moved on by one
    assert json.loads((tmp_path / "vault.json").read_text())["items"][wrapped.item]["meta"]["sign_count"] >= 13

"""`agent-auth vault import`: parse exports, import only named sites, never print a secret."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import uuid
import zipfile

import pytest
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import agent_auth
from agent_auth import admin, sealed
from agent_auth.approvals.devices import DeviceRegistry
from agent_auth.approvals.models import Method
from agent_auth.vault.importers import ExportError, bitwarden_keys, parse
from agent_auth.vault.local import LocalVault

PW1, PW2, PW3 = "hunter2-github", "s3cret-gitlab", "other-github-pw"
SEED = "JBSWY3DPEHPK3PXP"

CHROME = f"""name,url,username,password,note
github.com,https://github.com/login,gabriel,{PW1},
github.com,https://github.com/session,gabriel,{PW1},
gitlab.com,https://gitlab.com/users/sign_in,gabriel@example.com,{PW2},
app,android://abc@com.example.app/,me,app-password,
old,http://insecure.example/login,me,plain-http-pw,
bank,https://bank.example/,me,bank-pw-1,
bank,https://bank.example/login,me,bank-pw-2,
"""


def _p256_pkcs8() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def bitwarden_doc(fido: list[dict] | None = None) -> dict:
    return {
        "encrypted": False,
        "folders": [],
        "items": [
            {
                "type": 1,
                "name": "GitHub",
                "login": {
                    "uris": [{"match": None, "uri": "https://github.com/login"}],
                    "username": "gabriel",
                    "password": PW1,
                    "totp": f"otpauth://totp/GitHub:gabriel?secret={SEED}&issuer=GitHub",
                    "fido2Credentials": fido or [],
                },
            },
            {"type": 2, "name": "a secure note", "notes": "not a login"},
        ],
    }


def fido_entry(pkcs8: bytes, cred_id: str, counter: str = "7", rp: str = "github.com") -> dict:
    return {
        "credentialId": cred_id,
        "keyType": "public-key",
        "keyAlgorithm": "ECDSA",
        "keyCurve": "P-256",
        "keyValue": _b64u(pkcs8),
        "rpId": rp,
        "userHandle": _b64u(b"user-handle-1"),
        "userName": "gabriel",
        "counter": counter,
        "rpName": "GitHub",
        "discoverable": "true",
    }


# -- parsing ----------------------------------------------------------------------


def test_chrome_csv_keeps_web_logins_and_explains_the_rest():
    parsed = parse(CHROME.encode())
    assert parsed.format == "Chrome/Edge CSV"
    assert parsed.origins() == ["https://github.com", "https://gitlab.com"]
    github = next(e for e in parsed.entries if e.origin == "https://github.com")
    assert github.label == "gabriel" and github.password.password.reveal() == PW1  # duplicate rows merged
    reasons = {s.reason.split(":")[0].split(" (")[0]: s.origin for s in parsed.skipped}
    assert reasons["not HTTPS"] == "http://insecure.example"
    assert reasons["not a web address"] == ""
    assert reasons["two different passwords for the same account in the file; add the right one by hand"] == "https://bank.example"
    # Nothing a skip or note says contains a secret or a username.
    text = repr(parsed.skipped) + repr(parsed.notes) + repr(parsed.entries)
    for secret in (PW1, PW2, "app-password", "plain-http-pw", "bank-pw-1", "bank-pw-2"):
        assert secret not in text


def test_firefox_apple_1password_and_bitwarden_csv():
    firefox = (
        '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n'
        f'"https://github.com","gabriel","{PW1}",,"https://github.com","{{1}}","1","1","1"\n'
        '"chrome://FirefoxAccounts","x","y","Firefox Accounts credentials",,"{2}","1","1","1"\n'
    )
    apple = f"Title,URL,Username,Password,Notes,OTPAuth\ngithub.com,https://github.com/,gabriel,{PW1},,otpauth://totp/x?secret={SEED}\n"
    onepw = f"Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nGH,https://github.com,gabriel,{PW1},,false,false,,\nOld,https://old.example,me,x,,false,true,,\n"
    bitwarden = (
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        f",,login,GitHub,,,0,\"androidapp://com.github.android,https://github.com\",gabriel,{PW1},{SEED}\n"
        ",,note,Secret note,hello,,0,,,,\n"
    )
    assert parse(firefox.encode()).format == "Firefox CSV"
    assert parse(firefox.encode()).origins() == ["https://github.com"]
    a = parse(apple.encode())
    assert a.format == "Apple Passwords CSV" and a.entries[0].totp.secret.reveal() == SEED
    o = parse(onepw.encode())
    assert o.format == "1Password CSV" and o.origins() == ["https://github.com"]
    assert o.skipped[0].reason == "archived in the password manager"
    b = parse(bitwarden.encode())
    assert b.format == "Bitwarden CSV" and b.origins() == ["https://github.com"]
    assert b.entries[0].totp.secret.reveal() == SEED and any("non-login" in n for n in b.notes)


def test_bitwarden_json_passkeys_keep_their_counter_and_ids():
    key1, key2 = _p256_pkcs8(), _p256_pkcs8()
    guid = str(uuid.uuid4())
    foreign = os.urandom(32)
    doc = bitwarden_doc([fido_entry(key1, guid, "7"), fido_entry(key2, "b64." + _b64u(foreign), "0")])
    parsed = parse(json.dumps(doc).encode())
    (entry,) = parsed.entries
    assert entry.origin == "https://github.com" and entry.label == "gabriel"
    assert entry.password.password.reveal() == PW1 and entry.totp.secret.reveal() == SEED
    ids = {c.credential_id: c for c in entry.passkeys}
    assert set(ids) == {base64.b64encode(uuid.UUID(guid).bytes).decode(), base64.b64encode(foreign).decode()}
    first = ids[base64.b64encode(uuid.UUID(guid).bytes).decode()]
    assert first.sign_count == 7 and first.rp_id == "github.com"
    assert base64.b64decode(first.user_handle) == b"user-handle-1"
    assert base64.b64decode(first.private_key_pkcs8.reveal()) == key1
    assert "passkey" not in repr(parsed.notes) or "1Password" not in repr(parsed.notes)


def test_passkeys_chrome_cannot_load_are_refused():
    ed = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    bad_curve = fido_entry(_p256_pkcs8(), str(uuid.uuid4()))
    bad_curve["keyCurve"] = "P-384"
    parsed = parse(json.dumps(bitwarden_doc([fido_entry(ed, str(uuid.uuid4())), bad_curve])).encode())
    assert parsed.entries[0].passkeys == []
    assert sum("P-256" in s.reason for s in parsed.skipped) == 2


def test_passkey_whose_rp_differs_from_the_item_url_goes_to_the_rp_origin():
    doc = bitwarden_doc([fido_entry(_p256_pkcs8(), str(uuid.uuid4()), rp="accounts.example.org")])
    entries = parse(json.dumps(doc).encode()).entries
    assert {e.origin for e in entries} == {"https://github.com", "https://accounts.example.org"}


def _bw_encrypt(enc: bytes, mac: bytes, plaintext: bytes) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    body = padder.update(plaintext) + padder.finalize()
    enc_ = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    ct = enc_.update(body) + enc_.finalize()
    tag = hmac.new(mac, iv + ct, hashlib.sha256).digest()
    return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, ct, tag))


@pytest.mark.parametrize("kdf", [0, 1])
def test_password_protected_bitwarden_export_is_opened_in_memory(kdf):
    header = {
        "encrypted": True,
        "passwordProtected": True,
        "salt": base64.b64encode(os.urandom(16)).decode(),
        "kdfType": kdf,
        "kdfIterations": 600000 if kdf == 0 else 3,
        "kdfMemory": None if kdf == 0 else 64,
        "kdfParallelism": None if kdf == 0 else 4,
    }
    enc, mac = bitwarden_keys(header, "export password")
    doc = dict(
        header,
        encKeyValidation_DO_NOT_EDIT=_bw_encrypt(enc, mac, str(uuid.uuid4()).encode()),
        data=_bw_encrypt(enc, mac, json.dumps(bitwarden_doc()).encode()),
    )
    raw = json.dumps(doc).encode()
    parsed = parse(raw, ask_password=lambda: "export password")
    assert parsed.entries[0].password.password.reveal() == PW1
    with pytest.raises(ExportError, match="wrong password"):
        parse(raw, ask_password=lambda: "guess")
    with pytest.raises(ExportError, match="locked to your Bitwarden account"):
        parse(json.dumps({"encrypted": True, "data": "2.x|y|z"}).encode())


def test_1password_1pux_zip():
    export = {
        "accounts": [
            {
                "attrs": {"name": "me"},
                "vaults": [
                    {
                        "attrs": {"name": "Private"},
                        "items": [
                            {
                                "uuid": "a",
                                "state": "active",
                                "categoryUuid": "001",
                                "overview": {"title": "GitHub", "url": "https://github.com/login", "urls": []},
                                "details": {
                                    "loginFields": [
                                        {"designation": "username", "value": "gabriel"},
                                        {"designation": "password", "value": PW1},
                                    ],
                                    "sections": [{"fields": [{"value": {"totp": f"otpauth://totp/x?secret={SEED}"}}]}],
                                    "passkey": {"rpId": "github.com"},
                                },
                            },
                            {
                                "uuid": "b",
                                "state": "archived",
                                "categoryUuid": "001",
                                "overview": {"url": "https://old.example"},
                                "details": {"loginFields": [{"designation": "password", "value": "x"}]},
                            },
                        ],
                    }
                ],
            }
        ]
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("export.attributes", "{}")
        z.writestr("export.data", json.dumps(export))
    parsed = parse(buf.getvalue())
    assert parsed.format == "1Password 1PUX" and parsed.origins() == ["https://github.com"]
    assert parsed.entries[0].totp.secret.reveal() == SEED and parsed.entries[0].passkeys == []
    assert any("does not put passkey private keys" in n for n in parsed.notes)


def test_cxf_document():
    key = _p256_pkcs8()
    doc = {
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "exporter.example",
        "exporterDisplayName": "Exporter",
        "timestamp": 1,
        "accounts": [
            {
                "id": "acc",
                "username": "",
                "email": "",
                "items": [
                    {
                        "id": "it",
                        "title": "GitHub",
                        "scope": {"urls": ["https://github.com/login"], "androidApps": []},
                        "credentials": [
                            {"type": "basic-auth", "username": {"fieldType": "string", "value": "gabriel"},
                             "password": {"fieldType": "concealed-string", "value": PW1}},
                            {"type": "totp", "secret": SEED, "period": 30, "digits": 6, "algorithm": "sha1"},
                            {"type": "passkey", "credentialId": _b64u(b"cred-1"), "rpId": "github.com",
                             "username": "gabriel", "userDisplayName": "G", "userHandle": _b64u(b"uh"), "key": _b64u(key)},
                        ],
                    }
                ],
            }
        ],
    }
    (entry,) = parse(json.dumps(doc).encode()).entries
    assert entry.kinds() == ["password", "totp", "passkey"]
    assert entry.passkeys[0].credential_id == base64.b64encode(b"cred-1").decode() and entry.passkeys[0].sign_count == 0


def test_garbage_is_refused_without_echoing_it():
    for data in (b"just,some,columns\n1,2,3\n", b"{not json", b"PK\x03\x04broken"):
        with pytest.raises(ExportError) as e:
            parse(data)
        assert "1,2,3" not in str(e.value) and "not json" not in str(e.value)


# -- the command ------------------------------------------------------------------


@pytest.fixture
def home(tmp_path, monkeypatch, phone):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "home")
    h = agent_auth.ensure_home()
    DeviceRegistry(h / "devices.json").add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    return h


def _write(tmp_path, text: str):
    path = tmp_path / "export.csv"
    path.write_text(text)
    path.chmod(0o600)
    return str(path)


def answers(*replies):
    queue = list(replies)
    return lambda prompt, hidden=False: queue.pop(0)


def test_preview_imports_nothing_and_shows_no_secrets(home, tmp_path, capsys):
    assert admin.vault_import(_write(tmp_path, CHROME), ask=answers()) == 0
    out = capsys.readouterr().out
    assert "https://github.com" in out and "https://gitlab.com" in out and "Nothing has been imported" in out
    for secret in (PW1, PW2, "gabriel", "bank-pw-1"):
        assert secret not in out
    assert not (home / "vault.json").exists()


def test_only_named_sites_are_imported_and_sealed_to_the_phone(home, tmp_path, phone, capsys):
    path = _write(tmp_path, CHROME)
    assert admin.vault_import(path, sites=["github.com"], ask=answers("import")) == 0
    out = capsys.readouterr().out
    assert PW1 not in out and "Delete the export file now" in out

    vault = LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"))
    assert [(a.origin, a.label) for a in vault.accounts()] == [("https://github.com", "gabriel")]
    # Stored exactly like `vault add`: only the phone can open the item key.
    (wrapped,) = vault.key_requests("https://github.com", "gabriel", [Method.PASSWORD])
    key = sealed.open_box(
        phone.enc_key,
        sealed.SealedBox(epk=wrapped.epk, ct=wrapped.ct),
        sealed.vault_key_info("https://github.com", "gabriel", wrapped.item),
    )
    unlocked = vault.unlock("https://github.com", "gabriel", [Method.PASSWORD], {wrapped.item: key})
    assert unlocked.password.password.reveal() == PW1
    assert PW1 not in (home / "vault.json").read_text()

    log = (home / "audit.jsonl").read_text()
    assert "vault.imported" in log and PW1 not in log and "gitlab" not in log

    # Importing again changes nothing; --replace would.
    before = (home / "vault.json").read_text()
    assert admin.vault_import(path, sites=["https://github.com"], ask=answers("import")) == 0
    assert "1 already stored" in capsys.readouterr().out
    assert json.loads((home / "vault.json").read_text())["items"].keys() == json.loads(before)["items"].keys()


def test_import_needs_typed_confirmation_and_known_sites(home, tmp_path, capsys):
    path = _write(tmp_path, CHROME)
    assert admin.vault_import(path, sites=["github.com"], ask=answers("yes")) == 1
    assert admin.vault_import(path, sites=["https://evil.example"], ask=answers("import")) == 2
    assert admin.vault_import(path, sites=["http://insecure.example"], ask=answers("import")) == 2
    assert not (home / "vault.json").exists()


def test_choose_asks_per_site(home, tmp_path):
    path = _write(tmp_path, CHROME)
    assert admin.vault_import(path, choose=True, ask=answers("n", "y", "import")) == 0
    vault = LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"))
    assert [a.origin for a in vault.accounts()] == ["https://gitlab.com"]


def test_passkey_import_keeps_counter_and_dedupes_by_credential_id(home, tmp_path, monkeypatch, capsys):
    doc = bitwarden_doc([fido_entry(_p256_pkcs8(), str(uuid.uuid4()), "41")])
    path = tmp_path / "bw.json"
    path.write_text(json.dumps(doc))
    assert admin.vault_import(str(path), sites=["github.com"], kinds=["passkey"], ask=answers("import")) == 0
    assert "copies of your own passkeys" in capsys.readouterr().out
    data = json.loads((home / "vault.json").read_text())
    (item,) = data["items"].values()
    assert item["kind"] == "passkey" and item["meta"]["sign_count"] == 41

    # The same export again (counter moved on elsewhere) adds nothing and only raises the counter.
    doc["items"][0]["login"]["fido2Credentials"][0]["counter"] = "45"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(path.read_bytes())))
    assert admin.vault_import("-", sites=["github.com"], kinds=["passkey"], ask=answers("import")) == 0
    data = json.loads((home / "vault.json").read_text())
    assert len(data["items"]) == 1 and next(iter(data["items"].values()))["meta"]["sign_count"] == 45


def test_a_conflicting_passkey_id_stays_rejected_however_often_it_repeats():
    a, b = _p256_pkcs8(), _p256_pkcs8()
    cid = str(uuid.uuid4())
    parsed = parse(json.dumps(bitwarden_doc([fido_entry(a, cid), fido_entry(b, cid), fido_entry(b, cid)])).encode())
    assert all(not e.passkeys for e in parsed.entries)


def test_cxf_totp_only_items_keep_their_usernames():
    def item(user, seed):
        return {"id": user, "title": "x", "scope": {"urls": ["https://example.com"]},
                "credentials": [{"type": "totp", "secret": seed, "username": user}]}

    doc = {"version": {"major": 1, "minor": 0}, "exporterRpId": "e", "accounts": [
        {"id": "a", "items": [item("alice", SEED), item("bob", "KRSXG5CTMVRXEZLU")]}]}
    parsed = parse(json.dumps(doc).encode())
    assert sorted(e.label for e in parsed.entries) == ["alice", "bob"] and not parsed.skipped


# -- what the Mac app uses --------------------------------------------------------


def _stdin(monkeypatch, data: bytes):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))


def test_parse_only_json_preview_touches_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(agent_auth, "HOME", tmp_path / "never-created")
    assert admin.vault_import(_write(tmp_path, CHROME), as_json=True, parse_only=True, ask=answers()) == 0
    out = capsys.readouterr().out
    result = json.loads(out)
    assert result["imported"] is None and result["preview"]["format"] == "Chrome/Edge CSV"
    sites = {s["origin"]: s for s in result["preview"]["sites"]}
    assert set(sites) == {"https://github.com", "https://gitlab.com"}
    assert sites["https://github.com"]["passwords"] == 1 and sites["https://github.com"]["already_stored"] is None
    assert not (tmp_path / "never-created").exists()
    for secret in (PW1, PW2, "gabriel", "bank-pw-1"):
        assert secret not in out


def test_password_protected_export_over_stdin(tmp_path, monkeypatch, capsys):
    header = {"encrypted": True, "passwordProtected": True, "salt": "c2FsdA==", "kdfType": 0, "kdfIterations": 600000}
    enc, mac = bitwarden_keys(header, "pw line")
    doc = dict(header, encKeyValidation_DO_NOT_EDIT=_bw_encrypt(enc, mac, b"x"),
               data=_bw_encrypt(enc, mac, json.dumps(bitwarden_doc()).encode()))
    raw = json.dumps(doc).encode()
    _stdin(monkeypatch, raw)
    assert admin.vault_import("-", as_json=True, parse_only=True, ask=answers()) == 3
    assert json.loads(capsys.readouterr().out)["needs_password"] is True
    _stdin(monkeypatch, b"pw line\n" + raw)
    assert admin.vault_import("-", as_json=True, parse_only=True, password_stdin=True, ask=answers()) == 0
    assert [s["origin"] for s in json.loads(capsys.readouterr().out)["preview"]["sites"]] == ["https://github.com"]


def test_json_import_with_app_confirmation(home, tmp_path, monkeypatch, capsys):
    _stdin(monkeypatch, CHROME.encode())
    assert admin.vault_import("-", as_json=True, yes=True, sites=["https://gitlab.com"], ask=answers()) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["imported"] == {"passwords": 1, "totps": 0, "passkeys": 0, "already_stored": 0, "logins": 1, "sites": ["https://gitlab.com"]}
    vault = LocalVault(home / "vault.json", DeviceRegistry(home / "devices.json"))
    assert [a.origin for a in vault.accounts()] == ["https://gitlab.com"]


def test_separate_user_hand_over_passes_an_open_file_not_a_path(tmp_path, monkeypatch):
    import os

    from agent_auth.cli import _hand_over_export

    path = _write(tmp_path, CHROME)
    saved = os.dup(0)
    try:
        given = ["vault", "import", "--site", path, path, "--choose"]  # a site value equal to the path is left alone
        assert _hand_over_export(given, path) == ["vault", "import", "--site", path, "-", "--choose"]
        assert os.read(0, 4) == b"name"  # stdin is now the export
        (tmp_path / "import").write_text("x")
        monkeypatch.chdir(tmp_path)  # a file named "import", given as a relative path
        assert _hand_over_export(["vault", "import", "import", "--choose"], "import") == ["vault", "import", "-", "--choose"]
    finally:
        os.dup2(saved, 0)
        os.close(saved)

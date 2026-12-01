"""Read a password manager's export into logins the vault can store.

This module only parses. It writes nothing to disk, logs nothing, and keeps
every secret inside `Secret`, so a traceback or a stray `print` shows `***`.
Errors and skip reasons name the origin at most, never a username, password,
seed or key, because they are printed to a terminal an agent may be reading.

Formats (detected from the content, not the file name):

  CSV    Chrome, Edge, Brave, Opera  name,url,username,password[,note]
         Firefox                      url,username,password,httpRealm,...
         Apple Passwords / Safari     Title,URL,Username,Password,Notes,OTPAuth
         1Password CSV                Title,Url,Username,Password,OTPAuth,...
         Bitwarden CSV                ...,type,name,...,login_uri,login_username,login_password,login_totp
  JSON   Bitwarden (plain, or password-protected: decrypted here in memory)
         FIDO Credential Exchange Format (CXF) document
  ZIP    1Password .1pux, Bitwarden .zip (data.json inside)

Passkeys come only from Bitwarden JSON/ZIP (`login.fido2Credentials`) and CXF,
because those are the only exports that contain the private key. CSV files
never do, and 1Password's .1pux leaves passkeys out. Only P-256 (ES256) keys
are accepted, since that is what Chrome's virtual authenticator can load.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import re
import uuid
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from agent_auth.auth.passkey import rp_id_matches
from agent_auth.policy.engine import is_secure_origin, origin_of
from agent_auth.vault.base import PasskeyCredential, PasswordLogin, Secret, TotpSeed

MAX_BYTES = 64 * 1024 * 1024  # far above any real export; stops a zip bomb or a wrong file
MAX_LABEL = 200
FORMATS = ("auto", "csv", "bitwarden", "1pux", "cxf")


class ExportError(ValueError):
    """The file could not be read as an export. The message never contains file content."""


class NeedsPassword(ExportError):
    """The export is password-protected and no password was given."""


@dataclass
class Entry:
    """One account to import: everything the file holds for one origin and one username."""

    origin: str
    label: str
    password: PasswordLogin | None = None
    totp: TotpSeed | None = None
    passkeys: list[PasskeyCredential] = field(default_factory=list)

    def kinds(self) -> list[str]:
        return [k for k, have in (("password", self.password), ("totp", self.totp), ("passkey", self.passkeys)) if have]


@dataclass(frozen=True)
class Skip:
    origin: str  # "" when the record had no usable web address
    reason: str


@dataclass
class Parsed:
    format: str
    entries: list[Entry]
    skipped: list[Skip]
    notes: list[str]

    def origins(self) -> list[str]:
        return sorted({e.origin for e in self.entries})


# -- small helpers ----------------------------------------------------------------


def _b64(text: str) -> bytes:
    """Decode base64 or base64url, with or without padding."""
    s = re.sub(r"\s", "", str(text)).replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except ValueError:
        raise ValueError("not base64") from None


def _std(raw: bytes) -> str:
    """The encoding the vault and Chrome's DevTools protocol use for binary: standard base64."""
    return base64.b64encode(raw).decode()


def _label(username: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", "", username or "").strip()
    return text[:MAX_LABEL] or "default"


def _web_origin(url: str) -> tuple[str | None, str]:
    """(origin, "") if usable, else (origin-or-None, reason)."""
    url = (url or "").strip()
    if not url:
        return None, "no web address (an app login or a note)"
    if "://" not in url and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:\d+)?(/.*)?$", url):
        url = "https://" + url  # some exports store a bare host
    try:
        origin = origin_of(url)
    except ValueError:
        return None, "not a web address (an app login, or a browser-internal entry)"
    if not is_secure_origin(origin):
        return origin, "not HTTPS: a secret typed there can be read in transit"
    return origin, ""


def _totp(text: str) -> TotpSeed:
    from agent_auth.admin import parse_totp  # one parser for typed and imported seeds

    return parse_totp(text)


def _counter(value: object) -> int:
    try:
        n = int(str(value).strip() or "0")
    except ValueError:
        return 0
    return min(max(n, 0), 2**32 - 1)


def _rp_id(text: str) -> str:
    rp = (text or "").strip().lower().rstrip(".")
    try:
        rp = rp.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return rp if re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", rp) else ""


def make_passkey(
    *, credential_id: bytes, rp_id: str, user_handle: bytes, private_key: bytes, sign_count: int, user_name: str
) -> PasskeyCredential:
    """Validate and normalise one exported passkey. Raises ValueError with a reason that names no secret."""
    rp = _rp_id(rp_id)
    if not rp:
        raise ValueError("passkey has no usable relying party id")
    if not 1 <= len(credential_id) <= 1023:
        raise ValueError("passkey credential id is missing or too long")
    if len(user_handle) > 64:
        raise ValueError("passkey user handle is longer than WebAuthn allows")
    try:
        key = serialization.load_der_private_key(private_key, password=None)
    except (ValueError, TypeError):
        raise ValueError("passkey private key is not a readable PKCS#8 key") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("passkey is not a P-256 (ES256) key, the only kind Chrome's authenticator can load")
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return PasskeyCredential(
        credential_id=_std(credential_id),
        rp_id=rp,
        user_handle=_std(user_handle),
        private_key_pkcs8=Secret(_std(pkcs8)),
        sign_count=sign_count,
        user_name=re.sub(r"[\x00-\x1f\x7f]", "", user_name or "")[:MAX_LABEL],
    )


# -- collecting records into entries ---------------------------------------------


class _Builder:
    """Turns raw records into one Entry per (origin, username), refusing to guess on conflicts.

    Exports often list the same login twice (once per path, or once per device).
    Identical copies merge. Two different passwords (or seeds, or keys) for the
    same account are a conflict: nothing here can tell which is current, so
    neither is imported and the origin is reported.
    """

    def __init__(self, fmt: str):
        self.fmt = fmt
        self.entries: dict[tuple[str, str], Entry] = {}
        self.skipped: list[Skip] = []
        self.notes: list[str] = []
        self._conflicts: set[tuple[str, str, str]] = set()
        self._conflicted_ids: set[str] = set()

    def skip(self, origin: str | None, reason: str) -> None:
        self.skipped.append(Skip(origin or "", reason))

    def _entry(self, origin: str, label: str) -> Entry:
        return self.entries.setdefault((origin, label), Entry(origin, label))

    def _pick_origin(self, urls: list[str]) -> tuple[str | None, str]:
        first: tuple[str | None, str] = (None, "no web address (an app login or a note)")
        for i, url in enumerate(u for u in urls if u and u.strip()):
            origin, why = _web_origin(url)
            if not why:
                return origin, ""
            if i == 0:
                first = (origin, why)
        return first

    def login(self, urls: list[str], username: str, password: str, totp: str = "") -> None:
        if not password and not totp:
            return  # nothing secret to store (a bookmark-only entry)
        origin, why = self._pick_origin(urls)
        if why:
            self.skip(origin, why)
            return
        assert origin is not None
        label = _label(username)
        if password:
            self._set(origin, label, "password", PasswordLogin(username.strip(), Secret(password)))
        if totp:
            try:
                seed = _totp(totp)
            except ValueError:
                self.skip(origin, "authenticator seed not understood (only time-based TOTP is supported)")
            else:
                self._set(origin, label, "totp", seed)

    def _set(self, origin: str, label: str, kind: str, value) -> None:
        if (origin, label, kind) in self._conflicts:
            return
        entry = self._entry(origin, label)
        current = getattr(entry, kind)
        if current is None:
            setattr(entry, kind, value)
        elif current != value:
            setattr(entry, kind, None)
            self._conflicts.add((origin, label, kind))
            self.skip(origin, f"two different {kind}s for the same account in the file; add the right one by hand")

    def passkey(self, urls: list[str], username: str, make: Callable[[], PasskeyCredential]) -> None:
        try:
            cred = make()
        except ValueError as e:
            origin, _ = self._pick_origin(urls)
            self.skip(origin, str(e))
            return
        # The origin the passkey is used on: an item URL the RP id covers, else the RP id itself.
        origin = None
        for url in urls:
            candidate, why = _web_origin(url)
            if not why and candidate and rp_id_matches(cred.rp_id, candidate):
                origin = candidate
                break
        origin = origin or f"https://{cred.rp_id}"
        label = _label(cred.user_name or username)
        if cred.credential_id in self._conflicted_ids:
            return
        for entry in self.entries.values():
            for i, have in enumerate(entry.passkeys):
                if have.credential_id == cred.credential_id:
                    if have.private_key_pkcs8 != cred.private_key_pkcs8 or have.rp_id != cred.rp_id:
                        del entry.passkeys[i]
                        self._conflicted_ids.add(cred.credential_id)
                        self.skip(origin, "two different passkeys with the same credential id in the file")
                    elif cred.sign_count > have.sign_count:
                        entry.passkeys[i] = cred  # same key listed twice: keep the higher counter
                    return
        self._entry(origin, label).passkeys.append(cred)

    def result(self) -> Parsed:
        entries = [e for _, e in sorted(self.entries.items()) if e.kinds()]
        return Parsed(self.fmt, entries, self.skipped, self.notes)


# -- CSV --------------------------------------------------------------------------

_COLUMNS = {
    "url": ("url", "login_uri", "website", "web site", "uri", "login url", "origin_url"),
    "username": ("username", "login_username", "user name", "login", "email", "username_value"),
    "password": ("password", "login_password", "password_value"),
    "totp": ("otpauth", "login_totp", "totp", "one-time password", "otp"),
}


def _csv_name(header: set[str]) -> str:
    if {"httprealm", "formactionorigin"} <= header:
        return "Firefox CSV"
    if "login_uri" in header:
        return "Bitwarden CSV"
    if "otpauth" in header and "notes" in header and "title" in header and "favorite" not in header:
        return "Apple Passwords CSV"
    if "otpauth" in header:
        return "1Password CSV"
    if header >= {"name", "url", "username", "password"}:
        return "Chrome/Edge CSV"
    return "CSV"


def parse_csv(text: str) -> Parsed:
    try:
        reader = csv.reader(io.StringIO(text, newline=""))
        rows = list(reader)
    except csv.Error:
        raise ExportError("the CSV file is malformed") from None
    if not rows:
        raise ExportError("the file is empty")
    header = [h.strip().lower() for h in rows[0]]
    col = {}
    for want, names in _COLUMNS.items():
        col[want] = next((header.index(n) for n in names if n in header), None)
    if col["url"] is None or col["password"] is None:
        raise ExportError("this CSV has no URL and password columns; it does not look like a password export")
    b = _Builder(_csv_name(set(header)))
    type_col = header.index("type") if "type" in header and "login_uri" in header else None
    archived_col = header.index("archived") if "archived" in header else None

    def cell(row: list[str], i: int | None) -> str:
        return row[i] if i is not None and i < len(row) else ""

    others = 0
    for row in rows[1:]:
        if not any(row):
            continue
        if type_col is not None and cell(row, type_col).strip().lower() not in ("login", ""):
            others += 1
            continue
        if archived_col is not None and cell(row, archived_col).strip().lower() in ("true", "1", "yes"):
            b.skip(_web_origin(cell(row, col["url"]))[0], "archived in the password manager")
            continue
        raw_url = cell(row, col["url"])
        urls = [u.strip() for u in raw_url.split(",")] if type_col is not None else [raw_url]
        b.login(urls, cell(row, col["username"]), cell(row, col["password"]), cell(row, col["totp"]))
    if others:
        b.notes.append(f"{others} non-login item(s) (cards, notes, identities) were ignored")
    b.notes.append("CSV exports never contain passkeys")
    return b.result()


# -- Bitwarden JSON ---------------------------------------------------------------


def _bw_enc_string(text: str, enc_key: bytes, mac_key: bytes) -> bytes:
    """Open a Bitwarden EncString of type 2: AES-256-CBC with HMAC-SHA256 over iv||ct."""
    try:
        kind, rest = str(text).split(".", 1)
        iv, ct, mac = (_b64(p) for p in rest.split("|"))
    except ValueError:
        raise ExportError("the encrypted Bitwarden data is malformed") from None
    if kind != "2":
        raise ExportError("unsupported Bitwarden encryption type")
    if not hmac.compare_digest(hmac.new(mac_key, iv + ct, hashlib.sha256).digest(), mac):
        raise ExportError("wrong password for this Bitwarden export (or the file was altered)")
    dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    unpad = padding.PKCS7(128).unpadder()
    try:
        return unpad.update(dec.update(ct) + dec.finalize()) + unpad.finalize()
    except ValueError:
        raise ExportError("the encrypted Bitwarden data is malformed") from None


def bitwarden_keys(doc: dict, password: str) -> tuple[bytes, bytes]:
    """Derive the (encryption, MAC) keys of a password-protected Bitwarden export."""
    salt = str(doc.get("salt", "")).encode()
    kdf = doc.get("kdfType", 0)
    iterations = int(doc.get("kdfIterations") or 0)
    if kdf == 0:  # PBKDF2-SHA256
        if iterations < 5000:
            raise ExportError("the export's key derivation settings are implausibly weak; refusing")
        master = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
    elif kdf == 1:  # Argon2id, salt is SHA-256 of the salt string
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        memory_mib, lanes = int(doc.get("kdfMemory") or 0), int(doc.get("kdfParallelism") or 0)
        if not (1 <= iterations <= 100 and 16 <= memory_mib <= 4096 and 1 <= lanes <= 16):
            raise ExportError("the export's key derivation settings are out of range; refusing")
        master = Argon2id(
            salt=hashlib.sha256(salt).digest(), length=32, iterations=iterations, lanes=lanes, memory_cost=memory_mib * 1024
        ).derive(password.encode())
    else:
        raise ExportError("unsupported key derivation in this Bitwarden export")
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(master)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(master)
    return enc, mac


def _bitwarden_decrypt(doc: dict, ask_password: Callable[[], str]) -> dict:
    if not doc.get("passwordProtected"):
        raise ExportError(
            "this Bitwarden export is locked to your Bitwarden account and only Bitwarden can open it. "
            "Export again choosing 'Password protected' (preferred) or plain JSON."
        )
    enc, mac = bitwarden_keys(doc, ask_password())
    _bw_enc_string(doc.get("encKeyValidation_DO_NOT_EDIT", ""), enc, mac)  # wrong password fails here
    try:
        return json.loads(_bw_enc_string(doc.get("data", ""), enc, mac))
    except json.JSONDecodeError:
        raise ExportError("the decrypted Bitwarden data is not JSON") from None


def _bw_credential_id(text: str) -> bytes:
    """Bitwarden stores ids it made as a GUID string and foreign ids as "b64.<base64url>"."""
    text = str(text or "").strip()
    if text.startswith("b64."):
        return _b64(text[4:])
    try:
        return uuid.UUID(text).bytes
    except ValueError:
        return _b64(text)


def parse_bitwarden(doc: dict, ask_password: Callable[[], str]) -> Parsed:
    if doc.get("encrypted"):
        doc = _bitwarden_decrypt(doc, ask_password)
    items = doc.get("items")
    if not isinstance(items, list):
        raise ExportError("this Bitwarden export has no items")
    b = _Builder("Bitwarden JSON")
    others = 0
    for item in items:
        if not isinstance(item, dict) or item.get("type") != 1 or not isinstance(item.get("login"), dict):
            others += 1
            continue
        login = item["login"]
        urls = [str(u.get("uri") or "") for u in login.get("uris") or [] if isinstance(u, dict)]
        username = str(login.get("username") or "")
        b.login(urls, username, str(login.get("password") or ""), str(login.get("totp") or ""))
        for fc in login.get("fido2Credentials") or []:
            if not isinstance(fc, dict):
                continue

            def make(fc=fc) -> PasskeyCredential:
                if str(fc.get("keyAlgorithm", "ECDSA")).upper() != "ECDSA" or str(fc.get("keyCurve", "P-256")).upper() != "P-256":
                    raise ValueError("passkey is not a P-256 (ES256) key, the only kind Chrome's authenticator can load")
                try:
                    return make_passkey(
                        credential_id=_bw_credential_id(fc.get("credentialId")),
                        rp_id=str(fc.get("rpId") or ""),
                        user_handle=_b64(fc.get("userHandle") or ""),
                        private_key=_b64(fc.get("keyValue") or ""),
                        sign_count=_counter(fc.get("counter")),
                        user_name=str(fc.get("userName") or ""),
                    )
                except ValueError as e:
                    raise ValueError(str(e) if "passkey" in str(e) else "passkey fields are not valid base64") from None

            b.passkey(urls, username, make)
    if others:
        b.notes.append(f"{others} non-login item(s) (cards, notes, identities) were ignored")
    return b.result()


# -- 1Password .1pux --------------------------------------------------------------


def parse_1pux(doc: dict) -> Parsed:
    b = _Builder("1Password 1PUX")
    passkeys_left_out = 0
    for account in doc.get("accounts") or []:
        for vault in (account or {}).get("vaults") or []:
            for item in (vault or {}).get("items") or []:
                if not isinstance(item, dict):
                    continue
                details, overview = item.get("details") or {}, item.get("overview") or {}
                urls = [str(overview.get("url") or "")] + [
                    str(u.get("url") or "") for u in overview.get("urls") or [] if isinstance(u, dict)
                ]
                if item.get("state") == "archived":
                    b.skip(_web_origin(urls[0])[0], "archived in the password manager")
                    continue
                if details.get("passkey"):
                    passkeys_left_out += 1
                fields = details.get("loginFields") or []
                username = next((str(f.get("value") or "") for f in fields if f.get("designation") == "username"), "")
                password = next((str(f.get("value") or "") for f in fields if f.get("designation") == "password"), "")
                totp = ""
                for section in details.get("sections") or []:
                    for f in (section or {}).get("fields") or []:
                        value = (f or {}).get("value") or {}
                        if isinstance(value, dict) and value.get("totp"):
                            totp = totp or str(value["totp"])
                if item.get("categoryUuid") not in ("001", None) and not any(u.strip() for u in urls):
                    continue  # not a login (a card, document, server...)
                b.login(urls, username, password, totp)
    if passkeys_left_out:
        b.notes.append(
            f"{passkeys_left_out} item(s) have a passkey, but 1Password does not put passkey private keys in "
            ".1pux exports, so those passkeys cannot be imported"
        )
    return b.result()


# -- FIDO Credential Exchange Format ----------------------------------------------


def parse_cxf(doc: dict) -> Parsed:
    b = _Builder("Credential Exchange Format (CXF)")

    def value(f: object) -> str:
        return str(f.get("value") or "") if isinstance(f, dict) else str(f or "")

    for account in doc.get("accounts") or []:
        for item in (account or {}).get("items") or []:
            if not isinstance(item, dict):
                continue
            scope = item.get("scope") or {}
            urls = [str(u) for u in scope.get("urls") or []] if isinstance(scope, dict) else []
            creds = [c for c in item.get("credentials") or [] if isinstance(c, dict)]
            basic = next((c for c in creds if c.get("type") == "basic-auth"), None)
            totp = next((c for c in creds if c.get("type") == "totp"), None)
            username = value(basic.get("username")) if basic else ""
            if not username and totp:
                username = str(totp.get("username") or "")
            otpauth = ""
            if totp and totp.get("secret"):
                algo = str(totp.get("algorithm") or "sha1").upper()
                otpauth = (
                    f"otpauth://totp/x?secret={totp['secret']}&digits={int(totp.get('digits') or 6)}"
                    f"&period={int(totp.get('period') or 30)}&algorithm={algo}"
                )
            if basic or otpauth:
                b.login(urls, username, value(basic.get("password")) if basic else "", otpauth)
            for pk in (c for c in creds if c.get("type") == "passkey"):

                def make(pk=pk) -> PasskeyCredential:
                    try:
                        cid, handle, key = _b64(pk.get("credentialId") or ""), _b64(pk.get("userHandle") or ""), _b64(pk.get("key") or "")
                    except ValueError:
                        raise ValueError("passkey fields are not valid base64url") from None
                    return make_passkey(
                        credential_id=cid,
                        rp_id=str(pk.get("rpId") or ""),
                        user_handle=handle,
                        private_key=key,
                        sign_count=0,  # CXF carries no counter; synced passkeys use 0
                        user_name=str(pk.get("userName") or pk.get("username") or ""),
                    )

                b.passkey(urls, username, make)
    return b.result()


# -- entry point ------------------------------------------------------------------


def _zip_member(data: bytes, names: tuple[str, ...]) -> tuple[str, bytes] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.filename.rsplit("/", 1)[-1] in names:
                    if info.file_size > MAX_BYTES:
                        raise ExportError("the archive member is too large")
                    with z.open(info) as f:
                        body = f.read(MAX_BYTES + 1)
                    if len(body) > MAX_BYTES:
                        raise ExportError("the archive member is too large")
                    return info.filename.rsplit("/", 1)[-1], body
    except zipfile.BadZipFile:
        raise ExportError("the file looks like a ZIP archive but is not a valid one") from None
    return None


def _json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ExportError("the file is not valid JSON") from None


def parse(data: bytes, fmt: str = "auto", ask_password: Callable[[], str] | None = None) -> Parsed:
    """Parse an export held in memory. `ask_password` is called only for a password-protected file."""
    if len(data) > MAX_BYTES:
        raise ExportError("the file is larger than any password export should be")
    def ask() -> str:
        if ask_password is None:
            raise NeedsPassword("this export is password-protected; its password is needed")
        return ask_password()

    if fmt not in FORMATS:
        raise ExportError(f"unknown format {fmt!r}")

    if data[:2] == b"PK":
        member = _zip_member(data, ("export.data", "data.json"))
        if member is None:
            raise ExportError("this ZIP has neither export.data (1Password) nor data.json (Bitwarden)")
        name, data = member
        if name == "export.data":
            doc = _json(data)
            if not isinstance(doc, dict):
                raise ExportError("unrecognised 1Password export")
            return parse_1pux(doc)

    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if fmt == "csv" or (fmt == "auto" and not stripped.startswith((b"{", b"["))):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ExportError("the file is not UTF-8 text, a JSON export, or a ZIP export") from None
        return parse_csv(text)

    doc = _json(data)
    if not isinstance(doc, dict):
        raise ExportError("unrecognised JSON export")
    if fmt == "cxf" or (fmt == "auto" and ("exporterRpId" in doc or isinstance(doc.get("version"), dict))):
        return parse_cxf(doc)
    if fmt == "1pux" or (fmt == "auto" and "accounts" in doc and "items" not in doc):
        return parse_1pux(doc)
    if fmt == "bitwarden" or (fmt == "auto" and ("items" in doc or "encrypted" in doc)):
        return parse_bitwarden(doc, ask)
    raise ExportError("unrecognised JSON export; pass --format to say which kind it is")

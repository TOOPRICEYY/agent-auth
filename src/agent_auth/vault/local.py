"""The vault on this machine: ciphertext here, keys on the phone.

File: ~/.agent-auth/vault.json (0600). It is JSON you can read, on purpose: the
labels and structure are not secret, and being able to see exactly what is
stored is worth more than hiding a list of site names from someone who already
has your home directory.

    items:   { id: { origin, label, kind: "password" | "totp" | "passkey",
                     created, meta: {...non-secret: rp_id, sign_count...},
                     ct:   AES-256-GCM(item_key, secret JSON, aad = origin/label/id),
                     keys: { device_id: SealedBox(item_key) to that phone } } }
    deleted: { id: unix_time }

An "enclave_passkey" item is different: its private key never left the
approver that made it, so there is nothing to encrypt. `ct` is empty, `keys` is
empty, and `meta` holds the public facts (rp_id, credential_id, user_handle,
user_name, holder, public_key) the broker needs to ask that approver to sign.

Each item has its own random 256-bit key. That key is written nowhere except
inside sealed boxes addressed to paired phones (see agent_auth/sealed.py). So:

  * Adding a secret needs only the phone's public key. No approval, no phone
    in hand.
  * Reading a secret needs the phone to open a box, which it does only as part
    of an approved, signed decision for the same origin and account.
  * Someone who copies this file, your whole home directory, or the broker's
    own signing key still cannot read a single password.

Items are never edited in place (replacing a password deletes the old item and
adds a new one), and deletions are remembered. That makes two copies of the
vault mergeable without conflicts, which is what sync between machines needs:
see `merge`.

What this does not cover, so nobody is surprised: while a login is in progress
the secret exists in the daemon's memory and then in the page; a lost phone
means the items sealed only to it are gone (they are copies of credentials you
can re-enter, so that is the right failure); and the file is not signed, so
someone who can write to it can delete entries or add their own.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_auth import sealed
from agent_auth.approvals.canonical import b64u_decode, b64u_encode
from agent_auth.approvals.devices import Device, DeviceRegistry
from agent_auth.approvals.models import Method, SealedCode, WrappedKey
from agent_auth.vault.base import (
    Account,
    EnclavePasskey,
    PasskeyCredential,
    PasswordLogin,
    Secret,
    TotpSeed,
    Unlocked,
    VaultLocked,
)

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

_KIND = {Method.PASSWORD: "password", Method.TOTP: "totp", Method.PASSKEY: "passkey"}
ENCLAVE = "enclave_passkey"
_ENCLAVE_META = {"rp_id", "credential_id", "user_handle", "user_name", "holder", "public_key"}


# An authenticator seed sealed so that only phones can use it: the request
# carries it out, and the phone answers with a code (approvals/models.py,
# SealedCode). No method maps to it, so nothing ever asks for its key.
PHONE_CODE = "phone_totp"
# Kinds that are one thing to the owner: storing or removing one goes for both.
_SAME = {"totp": {"totp", PHONE_CODE}, PHONE_CODE: {"totp", PHONE_CODE}}

_ID = re.compile(r"^itm_[A-Za-z0-9_-]{8,64}$")
_DEVICE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_B64U = re.compile(r"^[A-Za-z0-9_-]{1,4096}$")
MAX_ITEMS = 20_000


class InvalidVault(ValueError):
    """Vault data from elsewhere does not have the expected shape."""


def validate(data: object) -> dict:
    """Check the shape of a vault received from another machine.

    A peer is authenticated before this runs, so this is not the security
    boundary. It is what keeps a buggy or older peer from writing something
    into the local file that later code would choke on.
    """

    def need(ok: bool, what: str) -> None:
        if not ok:
            raise InvalidVault(f"vault data is malformed: {what}")

    def is_int(x: object) -> bool:
        return type(x) is int and 0 <= x < 2**53

    need(isinstance(data, dict) and data.get("v") == 1, "version")
    items, deleted = data.get("items"), data.get("deleted")  # type: ignore[union-attr]
    need(isinstance(items, dict) and isinstance(deleted, dict), "sections")
    need(len(items) <= MAX_ITEMS and len(deleted) <= 10 * MAX_ITEMS, "size")
    for item_id, when in deleted.items():
        need(isinstance(item_id, str) and bool(_ID.match(item_id)) and is_int(when), "deleted entry")
    for item_id, item in items.items():
        need(isinstance(item_id, str) and bool(_ID.match(item_id)) and isinstance(item, dict), "item id")
        need(set(item) == {"origin", "label", "kind", "created", "meta", "ct", "keys"}, "item fields")
        need(all(isinstance(item[k], str) and len(item[k]) <= 512 for k in ("origin", "label")), "item labels")
        need(item["kind"] in {*_KIND.values(), ENCLAVE, PHONE_CODE} and is_int(item["created"]), "item kind")
        meta, keys = item["meta"], item["keys"]
        need(isinstance(meta, dict) and isinstance(keys, dict) and len(keys) <= 64, "item sections")
        if item["kind"] == ENCLAVE:
            # Public data only: a held-elsewhere key has no ciphertext and no item key.
            need(item["ct"] == "" and keys == {}, "enclave passkey holds no secret")
            need(set(meta) == _ENCLAVE_META and all(isinstance(v, str) and len(v) <= 1024 for v in meta.values()), "enclave meta")
            need(bool(_DEVICE.match(meta["holder"])), "enclave holder")
            need(all(_B64U.match(meta[k]) for k in ("credential_id", "user_handle", "public_key")), "enclave ids")
            continue
        need(isinstance(item["ct"], str) and bool(_B64U.match(item["ct"])), "item ciphertext")
        need(set(meta) <= {"rp_id", "credential_id", "sign_count"}, "item meta fields")
        need(all(isinstance(meta[k], str) and len(meta[k]) <= 1024 for k in ("rp_id", "credential_id") if k in meta), "item meta")
        need("sign_count" not in meta or is_int(meta["sign_count"]), "passkey counter")
        for device_id, box in keys.items():
            need(isinstance(device_id, str) and bool(_DEVICE.match(device_id)) and isinstance(box, dict), "key holder")
            need(set(box) == {"epk", "ct"} and all(isinstance(v, str) and _B64U.match(v) for v in box.values()), "sealed key")
    return data  # type: ignore[return-value]


class NoDevice(Exception):
    """Nothing can be stored until a phone is paired, since there is no one to seal keys to."""


def empty() -> dict:
    return {"v": 1, "items": {}, "deleted": {}}


def merge(mine: dict, theirs: dict) -> dict:
    """Combine two copies of a vault. Order does not matter and repeating is harmless.

    Rules: a deletion anywhere wins; otherwise keep every item either side has;
    for an item both have, keep every phone's sealed key and the higher passkey
    counter. Ciphertext is never compared or rewritten, because an item's
    secret part cannot change after it is created.
    """
    out = empty()
    gone_a, gone_b = mine.get("deleted", {}), theirs.get("deleted", {})
    out["deleted"] = {i: min(gone_a.get(i, gone_b.get(i)), gone_b.get(i, gone_a.get(i))) for i in {*gone_a, *gone_b}}
    for item_id in set(mine["items"]) | set(theirs["items"]):
        if item_id in out["deleted"]:
            continue
        a, b = mine["items"].get(item_id), theirs["items"].get(item_id)
        item = json.loads(json.dumps(a or b))
        if a and b:
            # Two boxes for one phone can both be valid (a key transfer done
            # twice). Either works; picking by content keeps the result the
            # same whichever side merges.
            item["keys"] = {
                device: min(
                    (side["keys"][device] for side in (a, b) if device in side["keys"]),
                    key=lambda box: (box["epk"], box["ct"]),
                )
                for device in {*a["keys"], *b["keys"]}
            }
            if "sign_count" in a["meta"] or "sign_count" in b["meta"]:
                item["meta"]["sign_count"] = max(a["meta"].get("sign_count", 0), b["meta"].get("sign_count", 0))
        out["items"][item_id] = item
    return out


class LocalVault:
    def __init__(self, path: Path, devices: DeviceRegistry, may_approve: Callable[[Device, str], bool] | None = None):
        """`may_approve(device, origin)` is the policy: which approvers a site accepts.

        It decides who an item's key is sealed to. An approver a site does not
        accept never receives that site's keys, which is a stronger statement
        than "its approvals will be refused".
        """
        self._path = path
        self._devices = devices
        self._may_approve = may_approve or (lambda device, origin: True)
        self._held = threading.local()  # this thread's open batch(), if any

    def eligible(self, device_id: str, origin: str) -> bool:
        device = self._devices.get(device_id)
        return device is not None and self._may_approve(device, origin)

    # -- file handling ----------------------------------------------------

    def _read(self) -> dict:
        if not self._path.exists():
            return empty()
        data = json.loads(self._path.read_text())
        if data.get("v") != 1:
            raise ValueError("unsupported vault version")
        return data

    @contextmanager
    def batch(self):
        """Many changes, one write: every edit inside goes to one copy, saved once at the end.

        All or nothing: an exception inside saves none of them. Holds the vault's
        lock throughout, so keep it to work that is only vault writes (an import).
        Without it, each item rewrites and fsyncs the whole file, and a thousand
        items take minutes on a Mac.
        """
        if getattr(self._held, "data", None) is not None:
            yield  # already inside one
            return
        with self._edit() as data:
            self._held.data = data
            try:
                yield
            finally:
                self._held.data = None

    @contextmanager
    def _edit(self):
        """Read-modify-write under a lock, replacing the file atomically."""
        held = getattr(self._held, "data", None)
        if held is not None:
            yield held  # inside batch(): saved when it ends
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lock = os.open(self._path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._read()
            yield data
            tmp = self._path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._path)
        finally:
            os.close(lock)

    @staticmethod
    def _select(data: dict, origin: str, label: str, kinds: set[str] | None = None) -> list[tuple[str, dict]]:
        return sorted(
            (
                (item_id, item)
                for item_id, item in data["items"].items()
                if item["origin"] == origin and item["label"] == label and (kinds is None or item["kind"] in kinds)
            ),
            key=lambda pair: (pair[1]["created"], pair[0]),
        )

    # -- writing ----------------------------------------------------------

    def _put(self, origin: str, label: str, kind: str, secret: dict, meta: dict, *, replace: bool) -> str:
        paired = [d for d in self._devices.list() if d.enc_public_key]
        if not paired:
            raise NoDevice("pair a phone first (`agent-auth pair`): vault keys are sealed to it")
        phones = [d for d in paired if self._may_approve(d, origin)]
        if not phones:
            raise NoDevice(f"policy accepts none of your paired approvers for {origin}; nothing could unlock this")
        item_id = "itm_" + secrets.token_urlsafe(12)
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ct = nonce + AESGCM(key).encrypt(nonce, json.dumps(secret).encode(), sealed.item_info(origin, label, item_id))
        item = {
            "origin": origin,
            "label": label,
            "kind": kind,
            "created": int(time.time()),
            "meta": meta,
            "ct": b64u_encode(ct),
            "keys": {
                d.device_id: sealed.seal(d.enc_public_key, key, sealed.vault_key_info(origin, label, item_id)).model_dump()
                for d in phones
            },
        }
        with self._edit() as data:
            if replace:
                for old_id, _ in self._select(data, origin, label, _SAME.get(kind, {kind})):
                    del data["items"][old_id]
                    data["deleted"][old_id] = int(time.time())
            data["items"][item_id] = item
        return item_id

    def add_sealed(self, items: dict[str, dict], *, replace: bool) -> tuple[dict[str, int], dict[tuple[str, str], set[str]]]:
        """Store items an approver encrypted itself (admin_api/import_ops.py has checked them).

        The rules are import_store's: an account's existing password or seed is
        kept unless `replace`, and a passkey already here (same credential id)
        only has its counter raised. An item sent twice is stored once, so a
        phone that lost the answer can send again.

        Returns counts per kind plus "skipped", and what was stored per (origin, label).
        """
        counts = {"password": 0, "totp": 0, "passkey": 0, "skipped": 0}
        stored: dict[tuple[str, str], set[str]] = {}
        with self._edit() as data:
            have: dict[tuple[str, str, str], list[str]] = {}
            passkeys: dict[str, dict] = {}
            for old_id, old in data["items"].items():
                have.setdefault((old["origin"], old["label"], old["kind"]), []).append(old_id)
                if old["kind"] == "passkey":
                    passkeys[old["meta"].get("credential_id", "")] = old
            for item_id, item in items.items():
                origin, label, kind = item["origin"], item["label"], item["kind"]
                told = "totp" if kind == PHONE_CODE else kind  # one thing to whoever reads the counts
                same = data["items"].get(item_id)
                if same is not None:
                    if same["ct"] != item["ct"]:
                        raise InvalidVault("an item id is already used by a different item")
                    counts[told] += 1
                    continue
                if item_id in data["deleted"]:
                    counts["skipped"] += 1  # stored before, and deleted since
                    continue
                if kind == "passkey":
                    old = passkeys.get(item["meta"]["credential_id"])
                    if old is not None:
                        old["meta"]["sign_count"] = max(item["meta"]["sign_count"], old["meta"].get("sign_count", 0))
                        counts["skipped"] += 1
                        continue
                    passkeys[item["meta"]["credential_id"]] = item
                else:
                    same_kinds = _SAME.get(kind, {kind})
                    old_ids = [i for k in same_kinds for i in have.pop((origin, label, k), [])]
                    if old_ids and not replace:
                        have[(origin, label, kind)] = old_ids
                        counts["skipped"] += 1
                        continue
                    for old_id in old_ids:
                        del data["items"][old_id]
                        data["deleted"][old_id] = int(time.time())
                    have[(origin, label, kind)] = [item_id]
                data["items"][item_id] = item
                counts[told] += 1
                stored.setdefault((origin, label), set()).add(told)
            if len(data["items"]) > MAX_ITEMS:
                raise InvalidVault("the vault would hold more items than it can sync")
        return counts, stored

    def set_password(self, origin: str, label: str, login: PasswordLogin) -> None:
        self._put(
            origin, label, "password", {"username": login.username, "password": login.password.reveal()}, {}, replace=True
        )

    def set_totp(self, origin: str, label: str, seed: TotpSeed) -> None:
        secret = {"secret": seed.secret.reveal(), "digits": seed.digits, "period": seed.period, "algorithm": seed.algorithm}
        self._put(origin, label, "totp", secret, {}, replace=True)

    def save_passkey(self, origin: str, label: str, credential: PasskeyCredential) -> None:
        secret = {
            "credential_id": credential.credential_id,
            "user_handle": credential.user_handle,
            "private_key_pkcs8": credential.private_key_pkcs8.reveal(),
            "user_name": credential.user_name,
        }
        # rp_id and the counter are not secret, and the counter must be
        # updatable after a login without asking the phone again.
        meta = {"rp_id": credential.rp_id, "credential_id": credential.credential_id, "sign_count": credential.sign_count}
        self._put(origin, label, "passkey", secret, meta, replace=False)

    def save_enclave_passkey(self, origin: str, label: str, passkey: EnclavePasskey) -> None:
        """Record a passkey an approver made and keeps. Nothing secret is written."""
        item = {
            "origin": origin,
            "label": label,
            "kind": ENCLAVE,
            "created": int(time.time()),
            "meta": {
                "rp_id": passkey.rp_id,
                "credential_id": passkey.credential_id,
                "user_handle": passkey.user_handle,
                "user_name": passkey.user_name,
                "holder": passkey.holder,
                "public_key": passkey.public_key,
            },
            "ct": "",
            "keys": {},
        }
        with self._edit() as data:
            data["items"]["itm_" + secrets.token_urlsafe(12)] = item

    def enclave_passkeys(self, origin: str, label: str) -> list[EnclavePasskey]:
        return [
            EnclavePasskey(**item["meta"])
            for _, item in self._select(self._read(), origin, label, {ENCLAVE})
        ]

    def bump_sign_count(self, credential_id: str, sign_count: int) -> None:
        with self._edit() as data:
            for item in data["items"].values():
                if item["kind"] == "passkey" and item["meta"].get("credential_id") == credential_id:
                    item["meta"]["sign_count"] = max(sign_count, item["meta"].get("sign_count", 0))

    def remove(self, origin: str, label: str, kind: str | None = None) -> int:
        with self._edit() as data:
            # "passkey" means the agent's passkey wherever its key lives.
            kinds = ({kind, ENCLAVE} if kind == "passkey" else _SAME.get(kind, {kind})) if kind else None
            doomed = self._select(data, origin, label, kinds)
            for item_id, _ in doomed:
                del data["items"][item_id]
                data["deleted"][item_id] = int(time.time())
        return len(doomed)

    def merge_from(self, theirs: dict) -> None:
        """Fold in a copy from another machine. Raises InvalidVault and changes nothing if it is malformed."""
        validate(theirs)
        with self._edit() as data:
            merged = merge(data, theirs)
            data.clear()
            data.update(merged)

    def missing_for(self, new_device: str, holder: str) -> list[tuple[str, dict]]:
        """Items `holder` can unlock and `new_device` cannot yet: what a key transfer has to cover.

        The new device may still be waiting to be signed for, so it is looked
        up by record. Nothing is stored for it until it counts.
        """
        device = self._devices.known(new_device)
        if device is None:
            return []
        return [
            (item_id, item)
            for item_id, item in sorted(self._read()["items"].items())
            if holder in item["keys"] and new_device not in item["keys"] and self._may_approve(device, item["origin"])
            and (item["kind"] != PHONE_CODE or device.kind == "phone")
        ]

    def orphaned_without(self, device_id: str) -> list[tuple[str, str]]:
        """(origin, label) of items that no paired device other than `device_id` can unlock.

        Holding an encryption key is not the same as holding the vault keys: a
        device paired later has one before any key transfer, and policy can
        seal a site's items to one approver only. So this looks at each item's
        actual recipients.
        """
        others = {d.device_id for d in self._devices.list()} - {device_id}
        return sorted(
            {(item["origin"], item["label"]) for item in self._read()["items"].values() if not (set(item["keys"]) & others)}
        )

    def add_keys(self, device_id: str, boxes: dict[str, dict]) -> int:
        """Record sealed keys for another phone. Returns how many items gained one."""
        added = 0
        with self._edit() as data:
            for item_id, box in boxes.items():
                item = data["items"].get(item_id)
                if item is not None and device_id not in item["keys"]:
                    item["keys"][device_id] = {"epk": box["epk"], "ct": box["ct"]}
                    added += 1
        return added

    def export(self) -> dict:
        """The whole vault as stored. Safe to send to another machine: it is all ciphertext and labels."""
        return self._read()

    # -- reading ----------------------------------------------------------

    def accounts(self, origin: str | None = None) -> list[Account]:
        grouped: dict[tuple[str, str], list[dict]] = {}
        for item in self._read()["items"].values():
            if origin is None or item["origin"] == origin:
                grouped.setdefault((item["origin"], item["label"]), []).append(item)
        return [
            Account(
                origin=o,
                label=label,
                has_password=any(i["kind"] == "password" for i in items),
                has_totp=any(i["kind"] == "totp" for i in items),
                passkey_rp_ids=tuple(sorted({i["meta"]["rp_id"] for i in items if i["kind"] in ("passkey", ENCLAVE)})),
                has_phone_code=any(i["kind"] == PHONE_CODE for i in items),
            )
            for (o, label), items in sorted(grouped.items())
        ]

    def details(self) -> list[dict]:
        """Per account: what is stored, when, and which approvers hold a key for each item.

        Labels, dates and device ids only. Nothing here opens anything.
        """
        grouped: dict[tuple[str, str], list[dict]] = {}
        for item in self._read()["items"].values():
            grouped.setdefault((item["origin"], item["label"]), []).append(item)
        out = []
        for (origin, label), items in sorted(grouped.items()):
            out.append(
                {
                    "origin": origin,
                    "label": label,
                    "items": [
                        {
                            "kind": "totp" if i["kind"] == PHONE_CODE else i["kind"],
                            "created": i["created"],
                            "approvers": sorted(i["keys"]),
                            **({"rp_id": i["meta"].get("rp_id")} if i["kind"] == "passkey" else {}),
                            **({"on_phone": True} if i["kind"] == PHONE_CODE else {}),
                            **({"enclave": True} if i["meta"].get("enclave") else {}),
                        }
                        for i in sorted(items, key=lambda i: (i["kind"], i["created"]))
                    ],
                }
            )
        return out

    def _items(self, origin: str, label: str, methods: list[Method]) -> list[tuple[str, dict]]:
        return self._select(self._read(), origin, label, {_KIND[m] for m in methods if m in _KIND})

    def key_requests(self, origin: str, label: str, methods: list[Method]) -> list[WrappedKey]:
        return [
            WrappedKey(item=item_id, device_id=device_id, **box)
            for item_id, item in self._items(origin, label, methods)
            for device_id, box in item["keys"].items()
            # Unknown ids are kept: they can be phones paired with another of
            # your machines, whose boxes arrived by sync. A device recorded
            # here that does not count is not unknown, and is left out.
            if self._devices.known(device_id) is None or self.eligible(device_id, origin)
        ]

    def phone_codes(self, origin: str, label: str) -> list[SealedCode]:
        """What a phone needs to compute this login's current code itself. Opens for nobody else."""
        return [
            SealedCode(item=item_id, device_id=device_id, data=item["ct"], **box)
            for item_id, item in self._select(self._read(), origin, label, {PHONE_CODE})
            for device_id, box in item["keys"].items()
            if self._devices.known(device_id) is None or self.eligible(device_id, origin)
        ]

    def ciphertexts(self, origin: str, label: str, methods: list[Method]) -> list[dict]:
        """The stored items as ciphertext, for a reader that holds its own keys (the Chrome extension).

        Nothing here is secret: the extension can open these only with keys
        the phone sealed to it for one approved fill.
        """
        return [{"item": item_id, "kind": item["kind"], "ct": item["ct"]} for item_id, item in self._items(origin, label, methods)]

    def unlock(self, origin: str, label: str, methods: list[Method], keys: dict[str, bytes]) -> Unlocked:
        out = Unlocked()
        for item_id, item in self._items(origin, label, methods):
            key = keys.get(item_id)
            if key is None:
                raise VaultLocked(f"no key was released for a stored {item['kind']}")
            raw = b64u_decode(item["ct"])
            try:
                secret = json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], sealed.item_info(origin, label, item_id)))
            except (InvalidTag, ValueError) as e:
                raise VaultLocked(f"the released key does not open the stored {item['kind']}") from e
            if item["kind"] == "password":
                out.password = PasswordLogin(secret["username"], Secret(secret["password"]))
            elif item["kind"] == "totp":
                out.totp = TotpSeed(Secret(secret["secret"]), secret["digits"], secret["period"], secret["algorithm"])
            else:
                out.passkeys.append(
                    PasskeyCredential(
                        credential_id=secret["credential_id"],
                        rp_id=item["meta"]["rp_id"],
                        user_handle=secret["user_handle"],
                        private_key_pkcs8=Secret(secret["private_key_pkcs8"]),
                        sign_count=item["meta"].get("sign_count", 0),
                        user_name=secret.get("user_name", ""),
                    )
                )
        return out

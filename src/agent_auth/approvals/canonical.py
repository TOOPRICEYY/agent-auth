"""Canonical bytes for anything that gets signed.

A signature is over bytes, not over "a JSON object", so both sides must turn the
same object into the same bytes. We use a restricted form of JCS (RFC 8785):
UTF-8 JSON, keys sorted by code point, no insignificant whitespace. To avoid
JCS's number-formatting rules entirely, signed objects may only contain
strings, integers, booleans, null, lists and string-keyed objects. Floats are
rejected rather than guessed at.

The TypeScript twin lives in apps/mobile/src/protocol/canonical.ts and both are
pinned by protocol/testvectors/.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def _check(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise ValueError(f"{path}: integer outside the JS safe range")
        return
    if isinstance(value, float):
        raise ValueError(f"{path}: floats are not allowed in signed objects")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"{path}: object keys must be strings")
            _check(v, f"{path}.{k}")
        return
    raise ValueError(f"{path}: unsupported type {type(value).__name__}")


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    _check(obj)
    # JCS sorts keys by UTF-16 code unit. Python sorts str by code point; the
    # two only differ for keys containing astral characters, which we forbid by
    # keeping protocol keys ASCII.
    for key in _walk_keys(obj):
        if not key.isascii():
            raise ValueError(f"non-ASCII key {key!r} in signed object")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _walk_keys(value: Any):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _walk_keys(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_keys(item)


def sha256_b64u(data: bytes) -> str:
    return b64u_encode(hashlib.sha256(data).digest())


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

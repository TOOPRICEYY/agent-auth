"""RFC 6238 Appendix B test vectors."""

import base64

import pytest

from agent_auth.auth.totp import seconds_left, totp
from agent_auth.vault.base import Secret, TotpSeed


def seed(ascii_key: bytes, algorithm: str) -> TotpSeed:
    return TotpSeed(Secret(base64.b32encode(ascii_key).decode()), digits=8, period=30, algorithm=algorithm)


SHA1 = seed(b"12345678901234567890", "SHA1")
SHA256 = seed(b"12345678901234567890123456789012", "SHA256")
SHA512 = seed(b"1234567890123456789012345678901234567890123456789012345678901234", "SHA512")


@pytest.mark.parametrize(
    "at, s, expected",
    [
        (59, SHA1, "94287082"),
        (59, SHA256, "46119246"),
        (59, SHA512, "90693936"),
        (1111111109, SHA1, "07081804"),
        (1234567890, SHA256, "91819424"),
        (2000000000, SHA512, "38618901"),
        (20000000000, SHA1, "65353130"),
    ],
)
def test_rfc6238_vectors(at, s, expected):
    assert totp(s, at=at) == expected


def test_six_digits_and_unpadded_lowercase_seed():
    s = TotpSeed(Secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"))  # as sites display it
    assert totp(s, at=59) == "287082"


def test_seconds_left():
    assert seconds_left(SHA1, at=61) == 29


def test_secret_does_not_print():
    assert "GEZD" not in repr(SHA1) and "GEZD" not in str(SHA1.secret)

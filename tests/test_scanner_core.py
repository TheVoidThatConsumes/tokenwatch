"""Detection-layer regression tests (TW-07, TW-16, TW-20)."""

import hashlib
import string

import pytest

from conftest import (
    AWS_KEY, GITHUB_FINE_PAT, GITHUB_PAT, STRIPE_LIVE, HEX64, DB_DSN,
)
from tokenwatch.scanner_core import (
    decode_bytes, entropy_threshold, scan_text, shannon_entropy, _redact,
)

# Assembled at runtime so the source itself contains no secret-shaped literal.
STRONG_SECRET = "xK9m" + "Q2pL8" + "vN4wR7" + "tY1zA5bC3dE"


def labels(text):
    return [f["label"] for f in scan_text(text)]


def test_aws_access_key_detected():
    assert any(l.startswith("AWS Access Key ID") for l in labels(f'key = "{AWS_KEY}"'))


def test_github_classic_pat_detected():
    assert any(l == "GitHub Personal Access Token" for l in labels(f'token = "{GITHUB_PAT}"'))


def test_github_fine_grained_pat_detected():
    # TW-07: github_pat_ has a different shape than ghp_ and was missed.
    assert any(l.startswith("GitHub Fine-grained") for l in labels(f'token = "{GITHUB_FINE_PAT}"'))


def test_stripe_live_key_detected():
    assert any(l == "Stripe Live Secret Key" for l in labels(f'k = "{STRIPE_LIVE}"'))


def test_unquoted_env_assignment_detected():
    # TW-07: .env files are `KEY=value`, no quotes.
    assert any(l == "Generic Secret Assignment"
               for l in labels(f"DB_PASSWORD={STRONG_SECRET}"))


def test_quoted_password_assignment_detected():
    assert any(l == "Generic Secret Assignment"
               for l in labels(f'password = "{STRONG_SECRET}"'))


def test_64_hex_secret_detected():
    # TW-07: a fixed 4.5 bits/char threshold is unreachable for hex (max 4.0).
    assert any(l.startswith("High-entropy string") for l in labels(f'key = "{HEX64}"'))


def test_long_secret_over_100_chars_detected():
    # TW-07: the old 100-char cap dropped long tokens.
    alphabet = string.ascii_letters + string.digits
    long_secret = "".join(alphabet[i % len(alphabet)] for i in range(150))
    assert any(l.startswith("High-entropy string") for l in labels(f'key = "{long_secret}"'))


def test_database_connection_string_detected():
    assert any(l == "Database Connection String" for l in labels(f'db = "{DB_DSN}"'))


def test_redaction_keeps_at_most_a_quarter():
    # TW-16: the old fixed 4+4 scheme exposed 8 of 12 characters.
    for secret in ("abcdefgh", "AKIA" + "1234567890123456", HEX64, "x" * 100):
        masked = _redact(secret)
        exposed = len(masked) - masked.count("*")
        assert len(masked) == len(secret)
        assert exposed <= max(2, len(secret) // 4)
        assert secret not in masked


def test_uuid_is_not_flagged():
    assert labels('id = "123e4567-e89b-12d3-a456-426614174000"') == []


def test_path_like_string_not_flagged():
    assert labels('p = "/usr/local/lib/python3.12/site-packages/foo.py"') == []


def test_integrity_hash_not_flagged():
    assert labels('integrity = "sha512-abcdefghijklmnopqrstuvwxyz0123456789"') == []


@pytest.mark.parametrize("text", [
    'normal = "hello_world"',
    'password = os.getenv("DB_PASSWORD")',
    'token = None',
    'secret = "changeme"',
    'value = "abcdefghijklmnopqrst"',  # long but single character class
])
def test_benign_values_not_flagged(text):
    assert labels(text) == []


@pytest.mark.parametrize("text", [
    '"Content-Type"',
    '"getElementById"',
    '"updateUserProfile"',
    '"America/Los_Angeles"',
    'checksum = "' + hashlib.sha1(b"x").hexdigest() + '"',
    '"integrity": "' + hashlib.sha256(b"x").hexdigest() + '"',
    'etag = "' + hashlib.sha256(b"x").hexdigest() + '"',
    'commit = "' + hashlib.sha1(b"x").hexdigest() + '"',
])
def test_common_code_noise_not_flagged_as_entropy(text):
    # TW-23: short camelCase words, header names, paths and checksums.
    assert [f for f in scan_text(text) if f["layer"] == "entropy"] == []


def test_real_secrets_still_detected_after_noise_reduction():
    # TW-23: the noise filters must not regress the real detections.
    cases = [
        (f'token = "{GITHUB_FINE_PAT}"', "GitHub Fine-grained"),
        (f'k = "{STRIPE_LIVE}"', "Stripe Live"),
        (f"DB_PASSWORD={STRONG_SECRET}", "Generic Secret Assignment"),
        (f'key = "{HEX64}"', "High-entropy"),
    ]
    for text, expected in cases:
        assert any(l.startswith(expected) for l in labels(text)), (text, labels(text))


def test_entropy_threshold_scales_with_alphabet():
    # A hex alphabet can never reach 4.5 bits/char; the scaled bar must be lower.
    assert entropy_threshold(HEX64) < 4.5
    assert entropy_threshold("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$") == pytest.approx(4.5)
    # ...but never so low that binary-ish text is flagged.
    assert entropy_threshold("0101" * 8) >= 2.5
    assert shannon_entropy(HEX64) >= entropy_threshold(HEX64)


def test_decode_bytes_is_locale_independent_and_strips_bom():
    # TW-20: explicit utf-8-sig, replacement instead of silent drops.
    assert decode_bytes(b"\xef\xbb\xbfhello") == "hello"
    assert decode_bytes(b"caf\xe9") == "caf\ufffd"

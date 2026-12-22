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


# ---------------------------------------------------------------------------
# TW-I1: recursive decoding (base64 / hex / percent, bounded)
# ---------------------------------------------------------------------------

def _b64(s):
    import base64
    return base64.b64encode(s.encode()).decode()


def _percent(s):
    return "".join(f"%{b:02X}" for b in s.encode())


def test_base64_hidden_aws_key_is_detected():
    findings = scan_text("blob = " + _b64(AWS_KEY))
    assert [f["label"] for f in findings] == ["AWS Access Key ID [decoded: base64]"]


def test_hex_hidden_aws_key_is_detected():
    findings = scan_text("blob = " + AWS_KEY.encode().hex())
    assert [f["label"] for f in findings] == ["AWS Access Key ID [decoded: hex]"]


def test_percent_hidden_aws_key_is_detected():
    findings = scan_text("url = " + _percent(AWS_KEY))
    assert [f["label"] for f in findings] == ["AWS Access Key ID [decoded: percent]"]


def test_nested_encoding_reports_the_chain():
    nested = _b64(_percent(AWS_KEY))
    findings = scan_text("blob = " + nested)
    assert [f["label"] for f in findings] == [
        "AWS Access Key ID [decoded: base64->percent]"
    ]


def test_decoding_is_depth_bounded():
    # Three decodes are allowed; a fourth layer must not be followed.
    text = AWS_KEY
    for _ in range(4):
        text = _b64(text)
    assert scan_text("blob = " + text) == []


def test_decoded_finding_is_attributed_to_the_outer_line():
    findings = scan_text("one\ntwo\nblob = " + _b64(AWS_KEY))
    assert [(f["label"], f["line"]) for f in findings] == [
        ("AWS Access Key ID [decoded: base64]", 3)
    ]


def test_a_direct_hit_wins_over_the_decoded_duplicate():
    text = f"key = {AWS_KEY}\nblob = {_b64(AWS_KEY)}\n"
    findings = scan_text(text)
    assert [(f["label"], f["line"]) for f in findings] == [("AWS Access Key ID", 1)]


@pytest.mark.parametrize("payload", [
    b"hello world, just an ordinary sentence",
    b"Content-Type: application/json; charset=utf-8",
    bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) * 4,  # PNG magic
])
def test_benign_or_binary_base64_does_not_flag(payload):
    import base64
    assert scan_text("note = " + base64.b64encode(payload).decode()) == []


def test_decoding_survives_more_benign_blobs_than_the_budget():
    # Unique blobs (each one costs budget) and more of them than the budget:
    # decoder-major ordering would decode every base64 blob before the
    # percent-encoded secret on line 1 and starve it.
    import base64
    blobs = [base64.b64encode(f"unique sentence number {i:04d} padded out".encode()).decode()
             for i in range(600)]
    text = "url = " + _percent(AWS_KEY) + "\n" + "\n".join(f"b{i} = {b}" for i, b in enumerate(blobs))
    assert any(f["label"] == "AWS Access Key ID [decoded: percent]" for f in scan_text(text))


def test_duplicate_blobs_do_not_consume_the_budget():
    import base64
    benign = base64.b64encode(b"the quick brown fox jumps over the lazy dog 0123456789").decode()
    text = "\n".join(f"b{i} = {benign}" for i in range(600)) + "\nkey = " + _b64(AWS_KEY)
    assert any(f["label"].startswith("AWS Access Key ID [decoded: base64]")
               for f in scan_text(text))


def test_printable_runs_are_scanned_independently():
    # A keyword in one run must not pair with a secret in another run across
    # the binary bytes between them.
    import base64
    raw = b"xx password=" + b"\x00" * 8 + STRONG_SECRET.encode()
    labels = [f["label"] for f in scan_text("blob = " + base64.b64encode(raw).decode())]
    assert not any(l.startswith("Generic Secret Assignment") for l in labels)


def test_wrapped_base64_with_a_short_unpadded_tail_is_decoded():
    b = _b64("token=" + STRONG_SECRET[:8])   # 20 chars -> 12 + 8, no padding
    findings = scan_text("blob =\n" + b[:12] + "\n" + b[12:])
    assert any(f["label"].startswith("Generic Secret Assignment") for f in findings)


def test_a_huge_percent_blob_is_capped_not_dropped():
    # Percent candidates obey the same 4096-char cap as the other decoders,
    # so the key at the start is still scanned instead of the blob being
    # discarded whole.
    text = "blob = " + _percent(AWS_KEY + "-" * 70000)
    assert any(f["label"].startswith("AWS Access Key ID [decoded: percent]")
               for f in scan_text(text))


def test_binary_padding_does_not_hide_a_key():
    import base64
    blob = base64.b64encode(AWS_KEY.encode() + b"\x00" * 3).decode()
    assert any(f["label"].startswith("AWS Access Key ID [decoded: base64]")
               for f in scan_text("blob = " + blob))


def test_wrapped_base64_is_decoded():
    b = _b64(AWS_KEY)
    wrapped = "\n".join(b[i:i + 12] for i in range(0, len(b), 12))
    assert any(f["label"].startswith("AWS Access Key ID [decoded: base64]")
               for f in scan_text("blob =\n" + wrapped))


def test_base64url_is_decoded():
    import base64
    u = base64.urlsafe_b64encode(bytes([0xFB, 0xFF, 0xFB]) + ("??" + AWS_KEY).encode()).decode()
    assert any(f["label"].startswith("AWS Access Key ID [decoded: base64]")
               for f in scan_text("blob = " + u))


def test_decoded_content_does_not_add_entropy_only_findings():
    # Entropy is the noisy layer; on deliberately opaque decoded content it
    # is a false-positive surface (a JSON id field here), so decoded hits are
    # limited to pattern/assignment layers.
    import base64
    hex_id = "0123456789abcdef" * 3   # assembled so the self-scan stays clean
    blob = base64.b64encode(('{"id": "%s"}' % hex_id).encode()).decode()
    assert scan_text("cfg = " + blob) == []

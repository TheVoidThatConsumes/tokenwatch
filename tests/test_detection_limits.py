"""Pins the documented heuristic tradeoffs in SECURITY.md.

Each test asserts the CURRENT behavior. If a deliberate tuning change moves
one of these limits, update SECURITY.md and this test together -- that is the
whole point of the pin.
"""

import hashlib

from tokenwatch.scanner_core import scan_text

# Computed at runtime so the source contains no secret-shaped literal.
SHA256_HEX = hashlib.sha256(b"tokenwatch detection limits").hexdigest()

# Assembled at runtime so the source contains no secret-shaped literal.
SHORT_MIXED = "AbCd1234" + "EfGh5678"
TWENTY_MIXED = "A1b2C3d4" + "E5f6G7h8" + "I9j0"
ALL_LETTERS_PLUS_DIGIT = "AbCdEfGhIjKlMnOpQrStUvW" + "1"
PADDED_MIXED = "AbCdEfGhIjKlMnOpQrStUvW" + "="


def layers(text):
    return [(f["label"], f["layer"]) for f in scan_text(text)]


def test_short_quoted_token_is_only_caught_in_assignment_context():
    # L1: below the 20-char generic floor, only assignment context catches it.
    assert layers(f'header = "{SHORT_MIXED}"') == []
    assert layers(f'password = "{SHORT_MIXED}"') == [
        ("Generic Secret Assignment", "assignment"),
    ]


def test_twenty_char_boundary_is_scanned():
    # L1 boundary: exactly 20 chars with a digit reaches the entropy layer.
    assert any(label.startswith("High-entropy") for label, _ in layers(
        f'x = "{TWENTY_MIXED}"'
    ))


def test_all_letter_mixed_case_value_is_treated_as_identifier():
    # L2: a candidate with no digit and none of +=$ is treated as a word,
    # even when separators (_ - / .) are present.
    assert layers('value = "AbCdEfGhIjKlMnOpQrStUvWx"') == []
    assert layers('value = "America/Los_Angeles_County"') == []
    # A digit or one of +=$ lifts the filter.
    assert any(label.startswith("High-entropy") for label, _ in layers(
        f'value = "{ALL_LETTERS_PLUS_DIGIT}"'
    ))
    assert any(label.startswith("High-entropy") for label, _ in layers(
        f'value = "{PADDED_MIXED}"'
    ))


def test_camel_case_assignment_is_treated_as_identifier():
    # L2: no-digit camelCase in assignment context is skipped too.
    assert layers('token = "getElementById"') == []


def test_hex_in_digest_context_is_skipped_but_assignment_still_catches():
    # L3: digest-ish context silences the entropy layer...
    assert layers(f'checksum = "{SHA256_HEX}"') == []
    assert layers(f'"etag": "{SHA256_HEX}"') == []
    assert layers(f'commit = "{SHA256_HEX}"') == []
    # ...but assignment context still catches a secret-named field.
    assert layers(f'token = "{SHA256_HEX}"') == [
        ("Generic Secret Assignment", "assignment"),
    ]


def test_hmac_metadata_is_treated_as_digest():
    # L4: hmac metadata is a MAC, not a secret...
    assert layers(f'hmac = "{SHA256_HEX}"') == []
    # ...while an unlabelled hex value is still scored.
    assert any(label.startswith("High-entropy") for label, _ in layers(
        f'x = "{SHA256_HEX}"'
    ))

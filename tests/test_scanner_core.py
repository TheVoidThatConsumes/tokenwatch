"""Detection-layer regression tests (TW-07, TW-16, TW-20)."""

import hashlib
import string

import pytest

from conftest import (
    AWS_KEY, AWS_SECRET, GITHUB_FINE_PAT, GITHUB_PAT, STRIPE_LIVE, HEX64, DB_DSN,
)
from tokenwatch.baseline import finding_fingerprint
from tokenwatch.scanner_core import (
    decode_bytes, entropy_threshold, scan_composites, scan_text, shannon_entropy,
    _redact,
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


# ---------------------------------------------------------------------------
# TW-I2: composite pairing (AWS key + secret, GitHub token + context)
# ---------------------------------------------------------------------------

def _composites(text):
    return [f for f in scan_text(text) if f["layer"] == "composite"]


def test_aws_pair_is_one_composite_finding():
    findings = scan_text(
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n")
    assert len(findings) == 1, findings
    finding = findings[0]
    assert finding["label"] == "AWS Access Key Pair"
    assert finding["severity"] == "high"
    assert finding["layer"] == "composite"
    # Reported at the conclusive half (the secret), not the key id line.
    assert finding["line"] == 2
    # Both halves stay redacted in the displayed match.
    assert AWS_KEY not in finding["match"]
    assert AWS_SECRET not in finding["match"]


def test_aws_pair_requires_both_halves():
    key_only = scan_text(f'aws_access_key_id = "{AWS_KEY}"')
    assert [f["label"] for f in key_only] == ["AWS Access Key ID"]

    secret_only = scan_text(f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}")
    assert [f["label"] for f in secret_only] == ["AWS Secret Access Key (heuristic)"]

    assert _composites(f'aws_access_key_id = "{AWS_KEY}"') == []
    assert _composites(f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}") == []


def test_aws_pair_outside_the_proximity_window_stays_single():
    text = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
            + "filler = 1\n" * 10
            + f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n")
    assert _composites(text) == []
    assert any(f["label"] == "AWS Access Key ID" for f in scan_text(text))
    assert any(f["label"].startswith("AWS Secret Access Key") for f in scan_text(text))


def test_github_pair_is_one_composite_finding():
    findings = scan_text(f"GITHUB_TOKEN={GITHUB_PAT}")
    assert len(findings) == 1, findings
    assert findings[0]["label"] == "GitHub Token Pair"
    assert findings[0]["severity"] == "high"
    assert GITHUB_PAT not in findings[0]["match"]


def test_github_authorization_header_pairs_and_dedupes_the_bearer_hit():
    findings = scan_text(f"Authorization: Bearer {GITHUB_FINE_PAT}")
    assert [f["label"] for f in findings] == ["GitHub Token Pair"]


def test_github_pair_requires_both_halves():
    # A token without GitHub context stays a single-token finding.
    token_only = scan_text(f'token = "{GITHUB_PAT}"')
    assert [f["label"] for f in token_only] == ["GitHub Personal Access Token"]
    assert _composites(f'token = "{GITHUB_PAT}"') == []

    # Context without a token is quiet (assembled so the source is not itself
    # a high-entropy quoted assignment).
    context_only = "GITHUB_TOKEN=" + "changeme"
    assert scan_text(context_only) == []


def test_github_single_token_patterns_are_kept_when_alone():
    # Every standalone GitHub shape still hits its own pattern.
    for text, expected in (
        (f'token = "{GITHUB_PAT}"', "GitHub Personal Access Token"),
        (f'token = "{GITHUB_FINE_PAT}"', "GitHub Fine-grained"),
    ):
        assert any(label.startswith(expected) for label in labels(text)), text


def test_composite_supersedes_the_single_findings_it_covers():
    # One pair is one finding: neither half is reported again on its own.
    for text in (
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}",
        f"GITHUB_TOKEN={GITHUB_PAT}",
    ):
        found = [f["label"] for f in scan_text(text)]
        assert len(found) == 1 and found[0].endswith("Pair"), found


def test_composite_is_never_reported_twice():
    pair = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n")
    # The identical pair repeated: one composite, and the duplicate pair's
    # halves keep their single findings rather than disappearing silently.
    found = [f["label"] for f in scan_text(pair * 2)]
    assert found.count("AWS Access Key Pair") == 1
    assert "AWS Access Key ID" in found
    assert "AWS Secret Access Key (heuristic)" in found


def test_composite_fingerprint_binds_both_halves_and_is_stable():
    def first(text):
        finding = _composites(text)[0]
        finding["file"] = "config/.env"
        return finding

    pair = first(f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}")
    # Reformatting the assignment does not change the identity...
    reformatted = first(
        f'aws_secret_access_key: "{AWS_SECRET}"\naws_access_key_id: {AWS_KEY}')
    assert reformatted["match_sha256"] == pair["match_sha256"]
    assert finding_fingerprint(reformatted) == finding_fingerprint(pair)

    # ...but either half changing does break the baseline binding.
    other_key = first(
        f"AWS_ACCESS_KEY_ID={'AKIA' + 'QRSTUVWXYZ234567'}\n"
        f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}")
    other_secret = first(
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET[:-1]}Z")
    assert other_key["match_sha256"] != pair["match_sha256"]
    assert other_secret["match_sha256"] != pair["match_sha256"]


def test_github_composite_fingerprint_is_stable_across_formatting():
    def first(text):
        finding = _composites(text)[0]
        finding["file"] = "ci.yml"
        return finding

    eq_form = first(f"GITHUB_TOKEN={GITHUB_PAT}")
    colon_form = first(f"github_token: {GITHUB_PAT}")
    assert eq_form["match_sha256"] == colon_form["match_sha256"]
    assert finding_fingerprint(eq_form) == finding_fingerprint(colon_form)
    # A different context is a different composite.
    header = first(f"Authorization: Bearer {GITHUB_PAT}")
    assert header["match_sha256"] != eq_form["match_sha256"]


def test_decoded_pair_is_a_composite():
    import base64
    inner = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
             f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}")
    blob = base64.b64encode(inner.encode()).decode()
    findings = scan_text("cfg = " + blob)
    assert [f["label"] for f in findings] == ["AWS Access Key Pair [decoded: base64]"]


def test_aws_pair_proximity_window_boundary():
    # Pinned: halves 5 lines apart still pair, 6 lines apart do not.
    def pair_count(gap):
        text = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
                + "filler = 1\n" * (gap - 1)
                + f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n")
        return len(_composites(text))

    assert pair_count(5) == 1
    assert pair_count(6) == 0


def test_aws_pair_does_not_hide_other_patterns_on_its_lines():
    second_key = "AKIA" + "QRSTUVWXYZ234567"
    found = labels(
        f"AWS_ACCESS_KEY_ID={AWS_KEY} other = {second_key}\n"
        f'AWS_SECRET_ACCESS_KEY={AWS_SECRET} gh = "{GITHUB_PAT}"\n')
    assert found.count("AWS Access Key Pair") == 1
    # The unpaired second key id on the key line is still reported.
    assert "AWS Access Key ID" in found
    # An unrelated secret on the secret line is still reported.
    assert "GitHub Personal Access Token" in found


def test_github_pair_does_not_hide_other_patterns_on_its_lines():
    jwt = ("eyJ" + "hbGciOiJIUzI1NiJ9" + "."
           + "eyJzdWIiOiIxIn0" + "." + "c2lnbmF0dXJlMTIz")
    found = labels(
        f'GITHUB_TOKEN= stripe = "{STRIPE_LIVE}"\n'
        f'{GITHUB_PAT} jwt = "{jwt}"\n')
    assert found.count("GitHub Token Pair") == 1
    assert "Stripe Live Secret Key" in found   # context half's line
    assert "JWT Structure" in found            # token half's line


def test_aws_pair_identity_binds_the_full_secret_value():
    # The pattern stops at 40 chars; the identity must not, or two values
    # differing only past position 40 would share a fingerprint.
    def identity(suffix):
        finding = _composites(
            f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}{suffix}")[0]
        return finding["match_sha256"]

    assert identity("TAILA") != identity("TAILB")


def test_composite_covers_both_half_lines_for_every_rule():
    # Consistency: AWS (key + secret) and GitHub (context + token) both claim
    # both half lines for the weaker-layer dedupe.
    _aws, aws = scan_composites(
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}")
    assert aws.lines == {1, 2}
    _github, github = scan_composites(f"GITHUB_TOKEN=\n{GITHUB_PAT}")
    assert github.lines == {1, 2}
    # Only findings that actually exist are in the supersede spans.
    assert len(aws.spans) == 2
    assert len(github.spans) == 1


def test_decoded_lone_half_of_a_reported_pair_is_not_reported_again():
    import base64
    pair = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n")
    key_blob = base64.b64encode(AWS_KEY.encode()).decode()
    secret_blob = base64.b64encode(
        f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}".encode()).decode()
    found = [f["label"] for f in scan_text(
        pair + "b1 = " + key_blob + "\nb2 = " + secret_blob)]
    assert found == ["AWS Access Key Pair"]


def test_key_id_inside_the_secret_value_is_not_paired_with_itself():
    # A 40-char value starting with an AKIA-shaped run is one secret, not a
    # key + secret pair (the "/" keeps the key regex's trailing word boundary).
    value = "AKIA" + "ABCDEFGHIJKLMNOP" + "/" + "x" * 19
    found = labels(f"AWS_SECRET_ACCESS_KEY={value}")
    assert not any(label.startswith("AWS Access Key Pair") for label in found)
    assert "AWS Access Key ID" in found
    assert "AWS Secret Access Key (heuristic)" in found


def test_interleaved_pairing_is_nearest_in_line_order():
    # Documented limitation: each strong half picks its nearest weak half and
    # a weak half can serve several strong halves, so the first key is left
    # single here. Reordering lines can re-pair halves.
    second_key = "AKIA" + "QRSTUVWXYZ234567"
    text = (f"AWS_ACCESS_KEY_ID={AWS_KEY}\n"
            f"AWS_ACCESS_KEY_ID={second_key}\n"
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n"
            f"AWS_SECRET_ACCESS_KEY={AWS_SECRET[:-1]}Z\n")
    assert [(f["label"], f["line"]) for f in scan_text(text)] == [
        ("AWS Access Key Pair", 3),
        ("AWS Access Key Pair", 4),
        ("AWS Access Key ID", 1),
    ]

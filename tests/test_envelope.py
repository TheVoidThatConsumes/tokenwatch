"""Envelope/schema contract tests."""

import re

from conftest import AWS_KEY, assert_valid_envelope
from tokenwatch import __version__
from tokenwatch.envelope import build_envelope, label_to_subtype
from tokenwatch.scanner_core import coverage_gap, scan_text


def test_non_scored_finding_is_propagated_and_counted():
    # DECISIONS.md: non-scored findings must be visible to the suite gate.
    gap = coverage_gap(".", "history truncated")
    envelope = build_envelope([gap], ".")
    assert envelope["findings"][0]["non_scored"] is True
    assert envelope["summary"]["non_scored_count"] == 1
    assert_valid_envelope(envelope)


def test_scored_findings_have_no_non_scored_flag():
    finding = scan_text(f'aws = "{AWS_KEY}"')[0]
    finding["file"] = "x.py"  # walkers attach the path; scan_text only knows lines
    envelope = build_envelope([finding], ".")
    assert "non_scored" not in envelope["findings"][0]
    assert envelope["summary"]["non_scored_count"] == 0


def test_summary_has_exactly_schema_keys():
    envelope = build_envelope([], ".")
    assert set(envelope["summary"]) == {
        "total", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "non_scored_count",
    }


def test_warnings_are_included():
    envelope = build_envelope([], ".", warnings=["workflow tamper detected"])
    assert envelope["warnings"] == ["workflow tamper detected"]


def test_envelope_carries_tool_version():
    # TW-15: never report "unknown" when running from source.
    envelope = build_envelope([], ".")
    assert envelope["tool_version"] == __version__ != "unknown"


def test_ids_match_schema_pattern_for_every_known_label():
    labels = [
        "AWS Access Key ID", "AWS Access Key Pair",
        "GitHub Personal Access Token", "GitHub Token Pair",
        "GitHub Fine-grained Personal Access Token", "Stripe Live Secret Key",
        "Generic Secret Assignment", "High-entropy string (score 4.10)",
        "Shallow clone — history truncated", "History scan timed out",
        "History hidden by ignore patterns", "Commit could not be scanned",
        "Scan failed", "Scan coverage gap", "Totally unknown label",
    ]
    findings = [{
        "label": label, "severity": "medium", "file": "f", "line": 1,
        "match": None, "layer": "pattern",
    } for label in labels]
    envelope = build_envelope(findings, ".")
    pattern = re.compile(r"^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$")
    for finding in envelope["findings"]:
        assert pattern.match(finding["id"]), finding["id"]
    assert_valid_envelope(envelope)


def test_subtype_lookup_is_prefix_based():
    assert label_to_subtype("High-entropy string (score 4.1)") == "ENTROPY"
    assert label_to_subtype("Shallow clone — history truncated") == "SHALLOW"
    assert label_to_subtype("something new") == "GENERIC"


def test_composite_labels_keep_their_provider_subtype():
    # TW-I2: a pair must stay in the same provider family as its halves.
    assert label_to_subtype("AWS Access Key Pair") == "AWS"
    assert label_to_subtype("GitHub Token Pair") == "GITHUB"


def test_empty_envelope_is_valid():
    envelope = build_envelope([], ".")
    assert envelope["findings"] == []
    assert envelope["summary"]["total"] == 0
    assert_valid_envelope(envelope)

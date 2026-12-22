"""Benchmark harness tests (TW-I6).

The metric arithmetic is tested with an injected classifier (exact numbers,
no scanner dependency), then the real scanner is run over the synthetic
fragment-assembled fixture corpus and its numbers are pinned, so a detection
change moves the benchmark.
"""

import importlib.util
import io
import json
import subprocess
import sys

import pytest

from conftest import REPO_ROOT
from tokenwatch.benchmark import (
    _ratio, compute_report, format_report, load_corpus, main, run,
)

FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "secretbench"

# Assembled at runtime: the source itself holds no secret-shaped literal.
SECRET_SHAPED = "AKIA" + "ABCDEFGHIJKLMNOP"


def _load_assembler():
    """Import tests/fixtures/secretbench/assemble.py (not a package)."""
    spec = importlib.util.spec_from_file_location(
        "secretbench_fixture", FIXTURE_DIR / "assemble.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_jsonl(path, records):
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Metric arithmetic: exact numbers from a stub classifier
# ---------------------------------------------------------------------------

def test_metrics_are_exact_on_a_hand_made_corpus(tmp_path):
    corpus = _write_jsonl(tmp_path / "corpus.jsonl", [
        {"text": "s1", "label": "secret", "category": "a"},
        {"text": "s2", "label": "secret", "category": "a"},
        {"text": "b1", "label": "benign", "category": "b"},
        {"text": "b2", "label": "benign", "category": "b"},
    ])
    samples, skipped, warnings = load_corpus(corpus)
    assert (len(samples), skipped, warnings) == (4, 0, [])

    predictions = {
        "s1": ["detector-a"],
        "s2": [],
        "b1": ["detector-b"],
        "b2": [],
    }
    report = compute_report(samples, classify=lambda text: predictions[text])

    assert report["samples"] == {
        "total": 4, "secret": 2, "benign": 2, "skipped": 0,
    }
    overall = report["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"], overall["tn"]) == (1, 1, 1, 1)
    assert overall["precision"] == 0.5
    assert overall["recall"] == 0.5
    assert overall["f1"] == 0.5

    a = report["per_detector"]["detector-a"]
    assert (a["tp"], a["fp"], a["fn"], a["tn"]) == (1, 0, 1, 2)
    assert a["precision"] == 1.0
    assert a["recall"] == 0.5
    assert a["f1"] == 0.6667

    b = report["per_detector"]["detector-b"]
    assert (b["tp"], b["fp"], b["fn"], b["tn"]) == (0, 1, 2, 1)
    assert b["precision"] == 0.0
    assert b["recall"] == 0.0
    assert b["f1"] == 0.0

    assert report["by_label"] == {
        "secret": {"total": 2, "detected": 1, "missed": 1},
        "benign": {"total": 2, "flagged": 1, "clean": 1},
    }
    # Triage lists carry identity, never the scanned text.
    assert report["false_negatives"] == [{"line": 2, "category": "a"}]
    assert report["false_positives"] == [
        {"line": 3, "category": "b", "detectors": ["detector-b"]},
    ]


def test_undefined_metrics_are_null_not_zero(tmp_path):
    # A classifier that never fires has no positive predictions: precision is
    # undefined (None), not 0.0.
    corpus = _write_jsonl(tmp_path / "corpus.jsonl", [
        {"text": "s1", "label": "secret"},
    ])
    samples, _skipped, _warnings = load_corpus(corpus)
    report = compute_report(samples, classify=lambda text: [])
    assert report["overall"]["precision"] is None
    assert report["overall"]["recall"] == 0.0
    assert report["per_detector"] == {}

    # No secret samples at all: recall is undefined.
    corpus = _write_jsonl(tmp_path / "benign.jsonl", [
        {"text": "b1", "label": "benign"},
    ])
    samples, _skipped, _warnings = load_corpus(corpus)
    report = compute_report(samples, classify=lambda text: [])
    assert report["overall"]["recall"] is None
    assert report["overall"]["precision"] is None


def test_ratio_rounds_half_up():
    # 1/32 is exactly 0.03125: half-up gives 0.0313, banker's rounding 0.0312.
    assert _ratio(1, 32) == 0.0313
    assert _ratio(3, 32) == 0.0938
    assert _ratio(1, 3) == 0.3333
    assert _ratio(0, 0) is None


# ---------------------------------------------------------------------------
# Corpus loading edge cases
# ---------------------------------------------------------------------------

def test_malformed_lines_are_skipped_with_warnings(tmp_path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        '{"text": "ok", "label": "benign"}\n'
        "\n"
        "not json at all\n"
        '["not", "an", "object"]\n'
        '{"label": "secret"}\n'
        '{"text": "x", "label": "maybe"}\n'
        '{"text": "y", "label": true}\n'
        '{"text": "z", "label": 1, "category": 42}\n',
        encoding="utf-8",
    )
    samples, skipped, warnings = load_corpus(corpus)

    # Booleans and 1/0 are labels; a non-string category is ignored, not a
    # reason to drop an otherwise valid sample.
    assert [(sample.text, sample.label, sample.category) for sample in samples] == [
        ("ok", "benign", ""),
        ("y", "secret", ""),
        ("z", "secret", ""),
    ]
    assert skipped == 4
    assert len(warnings) == 4
    assert all(warning.startswith("line ") for warning in warnings)


@pytest.mark.parametrize("line", [
    '{"text": "x" "label": "secret" ' + SECRET_SHAPED,          # malformed JSON
    '["' + SECRET_SHAPED + '"]',                                # non-object
    '{"text": 7, "label": "secret", "note": "' + SECRET_SHAPED + '"}',  # text not a string
    '{"text": "x", "label": "' + SECRET_SHAPED + '"}',          # unrecognized label
])
def test_warnings_never_echo_record_content(tmp_path, line):
    # A malformed record may still hold a secret: every skip path must warn
    # with a line number and a reason, never with a field value.
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(line + "\n", encoding="utf-8")

    samples, skipped, warnings = load_corpus(corpus)

    assert samples == []
    assert skipped == 1
    assert len(warnings) == 1
    assert warnings[0].startswith("line 1: ")
    assert SECRET_SHAPED not in warnings[0]


def test_cli_reports_skipped_lines_on_stderr(tmp_path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text('{"text": "ok", "label": "benign"}\nbroken\n', encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert run(corpus, out=out, err=err) == 0
    assert "warning: line 2: skipped malformed JSON" in err.getvalue()
    assert "1 skipped" in out.getvalue()


def test_empty_corpus_reports_null_metrics_and_exits_2(tmp_path):
    corpus = tmp_path / "empty.jsonl"
    corpus.write_text("\n\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert run(corpus, json_output=True, out=out, err=err) == 2

    report = json.loads(out.getvalue())
    assert report["samples"] == {
        "total": 0, "secret": 0, "benign": 0, "skipped": 0,
    }
    assert report["overall"] == {
        "tp": 0, "fp": 0, "fn": 0, "tn": 0,
        "precision": None, "recall": None, "f1": None,
    }
    assert report["per_detector"] == {}
    assert "no usable samples" in err.getvalue()


def test_fully_malformed_corpus_exits_2(tmp_path):
    # CI must not pass on a corpus that measured nothing.
    corpus = tmp_path / "broken.jsonl"
    corpus.write_text("broken\n" + "[" + SECRET_SHAPED + "]\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    assert run(corpus, out=out, err=err) == 2
    assert "2 skipped" in out.getvalue()
    assert "no usable samples" in err.getvalue()


def test_limit_bounds_a_corpus_and_counts_valid_samples(tmp_path):
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(
        "broken\n"
        + "".join(
            json.dumps({"text": f"x{i}", "label": "benign"}) + "\n"
            for i in range(10)
        ),
        encoding="utf-8",
    )
    samples, skipped, warnings = load_corpus(corpus, limit=3)
    assert [sample.text for sample in samples] == ["x0", "x1", "x2"]
    assert skipped == 1
    assert len(warnings) == 1


def test_missing_corpus_exits_2(tmp_path, capsys):
    assert main([str(tmp_path / "does-not-exist.jsonl")]) == 2
    assert "cannot read corpus" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Synthetic fixture corpus: real scanner, pinned numbers
# ---------------------------------------------------------------------------

def test_synthetic_fixture_corpus_is_pinned(tmp_path):
    assembler = _load_assembler()
    corpus = tmp_path / "mini.jsonl"
    assert assembler.write_corpus(corpus) == 18

    samples, skipped, warnings = load_corpus(corpus)
    assert (len(samples), skipped, warnings) == (18, 0, [])

    report = compute_report(samples, corpus=corpus)
    overall = report["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"], overall["tn"]) == (9, 2, 1, 6)
    assert overall["precision"] == 0.8182
    assert overall["recall"] == 0.9
    assert overall["f1"] == 0.8571

    assert report["by_label"] == {
        "secret": {"total": 10, "detected": 9, "missed": 1},
        "benign": {"total": 8, "flagged": 2, "clean": 6},
    }

    detectors = report["per_detector"]
    assert len(detectors) == 10
    # The documented-example AWS key is a real false positive of the pattern.
    assert detectors["pattern:AWS Access Key ID"]["tp"] == 1
    assert detectors["pattern:AWS Access Key ID"]["fp"] == 1
    # A JWT example is reported by the structural rule but is not a credential.
    assert detectors["pattern:JWT Structure"]["tp"] == 0
    assert detectors["pattern:JWT Structure"]["fp"] == 1
    # The encoded key is caught by the decoding layer and the AWS pair by the
    # composite layer.
    assert detectors["decoding"]["tp"] == 1
    assert detectors["composite:AWS Access Key Pair"]["tp"] == 1
    assert detectors["composite:GitHub Token Pair"]["tp"] == 1

    # The corpus is deliberately unbalanced (10 secret / 8 benign): pin the
    # derived denominators per detector so a swapped FN/TN computation fails.
    assignment = detectors["assignment"]
    assert (assignment["fn"], assignment["tn"]) == (9, 8)
    assert assignment["recall"] == 0.1
    assert (detectors["pattern:JWT Structure"]["fn"],
            detectors["pattern:JWT Structure"]["tn"]) == (10, 7)
    for entry in detectors.values():
        assert entry["fn"] == 10 - entry["tp"]
        assert entry["tn"] == 8 - entry["fp"]

    # Triage lists: the two flagged benign samples and the one missed secret.
    assert len(report["false_positives"]) == 2
    assert len(report["false_negatives"]) == 1
    assert report["false_negatives"][0]["category"] == "auth-token"


def test_fixture_manifest_contains_no_secret_shaped_literal():
    # Fragments are the whole point: the manifest and the assembler must stay
    # clean under tokenwatch's own scan or the self-scan gate fails.
    from tokenwatch.file_walker import scan_directory

    assert scan_directory(FIXTURE_DIR) == []


def test_module_cli_emits_json(tmp_path):
    assembler = _load_assembler()
    corpus = tmp_path / "mini.jsonl"
    assembler.write_corpus(corpus)
    result = subprocess.run(
        [sys.executable, "-m", "tokenwatch.benchmark", str(corpus),
         "--limit", "2", "--json"],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["samples"]["total"] == 2
    assert set(report) == {
        "corpus", "samples", "overall", "by_label", "per_detector",
        "false_positives", "false_negatives",
    }


def test_human_report_has_both_tables(tmp_path):
    corpus = _write_jsonl(tmp_path / "corpus.jsonl", [
        {"text": "s1", "label": "secret"},
        {"text": "b1", "label": "benign"},
    ])
    samples, _skipped, _warnings = load_corpus(corpus)
    report = compute_report(samples, classify=lambda text: ["detector-a"] if text == "s1" else [])
    text = format_report(report)
    assert "overall" in text
    assert "detector-a" in text
    assert "confusion by label:" in text
    assert "secret  1/1 detected, 0 missed" in text
    assert "benign  0/1 flagged, 1 clean" in text


def test_long_detector_name_keeps_the_table_aligned(tmp_path):
    long_name = "pattern:" + "VeryLongRuleLabel" * 4  # 72 chars
    corpus = _write_jsonl(tmp_path / "corpus.jsonl", [
        {"text": "s1", "label": "secret"},
    ])
    samples, _skipped, _warnings = load_corpus(corpus)
    report = compute_report(samples, classify=lambda text: [long_name])
    lines = format_report(report).splitlines()
    table = [line for line in lines if "detector" in line or long_name in line
             or line.strip().startswith("overall")]
    assert any(long_name in line for line in table)
    assert len({len(line) for line in table}) == 1

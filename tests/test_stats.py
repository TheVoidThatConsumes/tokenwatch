"""Detection statistics tests (TW-I3).

`--stats` is an opt-in observability mode: per-detector candidate/reported/
accepted counters plus rejection reasons. accepted/reported is a *proxy* for
precision -- acceptance is a baseline review decision, not ground truth -- so
these tests pin the arithmetic and the labeled corpus, not a claim that a
detector is "correct".
"""

import base64
import hashlib
import json
import subprocess
import sys

from conftest import (
    AWS_KEY, AWS_SECRET, HEX64, REPO_ROOT, assert_valid_envelope,
    commit_all, init_repo, parse_envelope, run_cli,
)
from tokenwatch.baseline import finding_fingerprint
from tokenwatch.envelope import build_envelope
from tokenwatch.file_walker import scan_directory
from tokenwatch.scanner_core import ScanStats, detector_for_finding, scan_text

STRONG_SECRET = "xK9m" + "Q2pL8" + "vN4wR7" + "tY1zA5bC3dE"
CORPUS = REPO_ROOT / "tests" / "fixtures" / "stats_corpus" / "manifest.json"


def _detectors(stats):
    return stats.as_dict()["detectors"]


def _assert_stats_invariant(stats_dict):
    """candidates == reported + sum(rejections) for every detector."""
    for detector, entry in stats_dict["detectors"].items():
        rejected = sum(entry.get("rejections", {}).values())
        assert entry["candidates"] == entry["reported"] + rejected, detector


# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------

def test_counters_on_a_mixed_fixture():
    text = (
        f'aws = "{AWS_KEY}"\n'
        f'AWS_ACCESS_KEY_ID={AWS_KEY}\n'
        f'AWS_SECRET_ACCESS_KEY={AWS_SECRET}\n'
        f"DB_PASSWORD={STRONG_SECRET}\n"
        f'val = "{HEX64}"\n'
    )
    stats = ScanStats()
    findings = scan_text(text, stats=stats)
    detectors = _detectors(stats)

    # A pair supersedes its halves: both key-ID hits were examined, one was
    # reported on its own line and one was folded into the pair; the secret
    # half was not reported at all.
    assert detectors["pattern:AWS Access Key ID"]["candidates"] == 2
    assert detectors["pattern:AWS Access Key ID"]["reported"] == 1
    assert detectors["pattern:AWS Access Key ID"]["rejections"] == {
        "superseded-by-composite": 1,
    }
    assert detectors["pattern:AWS Secret Access Key (heuristic)"]["candidates"] == 1
    assert detectors["pattern:AWS Secret Access Key (heuristic)"]["reported"] == 0
    assert detectors["pattern:AWS Secret Access Key (heuristic)"]["rejections"] == {
        "superseded-by-composite": 1,
    }
    assert detectors["composite:AWS Access Key Pair"]["candidates"] == 1
    assert detectors["composite:AWS Access Key Pair"]["reported"] == 1

    # Assignment: one literal kept, one placeholder-grade value rejected.
    assert detectors["assignment"]["candidates"] == 2
    assert detectors["assignment"]["reported"] == 1
    assert detectors["assignment"]["rejections"] == {"below-entropy-threshold": 1}

    # Entropy: the quoted AWS key is a candidate but fails the class filter;
    # the 64-hex value is reported.
    assert detectors["entropy"]["candidates"] == 2
    assert detectors["entropy"]["reported"] == 1
    assert detectors["entropy"]["rejections"] == {"single-character-class": 1}

    # Decoding attempts are counted; nothing decodable here was a secret.
    assert detectors["decoding"]["reported"] == 0

    # Nothing was reviewed, so no detector gets a numeric precision score.
    assert detectors["pattern:AWS Access Key ID"]["precision_proxy"] is None
    assert detectors["assignment"]["precision_proxy"] is None

    assert stats.unbalanced() == {}
    # For a working-tree scan (no later dedupe), reported reconciles exactly.
    assert stats.as_dict()["totals"]["reported"] == len(findings)


def test_entropy_rejection_reasons_are_counted():
    text = (
        'p = "/usr/local/lib/python3.12/site-packages/foo.py"\n'
        'integrity = "sha512-abcdefghijklmnopqrstuvwxyz0123456789"\n'
        'id = "123e4567-e89b-12d3-a456-426614174000"\n'
        'v = "America/Los_Angeles_County"\n'
        'checksum = "' + hashlib.sha1(b"x").hexdigest() + '"\n'
        'x = "01234567890123456789"\n'
        'y = "aaaaaaaaaaaaaaaaaaa1"\n'
    )
    stats = ScanStats()
    assert scan_text(text, stats=stats) == []
    assert _detectors(stats)["entropy"]["rejections"] == {
        "path-like": 1,
        "integrity-hash": 1,
        "uuid": 1,
        "no-digit-no-symbol": 1,
        "checksum-context": 1,
        "single-character-class": 1,
        "below-threshold": 1,
    }


def test_stats_are_optional_and_do_not_change_findings():
    text = f'aws = "{AWS_KEY}"\nDB_PASSWORD={STRONG_SECRET}\n'
    plain = scan_text(text)
    stats = ScanStats()
    with_stats = scan_text(text, stats=stats)
    assert with_stats == plain  # no extra keys on findings


def test_precision_proxy_is_null_without_review_evidence():
    # reported but never accepted -> None, not 0.0: no human reviewed it.
    stats = ScanStats()
    scan_text(f'aws = "{AWS_KEY}"', stats=stats)
    entry = _detectors(stats)["pattern:AWS Access Key ID"]
    assert entry["reported"] == 1
    assert entry["accepted"] == 0
    assert entry["precision_proxy"] is None

    # Nothing reported at all -> also None.
    empty = ScanStats()
    scan_text("x = 1\n", stats=empty)
    assert empty.as_dict()["totals"]["precision_proxy"] is None


def test_invariant_on_probe_blobs():
    # Reviewer probes: an ordinary-sentence base64 blob and a 32-char alnum
    # blob. Every candidate must end in reported or a named rejection.
    probes = [
        "note = " + base64.b64encode(b"hello world, just an ordinary sentence").decode(),
        'token = "' + "A1b2C3d4" * 4 + '"',
    ]
    for text in probes:
        stats = ScanStats()
        scan_text(text, stats=stats)
        assert stats.unbalanced() == {}, text


def test_invariant_holds_on_the_whole_repository():
    # The self-scan probe: the invariant is a property of the counters, not of
    # a hand-picked fixture.
    stats = ScanStats()
    findings = scan_directory(REPO_ROOT, stats=stats)
    assert stats.unbalanced() == {}
    assert stats.as_dict()["totals"]["reported"] == len(findings)


def test_inline_suppressed_findings_are_not_counted_as_reported(tmp_path, capsys):
    # Suppression happens after scanning; a detector must not be credited for
    # a finding the user never sees.
    (tmp_path / "a.py").write_text(f'aws = "{AWS_KEY}"  # tokenwatch: ignore\n')
    code, out, _err = run_cli(["scan", str(tmp_path), "--json", "--stats"], capsys)
    assert code == 0
    data = parse_envelope(out)
    assert data["findings"] == []
    assert data["stats"]["totals"]["reported"] == 0
    assert data["stats"]["detectors"]["pattern:AWS Access Key ID"]["reported"] == 0
    assert data["stats"]["detectors"]["pattern:AWS Access Key ID"]["rejections"] == {
        "inline-suppressed": 1,
    }


# ---------------------------------------------------------------------------
# Baseline acceptance (the precision proxy numerator)
# ---------------------------------------------------------------------------

def test_baseline_accepted_counts_per_detector(tmp_path, capsys):
    leaked = tmp_path / "leaked.py"
    leaked.write_text(f'aws = "{AWS_KEY}"\n')

    from tokenwatch.file_walker import scan_directory
    finding = scan_directory(tmp_path)[0]
    baseline = tmp_path / "base.json"
    baseline.write_text(json.dumps({
        "version": 1,
        "entries": [{
            "fingerprint": finding_fingerprint(finding),
            "reason": "known fixture, not a real credential",
            "expires": "2099-12-31",
        }],
    }))

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--stats", "--json"],
        capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert_valid_envelope(data)
    entry = data["stats"]["detectors"]["pattern:AWS Access Key ID"]
    assert entry["reported"] == 1
    assert entry["accepted"] == 1
    assert entry["precision_proxy"] == 1.0


def test_history_stats_can_exceed_deduped_findings(tmp_path, capsys):
    # Documented caveat: the history walker reports a repeated secret once,
    # but each unique blob was scanned (and counted) separately.
    repo = init_repo(tmp_path)
    target = repo / "leaked.py"
    target.write_text(f'aws = "{AWS_KEY}"\nfirst = 1\n')
    commit_all(repo, "one")
    target.write_text(f'aws = "{AWS_KEY}"\nsecond = 2\n')
    commit_all(repo, "two")

    code, out, _err = run_cli(
        ["scan", str(repo), "--history", "--stats", "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert "stats" in data
    _assert_stats_invariant(data["stats"])
    assert data["stats"]["totals"]["reported"] > len(data["findings"])


def test_composite_cap_is_counted():
    lines = []
    for i in range(40):
        # Distinct halves so every pair has a distinct identity.
        lines.append(
            f"AWS_ACCESS_KEY_ID={'AKIA' + f'{i:016d}'}\n"
            f"AWS_SECRET_ACCESS_KEY={f'{i:040d}'}\n"
        )
    stats = ScanStats()
    findings = scan_text("".join(lines), stats=stats)
    assert len([f for f in findings if f["layer"] == "composite"]) == 32

    entry = _detectors(stats)["composite:AWS Access Key Pair"]
    assert entry["reported"] == 32
    assert entry["rejections"]["cap-reached"] == 8
    assert stats.unbalanced() == {}


def test_decoding_finding_cap_is_counted():
    blobs = [
        f"blob{i} = " + base64.b64encode(
            ("AKIA" + f"{i:016d}").encode()).decode()
        for i in range(40)
    ]
    stats = ScanStats()
    findings = scan_text("\n".join(blobs), stats=stats)
    assert len(findings) == 32  # _DECODE_MAX_FINDINGS

    entry = _detectors(stats)["decoding"]
    assert entry["reported"] == 32
    assert stats.unbalanced() == {}


# ---------------------------------------------------------------------------
# Output gating: only with --stats, and schema-valid when present
# ---------------------------------------------------------------------------

def test_stats_only_appear_with_the_flag(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f'aws = "{AWS_KEY}"\n')

    _code, out, _err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    without = parse_envelope(out)
    assert "stats" not in without

    _code, out, _err = run_cli(["scan", str(tmp_path), "--json", "--stats"], capsys)
    with_stats = parse_envelope(out)
    assert "stats" in with_stats
    assert_valid_envelope(with_stats)

    # Everything except the added stats (and the timestamp) is unchanged.
    without.pop("timestamp")
    with_stats.pop("timestamp")
    with_stats.pop("stats")
    assert with_stats == without


def test_failure_envelope_still_carries_stats(tmp_path, capsys):
    missing = str(tmp_path / "does-not-exist")
    code, out, err = run_cli(["scan", missing, "--json", "--stats"], capsys)
    assert code == 2
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert "stats" in data
    assert data["stats"]["detectors"] == {}
    assert "path does not exist" in err


def test_argparse_error_with_stats_emits_stats(capsys):
    code, out, _err = run_cli(
        ["scan", "--timeout", "not-a-number", "--json", "--stats"], capsys,
    )
    assert code == 2
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert "stats" in data


def test_human_summary_only_with_the_flag(tmp_path):
    (tmp_path / "a.py").write_text(f'aws = "{AWS_KEY}"\n')
    script = REPO_ROOT / "tokenwatch" / "main.py"

    def run(*extra):
        return subprocess.run(
            [sys.executable, str(script), "scan", str(tmp_path), *extra],
            capture_output=True, text=True,
        )

    assert "tokenwatch stats" not in run().stdout
    with_stats = run("--stats")
    assert "tokenwatch stats" in with_stats.stdout
    assert "precision proxy" in with_stats.stdout
    assert "pattern:AWS Access Key ID" in with_stats.stdout


def test_stats_bearing_envelope_is_schema_valid():
    stats = ScanStats()
    findings = scan_text(f'aws = "{AWS_KEY}"', stats=stats)
    findings[0]["file"] = "x.py"  # walkers attach the path; scan_text only knows lines
    envelope = build_envelope(findings, ".", stats=stats)
    assert_valid_envelope(envelope)
    assert envelope["stats"]["note"].startswith("precision is a proxy")
    assert envelope["stats"]["detectors"]["pattern:AWS Access Key ID"]["reported"] == 1


def test_report_stats_are_written_to_the_report(tmp_path):
    (tmp_path / "a.py").write_text(f'aws = "{AWS_KEY}"\n')
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tokenwatch" / "main.py"),
         "report", str(tmp_path), "--stats"],
        capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "tokenwatch stats" in result.stdout
    report = json.loads(next((tmp_path / "reports").glob("*.json")).read_text())
    assert report["stats"]["totals"]["reported"] == 1


# ---------------------------------------------------------------------------
# Labeled corpus: precision is pinned, so a detector change moves the numbers
# ---------------------------------------------------------------------------

def test_labeled_corpus_precision_is_pinned():
    manifest = json.loads(CORPUS.read_text())
    counts = {}
    for case in manifest["cases"]:
        payload = "".join(case["parts"])
        if case.get("encode") == "base64":
            payload = base64.b64encode(payload.encode()).decode()
        text = case.get("prefix", "") + payload

        findings = scan_text(text)
        reported = {detector_for_finding(f) for f in findings}
        assert reported == set(case["expect"]), (case["name"], reported)
        # One expected detector means exactly one finding: a duplicate
        # over-report by the same detector must not hide behind the set.
        assert len(findings) == len(case["expect"]), (case["name"], findings)

        for detector, verdict in case["expect"].items():
            tp, fp = counts.setdefault(detector, [0, 0])
            if verdict == "tp":
                counts[detector][0] = tp + 1
            else:
                counts[detector][1] = fp + 1

    precision = {
        detector: round(tp / (tp + fp), 4)
        for detector, (tp, fp) in sorted(counts.items())
    }
    assert precision == manifest["expected_precision"]

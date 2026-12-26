"""Baseline/allowlist tests (TW-26)."""

import json

import pytest

from conftest import (
    AWS_KEY, AWS_SECRET, REPO_ROOT, assert_valid_envelope, commit_all, init_repo,
    parse_envelope, run_cli,
)
from tokenwatch.baseline import (
    Baseline, compute_hmac, finding_fingerprint, load_baseline, sign_file,
)
from tokenwatch.file_walker import scan_directory
from tokenwatch.history_walker import scan_history
from tokenwatch.scanner_core import coverage_gap

FUTURE = "2099-12-31"
PAST = "2000-01-01"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _entry(finding, **overrides):
    entry = {
        "fingerprint": finding_fingerprint(finding),
        "reason": "known fixture, not a real credential",
        "expires": FUTURE,
    }
    entry.update(overrides)
    return entry


def _baseline(path, entries, hmac_value=None):
    document = {"version": 1, "entries": entries}
    if hmac_value is not None:
        document["hmac"] = hmac_value
    path.write_text(json.dumps(document, indent=2))
    return path


def test_absent_baseline_keeps_current_behavior(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    code, out, _err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert all(not f.get("baseline_suppressed") for f in data["findings"])


def test_matching_entry_suppresses_but_keeps_finding_visible(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(
        tmp_path / "base.json", [_entry(finding, path="leaked.py", rule="AWS")],
    )

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert data["accepted_count"] == 1
    accepted = data["findings"][0]
    assert accepted["accepted"] is True
    assert accepted["severity"] == "INFO"          # gate-safe
    assert accepted["original_severity"] == "HIGH"  # still visible as HIGH
    assert data["summary"]["HIGH"] == 0
    assert any("1 finding(s) suppressed by baseline" in w for w in data["warnings"])
    assert any("unsigned" in w for w in data["warnings"])


def test_default_baseline_path_is_used(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    _baseline(tmp_path / "tw.bsl", [_entry(finding)])

    code, out, _err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 1


def test_legacy_baseline_name_still_discovered(tmp_path, capsys):
    # Phase-1 migration: .tokenwatch.baseline still auto-discovers (with a note).
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    _baseline(tmp_path / ".tokenwatch.baseline", [_entry(finding)])

    code, out, err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 1
    assert "renamed from .tokenwatch.baseline" in err


def test_new_secret_in_same_file_still_gates(tmp_path, capsys):
    target = _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    entry = _entry(scan_directory(tmp_path)[0])
    baseline = _baseline(tmp_path / "base.json", [entry])

    second_key = "AKIA" + "QRSTUVWXYZ012345"
    target.write_text(f'aws = "{AWS_KEY}"\nsecond = "{second_key}"\n')
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert data["summary"]["HIGH"] == 1


def test_line_movement_keeps_fingerprint(tmp_path, capsys):
    target = _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    entry = _entry(scan_directory(tmp_path)[0])
    baseline = _baseline(tmp_path / "base.json", [entry])

    target.write_text("\n\n# moved\n" + f'aws = "{AWS_KEY}"\n')
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    accepted = parse_envelope(out)["findings"][0]
    assert accepted["baseline_suppressed"] is True
    assert accepted["line"] == 4


def test_expired_entry_no_longer_suppresses_and_warns(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding, expires=PAST)])

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any("expired" in w for w in data["warnings"])


def test_stale_entry_warns(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    stale = {"fingerprint": "twfp1:" + "a" * 64, "reason": "gone", "expires": FUTURE}
    baseline = _baseline(tmp_path / "base.json", [stale])

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any("did not match any finding" in w for w in data["warnings"])


@pytest.mark.parametrize("document", [
    "{ not json",
    json.dumps({"version": 1, "entries": [{"fingerprint": "twfp1:" + "0" * 64}]}),
    json.dumps({"version": 99, "entries": []}),
    json.dumps({"version": True, "entries": []}),
    json.dumps({"version": 1, "entries": "nope"}),
    json.dumps({"version": 1, "entries": [], "hmac": 5}),
    json.dumps([]),
])
def test_malformed_baseline_fails_closed(tmp_path, capsys, document):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    baseline = tmp_path / "base.json"
    baseline.write_text(document)

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any(f["title"] == "Baseline could not be applied" for f in data["findings"])
    assert any("baseline not applied" in w for w in data["warnings"])


def test_one_invalid_entry_rejects_whole_baseline(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    entries = [_entry(finding), {"fingerprint": "twfp1:" + "b" * 64}]
    baseline = _baseline(tmp_path / "base.json", entries)

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    assert parse_envelope(out)["accepted_count"] == 0


@pytest.mark.parametrize("bad", [
    {"fingerprint": "*"},
    {"fingerprint": "twfp1:" + "a" * 64, "path": "src/*.py"},
    {"fingerprint": "twfp1:" + "a" * 64, "rule": "AWS*"},
    {"fingerprint": "twfp1:" + "a" * 64, "path": "a?b"},
])
def test_wildcards_are_refused(tmp_path, capsys, bad):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    entry = {"reason": "x", "expires": FUTURE}
    entry.update(bad)
    baseline = _baseline(tmp_path / "base.json", [entry])

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any(f["title"] == "Baseline could not be applied" for f in data["findings"])


def test_round_trip_pattern_and_entropy_findings(tmp_path, capsys):
    _write(tmp_path / "a.py", f'aws = "{AWS_KEY}"\n')
    _write(tmp_path / "b.py",
           'val = "' + "xK9m" + "Q2pL8" + "vN4wR7" + "tY1zA5bC3dE" + '"\n')
    findings = scan_directory(tmp_path)
    assert {"pattern", "entropy"} <= {f["layer"] for f in findings}

    baseline = _baseline(tmp_path / "base.json", [_entry(f) for f in findings])
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == len(findings)
    assert data["summary"]["total"] == 0


def _fake_pem(body):
    # Assembled at runtime so the source contains no PEM header literal.
    return ("-----BEGIN " + "PRIVATE KEY-----\n" + body
            + "\n-----END " + "PRIVATE KEY-----")


def test_immutable_history_blob_fixture(tmp_path, capsys):
    # The real-world shape: a fake PEM lives in an immutable history blob and
    # is still present in the working tree (as in gossamer-suite c58d8e0).
    repo = init_repo(tmp_path)
    pem_one = _fake_pem("ABC")
    pem_two = _fake_pem("XYZ")
    target = repo / "fixture.js"

    target.write_text(f"pem: '{pem_one}',\nother: 1,\n")
    commit_all(repo, "add fixture")
    target.write_text(f"pem: '{pem_one}',\nother: 2,\n")
    commit_all(repo, "edit around the secret")

    history_finding = next(
        f for f in scan_history(repo).findings if f["label"].startswith("PEM")
    )
    baseline = _baseline(
        tmp_path / "base.json",
        [_entry(history_finding, path="fixture.js", rule="PRIVATEKEY")],
    )

    code, out, _err = run_cli(
        ["scan", str(repo), "--history", "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert data["findings"][0]["original_severity"] == "HIGH"

    # A second, different PEM in the same path is a new secret: still gates.
    target.write_text(f"pem: '{pem_one}',\nsecond: '{pem_two}',\n")
    commit_all(repo, "add second key")
    code, out, _err = run_cli(
        ["scan", str(repo), "--history", "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert data["summary"]["HIGH"] >= 1


def test_signed_baseline_verifies_and_tamper_fails(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "test-key")
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding)])
    sign_file(baseline, key="test-key")

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    assert not any("unsigned" in w for w in parse_envelope(out)["warnings"])

    # Attacker edits an entry without the key.
    document = json.loads(baseline.read_text())
    document["entries"][0]["reason"] = "tampered"
    baseline.write_text(json.dumps(document))
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any(f["title"] == "Baseline could not be applied" for f in data["findings"])


def test_tampering_with_extra_signed_field_fails_closed(tmp_path, capsys, monkeypatch):
    # TW-27: the HMAC covers the whole document, not just `entries`.
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "test-key")
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding)])
    sign_file(baseline, key="test-key")

    document = json.loads(baseline.read_text())
    document["notes"] = "added after signing"
    baseline.write_text(json.dumps(document))

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any("HMAC" in (f.get("description") or "")
               for f in data["findings"] if f["category"] == "scan-coverage-gap")


def test_secret_in_extra_baseline_field_is_reported(tmp_path, capsys):
    # TW-27: the baseline document must not be a scan blind spot.
    baseline = _baseline(
        tmp_path / "base.json", [],
    )
    document = json.loads(baseline.read_text())
    document["notes"] = f'aws = "{AWS_KEY}"'  # a secret is a secret anywhere
    baseline.write_text(json.dumps(document))

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert any(
        f["title"] == "AWS Access Key ID" and f["file"] == "base.json"
        for f in data["findings"]
    )


def test_signed_baseline_without_key_fails_closed(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("TOKENWATCH_STATE_KEY", raising=False)
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding)])
    sign_file(baseline, key="some-key")

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    assert parse_envelope(out)["accepted_count"] == 0


def test_path_label_mismatch_does_not_suppress(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding, path="other.py")])

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any("did not match any finding" in w for w in data["warnings"])


def test_coverage_gaps_are_never_suppressible():
    gap = coverage_gap(".", "history truncated")
    entry = {
        "fingerprint": finding_fingerprint(gap),
        "reason": "should not work",
        "expires": FUTURE,
    }
    suppressed, _warnings = Baseline([entry]).apply([gap])
    assert suppressed == 0
    assert not gap.get("baseline_suppressed")


def test_sign_file_round_trip(tmp_path):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [_entry(finding)])

    sign_file(baseline, key="round-trip-key")
    loaded = load_baseline(baseline)
    assert loaded.hmac == compute_hmac(loaded.document, "round-trip-key")


def test_duplicate_entries_warn_and_first_entry_wins(tmp_path, capsys):
    # Documented behavior: duplicates are ignored with a warning (not a gap),
    # and the first entry still suppresses.
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    finding = scan_directory(tmp_path)[0]
    baseline = _baseline(tmp_path / "base.json", [
        _entry(finding, reason="first reason"),
        _entry(finding, reason="second reason"),
    ])

    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert data["findings"][0]["baseline_reason"] == "first reason"
    assert any("duplicate baseline entry ignored" in w for w in data["warnings"])
    assert not [f for f in data["findings"] if f["category"] == "scan-coverage-gap"]


def test_json_finding_round_trips_to_baseline(tmp_path, capsys):
    # TW-29: the documented workflow -- scan --json, take the finding, build an
    # entry with finding_fingerprint(), re-scan with --baseline -- must work
    # for generic-secret findings too, not just PEM.
    # Assembled from fragments so this repo's own scan stays clean.
    _write(tmp_path / "api.js",
           "fetch(url, { credentials: '" + "same" + "-origin' });\n")
    code, out, _err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    assert code == 1
    envelope = parse_envelope(out)
    finding = next(
        f for f in envelope["findings"] if f["title"] == "Generic Secret Assignment"
    )
    assert finding["secret_type"] == "GENERICSECRET"

    baseline = _baseline(tmp_path / "base.json", [{
        "fingerprint": finding_fingerprint(finding),
        "reason": "same-origin is a fetch option, not a credential",
        "expires": FUTURE,
    }])
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    accepted = next(f for f in data["findings"] if f.get("baseline_suppressed"))
    assert accepted["title"] == "Generic Secret Assignment"


def test_composite_pair_baseline_binds_both_halves(tmp_path, capsys):
    # TW-I2: a pair's identity covers both halves, so a baseline entry
    # survives reformatting but not a change to either half.
    target = _write(
        tmp_path / "pair.env",
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n",
    )
    findings = scan_directory(tmp_path)
    assert [f["label"] for f in findings] == ["AWS Access Key Pair"]
    baseline = _baseline(tmp_path / "base.json", [_entry(findings[0])])

    # Same pair, reformatted and reordered: still the same identity.
    target.write_text(
        f'aws_secret_access_key: "{AWS_SECRET}"\naws_access_key_id: {AWS_KEY}\n')
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 1

    # The secret half changed: the entry no longer matches, the pair gates.
    target.write_text(
        f"AWS_ACCESS_KEY_ID={AWS_KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET[:-1]}Z\n")
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert data["summary"]["HIGH"] == 1


def test_second_apply_on_accepted_output_does_not_warn_stale(tmp_path, capsys):
    _write(tmp_path / "leaked.py", f'aws = "{AWS_KEY}"\n')
    _code, out, _err = run_cli(["scan", str(tmp_path), "--json"], capsys)
    envelope = parse_envelope(out)
    baseline = Baseline([_entry(envelope["findings"][0])])

    suppressed, warnings = baseline.apply(envelope["findings"])
    assert suppressed == 1
    assert not any("stale" in w for w in warnings)

    suppressed_again, warnings_again = baseline.apply(envelope["findings"])
    assert suppressed_again == 0  # already accepted, not double-counted
    assert not any("stale" in w for w in warnings_again)


def test_two_pems_same_header_different_bodies(tmp_path, capsys):
    # TW-28: match_sha256 used to hash only the header, so a second, distinct
    # PEM in the same file was suppressed by the first PEM's entry.
    target = _write(tmp_path / "keys.py", _fake_pem("ABC") + "\n")
    finding = scan_directory(tmp_path)[0]
    assert finding["label"].startswith("PEM")
    baseline = _baseline(tmp_path / "base.json", [_entry(finding)])

    target.write_text(_fake_pem("ABC") + "\n" + _fake_pem("XYZ") + "\n")
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert data["summary"]["HIGH"] == 1


def test_empty_entries_is_valid(tmp_path, capsys):
    _write(tmp_path / "ok.py", "x = 1\n")
    baseline = _baseline(tmp_path / "base.json", [])
    code, out, _err = run_cli(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--json"], capsys,
    )
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 0


def test_gossamer_sample_baseline_is_valid():
    path = (REPO_ROOT / "docs" / "baseline-examples"
            / "gossamer-suite.tokenwatch.baseline.json")
    baseline = load_baseline(path)
    entry = baseline.entries[0]
    assert entry["path"] == "packages/gossamer-web/tests/ui_logic.test.mjs"
    assert entry["rule"] == "PRIVATEKEY"
    assert entry["reason"] and entry["expires"]

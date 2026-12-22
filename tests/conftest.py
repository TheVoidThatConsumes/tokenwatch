"""Shared fixtures/helpers for the tokenwatch test suite.

Dummy credentials are assembled from fragments so this repository's own
self-scan never flags its test fixtures as leaked secrets.
"""

import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# Fragments, deliberately not contiguous in source.
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
AWS_SECRET = ("AbCd" + "1234") * 5  # 40 chars, the shape aws_secret_access_key carries
GITHUB_PAT = "ghp_" + "a1b2" * 9
GITHUB_FINE_PAT = "github_pat_" + "11AB" + "CDEFG0_" + "a" * 50
STRIPE_LIVE = "sk_live_" + "a1B2c3D4" * 3
# A real 64-char hex digest (high entropy), not a repeated low-entropy chunk.
HEX64 = hashlib.sha256(b"tokenwatch-test-fixture").hexdigest()
DB_DSN = "postgresql://" + "admin" + ":" + "hunter2" + "@db.internal:5432/prod"


def run_git(repo, *args, check=True):
    return subprocess.run(
        ["git", *args], cwd=str(repo), capture_output=True, text=True, check=check,
    )


def init_repo(tmp_path, name="repo"):
    repo = tmp_path / name
    repo.mkdir()
    run_git(repo, "init", "-q")
    run_git(repo, "config", "user.email", "tests@example.invalid")
    run_git(repo, "config", "user.name", "tokenwatch tests")
    run_git(repo, "config", "commit.gpgsign", "false")
    return repo


def commit_all(repo, message="commit"):
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-qm", message)
    return run_git(repo, "rev-parse", "HEAD").stdout.strip()


def run_cli(argv, capsys):
    """Run the CLI in-process, returning (exit_code, stdout, stderr)."""
    from tokenwatch.main import main

    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    out, err = capsys.readouterr()
    return excinfo.value.code, out, err


def parse_envelope(stdout):
    return json.loads(stdout)


def assert_valid_envelope(data):
    """Assert the subset of finding-envelope.schema.json tokenwatch must honor."""
    assert data["schema_version"] == "1.0"
    assert data["tool"] == "tokenwatch"
    assert isinstance(data["timestamp"], str) and data["timestamp"]
    assert isinstance(data["repo"], str)
    assert isinstance(data["findings"], list)
    assert "warnings" not in data or isinstance(data["warnings"], list)

    summary = data["summary"]
    for key in ("total", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert isinstance(summary[key], int) and summary[key] >= 0
    gating = [f for f in data["findings"] if not f.get("baseline_suppressed")]
    assert summary["total"] == len(gating)
    assert summary.get("non_scored_count", 0) == sum(
        1 for f in gating if f.get("non_scored")
    )
    assert data.get("accepted_count", 0) == len(data["findings"]) - len(gating)

    id_re = re.compile(r"^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$")
    category_re = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
    fingerprint_re = re.compile(r"^twfp1:[0-9a-f]{64}$")
    severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    for finding in data["findings"]:
        assert id_re.match(finding["id"]), finding["id"]
        assert finding["severity"] in severities
        assert category_re.match(finding["category"]), finding["category"]
        assert isinstance(finding["title"], str) and finding["title"]
        assert isinstance(finding["location"], str) and finding["location"]
        if finding.get("baseline_suppressed"):
            assert finding.get("accepted") is True
            # Downgraded for gate compatibility, true severity preserved.
            assert finding["severity"] == "INFO"
            assert finding["original_severity"] in severities
            assert finding["baseline_reason"]
            assert finding["baseline_expires"]
            assert fingerprint_re.match(finding["baseline_fingerprint"])


@pytest.fixture
def repo(tmp_path):
    return init_repo(tmp_path)

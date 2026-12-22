"""Ruleset tests (TW-I5): declarative rules, keyword gating, allowlists.

Rules are data now (tokenwatch/rules/*.json, validated at import). These
tests pin three things: the original pattern table still detects everything
it did, each curated rule matches its shape and not a near miss, and the
loader fails closed on malformed data.
"""

import json
import os
import re
import shutil
import subprocess
import sys

import pytest

import tokenwatch.main as main_module
import tokenwatch.scanner_core as scanner_core
from conftest import (
    AWS_KEY, AWS_SECRET, DB_DSN, GITHUB_FINE_PAT, GITHUB_PAT, REPO_ROOT,
    STRIPE_LIVE, run_cli,
)
from tokenwatch.ruleset import (
    KEYWORD_WINDOW, MAX_REGEX_LENGTH, MAX_RULES, RULES, RULESET, Rule,
    RuleDataError, load_ruleset,
)
from tokenwatch.scanner_core import PATTERNS, ScanStats, scan_text

STRONG_SECRET = "xK9m" + "Q2pL8" + "vN4wR7" + "tY1zA5bC3dE"

# The original scanner_core.PATTERNS table, in its original order.
CORE_LABELS = [
    "AWS Access Key ID",
    "AWS Secret Access Key (heuristic)",
    "GitHub Personal Access Token",
    "GitHub Fine-grained Personal Access Token",
    "GitHub Server-to-Server Token",
    "GitHub OAuth / App Token",
    "Stripe Live Secret Key",
    "Generic Bearer Token",
    "JWT Structure",
    "PEM Private Key Header",
    "Database Connection String",
    "Slack Token",
    "Generic API Key Assignment",
    "GitLab Runner Registration Token",
]


# ---------------------------------------------------------------------------
# Loading: the original table survives as data
# ---------------------------------------------------------------------------

def test_core_rules_are_loaded_in_the_original_order():
    labels = [rule.label for rule in RULES]
    assert labels[:len(CORE_LABELS)] == CORE_LABELS


def test_patterns_table_is_derived_from_the_ruleset():
    assert PATTERNS == [(r.label, r.regex, r.severity) for r in RULES]
    assert RULESET.by_id["aws-access-key-id"] is RULES[0]


def test_curated_rules_carry_provenance_source():
    curated = [r for r in RULES if r.source == "gitleaks"]
    core = [r for r in RULES if r.source == "tokenwatch"]
    assert len(curated) >= 10  # TW-I5: at least ten new data-driven rules
    assert [r.label for r in core] == CORE_LABELS


@pytest.mark.parametrize("text,expected", [
    (f'key = "{AWS_KEY}"', "AWS Access Key ID"),
    (f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}", "AWS Secret Access Key"),
    (f'token = "{GITHUB_PAT}"', "GitHub Personal Access Token"),
    (f'token = "{GITHUB_FINE_PAT}"', "GitHub Fine-grained"),
    (f"token = {'ghs_' + 'a' * 36}", "GitHub Server-to-Server Token"),
    (f"token = {'gho_' + 'a' * 36}", "GitHub OAuth / App Token"),
    (f'k = "{STRIPE_LIVE}"', "Stripe Live Secret Key"),
    (f"Authorization: Bearer {STRONG_SECRET}", "Generic Bearer Token"),
    ("jwt = " + "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxIn0"
     + "." + "c2lnbmF0dXJlMTIz", "JWT Structure"),
    ("-----BEGIN " + "RSA PRIVATE KEY-----", "PEM Private Key Header"),
    (f'db = "{DB_DSN}"', "Database Connection String"),
    (f"slack = {'xoxb-' + '1' * 10 + '-' + 'a' * 10}", "Slack Token"),
    (f'api_key = "{STRONG_SECRET}"', "Generic API Key Assignment"),
    (f"token = {'GR1348' + 'a' * 20}", "GitLab Runner Registration Token"),
])
def test_every_existing_detection_is_preserved(text, expected):
    assert any(f["label"].startswith(expected) for f in scan_text(text)), text


# ---------------------------------------------------------------------------
# Curated rules: each one matches its shape and not a near miss
# ---------------------------------------------------------------------------
# Positive bodies are assembled at runtime so this source file contains no
# secret-shaped literal for tokenwatch's own self-scan to flag.

CURATED_CASES = [
    ("age-secret-key",
     ["AGE-SECRET-KEY-1", "P" * 58],
     ["AGE-SECRET-KEY-1", "P" * 57, "1"]),
    ("anthropic-api-key",
     ["sk-ant-api03-", "B" * 93, "AA"],
     ["sk-ant-api03-", "B" * 92, "AA"]),
    ("databricks-api-token",
     ["dapi", "0123456789abcdef" * 2],
     ["dapi", "g" * 32]),
    ("digitalocean-pat",
     ["dop_v1_", "0123456789abcdef" * 4],
     ["dop_v1_", "0123456789abcdef" * 3, "g"]),
    ("gitlab-pat", ["glpat-", "A" * 20], ["glpat-", "A" * 19]),
    ("npm-access-token", ["npm_", "a" * 36], ["npm_", "a" * 35]),
    ("pypi-upload-token",
     ["pypi-AgEI", "cHlwaS5vcmc", "a" * 50],
     ["pypi-AgEI", "cHlwaS5vcmc", "é" * 50]),
    ("sendgrid-api-token",
     ["SG.", "a" * 22, ".", "b" * 43],
     ["SG.", "a" * 22, ".", "b" * 42]),
    ("shopify-access-token",
     ["shpat_", "0123456789abcdef" * 2],
     ["shpat_", "g" * 32]),
    ("square-access-token", ["sq0atp-", "A" * 22], ["sq0atp-", "é" * 22]),
    ("vault-service-token", ["hvs.", "A" * 90], ["hvs.", "é" * 90]),
    ("postman-api-token",
     ["PMAK-", "a" * 24, "-", "b" * 34],
     ["PMAK-", "a" * 24, "-", "b" * 33]),
    ("sentry-user-token",
     ["sntryu_", "0123456789abcdef" * 4],
     ["sntryu_", "0123456789abcdef" * 3, "g"]),
    ("slack-webhook-url",
     ["https://hooks.slack.com/services/", "A" * 43],
     ["https://hooks.slack.com/services/", "!" * 43]),
    ("twilio-api-key",
     ["twilio = \"SK", "0" * 32, "\""],
     ["SK", "0" * 31]),
]


def _rule(rule_id):
    return RULESET.by_id[rule_id]


@pytest.mark.parametrize("rule_id,positive,negative", CURATED_CASES)
def test_curated_rule_matches_positive_and_not_negative(rule_id, positive, negative):
    rule = _rule(rule_id)
    assert rule.regex.search("".join(positive)), rule_id
    assert not rule.regex.search("".join(negative)), rule_id


@pytest.mark.parametrize("rule_id,positive,negative", CURATED_CASES)
def test_curated_rule_positive_is_reported(rule_id, positive, negative):
    labels = [f["label"] for f in scan_text("".join(positive))]
    assert _rule(rule_id).label in labels


# ---------------------------------------------------------------------------
# Keyword gating
# ---------------------------------------------------------------------------

def test_keyword_gating_requires_context_near_the_match():
    token = "SK" + "0" * 32
    assert [f for f in scan_text(token) if f["label"] == "Twilio API Key"] == []
    assert [f["label"] for f in scan_text(f'twilio = "{token}"')] == [
        "Twilio API Key",
    ]


def test_keyword_missing_is_counted_as_a_rejection():
    stats = ScanStats()
    assert scan_text("SK" + "0" * 32, stats=stats) == []
    detector = stats.as_dict()["detectors"]["pattern:Twilio API Key"]
    assert detector["candidates"] == 1
    assert detector["reported"] == 0
    assert detector["rejections"] == {"keyword-missing": 1}
    assert stats.unbalanced() == {}


def test_keyword_window_is_bounded():
    rule = Rule("probe", "Probe", re.compile(r"SECRET"), "high",
                ("needle",), (), "test")
    near = "needle" + " " * 58 + "SECRET"   # match starts at the window edge
    far = "needle" + " " * 59 + "SECRET"    # one character beyond it
    assert near.index("SECRET") == KEYWORD_WINDOW
    assert rule.keyword_context_ok(near, KEYWORD_WINDOW, KEYWORD_WINDOW + 6)
    start = far.index("SECRET")
    assert not rule.keyword_context_ok(far, start, start + 6)


# ---------------------------------------------------------------------------
# Allowlists: suppression and its stats rejection
# ---------------------------------------------------------------------------

def test_shipped_regex_allowlist_suppresses_placeholder():
    placeholder = "sk-ant-api03-" + "A" * 93 + "AA"
    stats = ScanStats()
    findings = scan_text(placeholder, stats=stats)
    assert [f for f in findings if f["label"] == "Anthropic API Key"] == []
    detector = stats.as_dict()["detectors"]["pattern:Anthropic API Key"]
    assert detector["reported"] == 0
    assert detector["rejections"] == {"allowlisted": 1}
    assert stats.unbalanced() == {}


def _write_rules(tmp_path, rules, name="rules.json"):
    path = tmp_path / name
    path.write_text(json.dumps({"schema_version": 1, "rules": rules}))
    return path


def _rule_data(**overrides):
    rule = {
        "id": "probe-rule",
        "label": "Probe Rule",
        "regex": r"\bprobe_[A-Za-z0-9]{16}\b",
        "severity": "high",
        "source": "test",
    }
    rule.update(overrides)
    return rule


def test_allowlist_exact_and_regex_entries_match(tmp_path):
    exact = "probe_" + "A" * 16
    regex_hit = "probe_" + "B" + "1" * 15
    other = "probe_" + "C" * 16
    path = _write_rules(tmp_path, [_rule_data(allowlist=[
        {"value": exact, "reason": "documented placeholder"},
        {"regex": r"probe_B[0-9]{15}", "reason": "generated fixture"},
    ])])
    rule = load_ruleset([path]).rules[0]
    assert rule.is_allowlisted(exact)
    assert rule.is_allowlisted(regex_hit)
    # Regex entries are fullmatch, never substring: a broad entry cannot
    # silently suppress a longer value than it was reviewed for.
    assert not rule.is_allowlisted(other)
    assert not rule.is_allowlisted(regex_hit + "X")


def test_synthetic_allowlist_suppression_is_counted(tmp_path, monkeypatch):
    value = "probe_" + "A" * 16
    path = _write_rules(tmp_path, [_rule_data(allowlist=[
        {"value": value, "reason": "documented placeholder"},
    ])])
    ruleset = load_ruleset([path])
    monkeypatch.setattr(scanner_core, "RULES", ruleset.rules)
    stats = ScanStats()
    assert scan_text(f"x = {value}", stats=stats) == []
    detector = stats.as_dict()["detectors"]["pattern:Probe Rule"]
    assert detector["rejections"] == {"allowlisted": 1}
    assert stats.unbalanced() == {}


# ---------------------------------------------------------------------------
# Strict validation: malformed data fails closed with a clear message
# ---------------------------------------------------------------------------

def test_duplicate_rule_ids_are_rejected(tmp_path):
    path = _write_rules(tmp_path, [_rule_data(), _rule_data(label="Other Rule")])
    with pytest.raises(RuleDataError, match="duplicate rule id"):
        load_ruleset([path])


def test_duplicate_rule_labels_are_rejected(tmp_path):
    path = _write_rules(tmp_path, [_rule_data(), _rule_data(id="probe-rule-2")])
    with pytest.raises(RuleDataError, match="duplicate rule label"):
        load_ruleset([path])


def test_malformed_regex_is_rejected(tmp_path):
    path = _write_rules(tmp_path, [_rule_data(regex="probe_(")])
    with pytest.raises(RuleDataError, match="does not compile"):
        load_ruleset([path])


@pytest.mark.parametrize("override,message", [
    ({"severity": "critical"}, "severity"),
    ({"id": "Not An Id"}, "must match"),
    ({"id": "probe-rule\n"}, "must match"),  # `$` alone would accept the newline
    ({"label": ""}, "must not be empty"),
    ({"regex": 42}, "must be a string"),
    ({"regex": "a*"}, "empty string"),
    ({"regex": "(?=x)"}, "empty string"),
    ({"keywords": "twilio"}, "list of strings"),
    ({"keywords": None}, "list of strings"),
    ({"allowlist": None}, "must be a list"),
    ({"allowlist": [{"value": "x"}]}, "reason"),
    ({"allowlist": [{"value": "x", "reason": "r", "regex": "y"}]}, "exactly one"),
    ({"source": 7}, "must be a string"),
    ({"extra": True}, "unknown field"),
])
def test_invalid_rule_fields_are_rejected(tmp_path, override, message):
    path = _write_rules(tmp_path, [_rule_data(**override)])
    with pytest.raises(RuleDataError, match=message):
        load_ruleset([path])


def test_regex_length_is_bounded(tmp_path):
    path = _write_rules(
        tmp_path, [_rule_data(regex="a" * (MAX_REGEX_LENGTH + 1))])
    with pytest.raises(RuleDataError, match=str(MAX_REGEX_LENGTH)):
        load_ruleset([path])


def test_rule_count_is_capped(tmp_path):
    rules = [_rule_data(id=f"probe-{i}", label=f"Probe {i}")
             for i in range(MAX_RULES + 1)]
    path = _write_rules(tmp_path, rules)
    with pytest.raises(RuleDataError, match=str(MAX_RULES)):
        load_ruleset([path])


def test_missing_rule_file_is_rejected(tmp_path):
    with pytest.raises(RuleDataError, match="cannot read"):
        load_ruleset([tmp_path / "nope.json"])


def test_bad_json_is_rejected(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(RuleDataError, match="invalid JSON"):
        load_ruleset([path])


def test_empty_rules_are_rejected(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"schema_version": 1, "rules": []}))
    with pytest.raises(RuleDataError, match="must not be empty"):
        load_ruleset([path])


def test_schema_version_must_be_the_integer_one(tmp_path):
    path = tmp_path / "v.json"
    path.write_text(json.dumps({"schema_version": True, "rules": [_rule_data()]}))
    with pytest.raises(RuleDataError, match="schema_version"):
        load_ruleset([path])


# ---------------------------------------------------------------------------
# `tokenwatch rules` command
# ---------------------------------------------------------------------------

def test_rules_command_lists_rules(capsys):
    code, out, _err = run_cli(["rules"], capsys)
    assert code == 0
    assert "rules, valid" in out
    assert "aws-access-key-id" in out
    assert "GitHub Personal Access Token" in out


def test_rules_json_output_has_no_regex_internals(capsys):
    code, out, _err = run_cli(["rules", "--json"], capsys)
    assert code == 0
    data = json.loads(out)
    assert data["valid"] is True
    assert data["rule_count"] == len(RULES)
    assert data["sources"] == RULESET.sources()
    assert data["rules"][0] == {
        "id": RULES[0].id,
        "label": RULES[0].label,
        "severity": RULES[0].severity,
        "source": RULES[0].source,
    }
    for entry in data["rules"]:
        assert set(entry) == {"id", "label", "severity", "source"}


def test_rules_command_fails_closed_on_invalid_data(monkeypatch, capsys):
    def boom():
        raise RuleDataError("duplicate rule id 'probe'")

    monkeypatch.setattr(main_module, "load_ruleset", boom)
    code, out, err = run_cli(["rules", "--json"], capsys)
    assert code == 2
    data = json.loads(out)
    assert data["valid"] is False
    assert "duplicate rule id" in data["error"]
    assert "invalid ruleset" in err


def test_rules_command_human_error_without_json(monkeypatch, capsys):
    def boom():
        raise RuleDataError("regex does not compile: bad")

    monkeypatch.setattr(main_module, "load_ruleset", boom)
    code, out, err = run_cli(["rules"], capsys)
    assert code == 2
    assert out == ""
    assert "invalid ruleset" in err


def test_rules_command_reports_invalid_ruleset_in_a_real_process(tmp_path):
    # In-process monkeypatching cannot prove the import-time path: run the
    # real CLI against a temporary copy of the package with a bad rule file.
    package = tmp_path / "tokenwatch"
    shutil.copytree(
        REPO_ROOT / "tokenwatch", package,
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    curated = package / "rules" / "curated.json"
    data = json.loads(curated.read_text())
    data["rules"][0]["regex"] = "broken("
    curated.write_text(json.dumps(data))

    # PYTHONPATH puts the copy ahead of an installed tokenwatch: otherwise
    # `import tokenwatch` resolves to site-packages and the corrupted copy is
    # never loaded (the test then passes locally but not in CI).
    env = {**os.environ, "PYTHONPATH": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, str(package / "main.py"), "rules", "--json"],
        capture_output=True, text=True, env=env,
    )
    assert result.returncode == 2
    payload = json.loads(result.stdout)  # stdout is still one valid JSON doc
    assert payload["valid"] is False
    assert "invalid ruleset" in result.stderr
    assert "Traceback" not in result.stderr

    # A scan refuses to run with the broken ruleset (fail closed) but still
    # emits an envelope and a clear error instead of a traceback.
    scan = subprocess.run(
        [sys.executable, str(package / "main.py"), "scan", str(package), "--json"],
        capture_output=True, text=True, env=env,
    )
    assert scan.returncode == 2
    envelope = json.loads(scan.stdout)
    assert envelope["findings"][0]["category"] == "scan-coverage-gap"
    assert "Traceback" not in scan.stderr


# ---------------------------------------------------------------------------
# Provenance and packaging
# ---------------------------------------------------------------------------

def test_provenance_document_is_present_and_complete():
    text = (REPO_ROOT / "tokenwatch" / "rules" / "PROVENANCE.md").read_text()
    # Assembled so the quoted commit hash is not itself an entropy candidate.
    commit = "5f6ec56" + "cfa6f8c6" + "7648d863" + "582c7ae2" + "f206d5c1c"
    assert "core.json" in text
    assert "curated.json" in text
    assert "gitleaks" in text
    assert "MIT" in text
    assert commit in text
    # Annotated tag object and the commit it points to are distinct.
    assert "e56710b" in text
    assert "4451b455" in text
    assert "ReDoS" in text


def test_gitleaks_license_text_ships_with_the_rules():
    text = (REPO_ROOT / "tokenwatch" / "rules" / "LICENSE.gitleaks").read_text()
    assert "MIT License" in text
    assert "Copyright (c) 2019 Zachary Rice" in text
    assert "THE SOFTWARE IS PROVIDED" in text
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert '"rules/LICENSE.gitleaks"' in pyproject


def test_shipped_rule_files_are_valid_json():
    for name in ("core.json", "curated.json"):
        data = json.loads(
            (REPO_ROOT / "tokenwatch" / "rules" / name).read_text())
        assert data["schema_version"] == 1
        assert data["rules"]


def test_rules_data_is_declared_as_package_data():
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert "[tool.setuptools.package-data]" in pyproject
    assert '"rules/*.json"' in pyproject

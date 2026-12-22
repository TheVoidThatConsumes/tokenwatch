"""CLI/contract regression tests (TW-02, TW-03, TW-05, TW-06, TW-09, TW-14,
TW-15, TW-17, TW-18, TW-20)."""

import hashlib
import json
import os

import pytest

from conftest import (
    AWS_KEY, REPO_ROOT, assert_valid_envelope, commit_all, init_repo,
    parse_envelope, run_cli,
)
from tokenwatch.main import (
    STATE_FILE, _SCAN_COMMAND_RE, check_workflow_integrity,
    save_state, write_report,
)


def _write(repo, name, text):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _init_workflow(repo, monkeypatch, capsys, pip=False):
    monkeypatch.chdir(repo)
    monkeypatch.setattr("tokenwatch.main.is_pip_installed", lambda: pip)
    return run_cli(["init"], capsys)


def test_scan_json_envelope_contract(repo, capsys):
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    code, out, err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 1
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert any(f["title"] == "AWS Access Key ID" for f in data["findings"])


def test_json_stdout_stays_pure(repo, capsys, monkeypatch):
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    wf.write_text(wf.read_text() + "  # tampered\n")
    code, out, err = run_cli(["scan", ".", "--json"], capsys)
    assert code == 1
    json.loads(out)  # exactly one JSON document, nothing else
    assert "tokenwatch:" not in out
    assert "TAMPER" in err


def test_empty_repo_history_json_emits_envelope(tmp_path, capsys):
    # TW-02: empty repo crashed with RuntimeError and empty stdout.
    repo = init_repo(tmp_path)
    code, out, err = run_cli(["scan", str(repo), "--history", "--json"], capsys)
    assert code == 0
    assert_valid_envelope(parse_envelope(out))
    assert "Traceback" not in err


def test_nonexistent_path_json_emits_envelope_exit_2(tmp_path, capsys):
    # TW-02 + TW-09: always an envelope under --json, exit 2, no traceback.
    missing = str(tmp_path / "does-not-exist")
    code, out, err = run_cli(["scan", missing, "--json"], capsys)
    assert code == 2
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert data["findings"][0]["category"] == "scan-coverage-gap"
    assert data["findings"][0]["non_scored"] is True
    assert "path does not exist" in err
    assert "Traceback" not in err


def test_file_path_with_history_exits_2(tmp_path, capsys):
    # TW-09: used to traceback with NotADirectoryError.
    target = tmp_path / "file.py"
    target.write_text("x = 1\n")
    code, _out, err = run_cli(["scan", str(target), "--history"], capsys)
    assert code == 2
    assert "not a directory" in err
    assert "Traceback" not in err


def test_report_nonexistent_path_exits_2(tmp_path, capsys):
    # TW-09: used to raise FileNotFoundError from reports/ mkdir.
    code, _out, err = run_cli(["report", str(tmp_path / "nope")], capsys)
    assert code == 2
    assert "path does not exist" in err
    assert "Traceback" not in err


def test_scan_is_read_only(repo, capsys):
    # TW-06: scan must not create .github/workflows or .tokenwatch_state.
    _write(repo, "a.txt", "hello\n")
    code, _out, _err = run_cli(["scan", str(repo)], capsys)
    assert code == 0
    assert not (repo / ".github").exists()
    assert not (repo / STATE_FILE).exists()


def test_scan_never_rewrites_state(repo, capsys, monkeypatch):
    _init_workflow(repo, monkeypatch, capsys)
    state = repo / STATE_FILE
    before = state.read_bytes()
    run_cli(["scan", str(repo)], capsys)
    assert state.read_bytes() == before
    assert list(repo.glob("*.tmp")) == []


def test_missing_state_is_tampering_not_rebaselined(repo, capsys, monkeypatch):
    # TW-05: deleting state used to silently trust-on-first-use.
    _init_workflow(repo, monkeypatch, capsys)
    (repo / STATE_FILE).unlink()
    code, out, _err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 1
    data = parse_envelope(out)
    assert any("state file is missing" in w for w in data.get("warnings", []))
    assert not (repo / STATE_FILE).exists()  # scan did not recreate it


def test_shell_operator_in_workflow_is_tampering(repo, capsys, monkeypatch):
    # TW-05: `... || true` used to match the substring check.
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    wf.write_text(wf.read_text().replace("scan . --history", "scan . --history || true"))
    code, out, _err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 1
    assert any("weakened" in w for w in parse_envelope(out).get("warnings", []))


def test_hash_update_alone_does_not_hide_weakened_command(repo, capsys, monkeypatch):
    # TW-05: state is attacker-writable, so hash equality alone must not pass.
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    wf.write_text(wf.read_text().replace("scan . --history", "scan . --history || true"))
    state = json.loads((repo / STATE_FILE).read_text())
    state["workflow_hash"] = hashlib.sha256(wf.read_bytes()).hexdigest()
    (repo / STATE_FILE).write_text(json.dumps(state))

    warnings, tampered = check_workflow_integrity(repo)
    assert tampered is True
    assert any("weakened" in w for w in warnings)


def test_hmac_authenticates_state_when_key_is_set(repo, capsys, monkeypatch):
    # TW-05: optional key handling for committed state.
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "test-key")
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    wf.write_text(wf.read_text() + "# attacker edit\n")
    state = json.loads((repo / STATE_FILE).read_text())
    state["workflow_hash"] = hashlib.sha256(wf.read_bytes()).hexdigest()
    (repo / STATE_FILE).write_text(json.dumps(state))

    warnings, tampered = check_workflow_integrity(repo)
    assert tampered is True
    assert any("HMAC" in w for w in warnings)


def test_malformed_state_does_not_crash(repo, capsys, monkeypatch):
    # TW-02: JSON `null` state used to raise AttributeError at main.py:276.
    _init_workflow(repo, monkeypatch, capsys)
    _write(repo, STATE_FILE, "null\n")
    code, out, _err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 1
    assert_valid_envelope(parse_envelope(out))
    assert (repo / STATE_FILE).read_text() == "null\n"


def test_no_workflow_is_a_warning_not_a_failure(repo, capsys):
    code, out, _err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 0
    data = parse_envelope(out)
    assert any("CI gate is not configured" in w for w in data["warnings"])


def test_ignore_star_is_flagged_via_cli(repo, capsys):
    # TW-03: `*` used to yield clean/exit 0 even with a leaked history.
    _write(repo, ".tokenwatchignore", "*\n")
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    code, out, _err = run_cli(["scan", str(repo), "--history", "--json"], capsys)
    assert code == 1
    data = parse_envelope(out)
    assert any(f["category"] == "scan-coverage-gap" and f.get("non_scored")
               for f in data["findings"])


def test_allow_ignored_history_opt_in(repo, capsys):
    _write(repo, ".tokenwatchignore", "*\n")
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    code, out, _err = run_cli(
        ["scan", str(repo), "--history", "--allow-ignored-history", "--json"], capsys
    )
    assert code == 0
    data = parse_envelope(out)
    assert any("allowed via --allow-ignored-history" in w for w in data["warnings"])


def test_write_report_names_are_unique(tmp_path):
    # TW-14: same-second runs used to collide on one filename.
    first = write_report([], tmp_path)
    second = write_report([], tmp_path)
    assert first != second
    assert len(list((tmp_path / "reports").glob("*.json"))) == 2


def test_state_writes_are_atomic(repo, monkeypatch):
    # TW-14: a failed replace must leave the old file intact, no temp litter.
    save_state(repo, {"workflow_hash": "old"})
    before = (repo / STATE_FILE).read_bytes()

    import tokenwatch.main as main_module

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(main_module.os, "replace", boom)
    with pytest.raises(OSError):
        save_state(repo, {"workflow_hash": "new"})
    assert (repo / STATE_FILE).read_bytes() == before
    assert list(repo.glob("*.tmp")) == []


def test_report_write_failure_is_a_warning(repo, capsys):
    if os.geteuid() == 0:
        pytest.skip("permissions are not enforced for root")
    repo.chmod(0o555)
    try:
        code, _out, err = run_cli(["report", str(repo)], capsys)
    finally:
        repo.chmod(0o755)
    assert code == 0
    assert "could not write report" in err


def test_missing_git_with_history_exits_2(tmp_path, capsys, monkeypatch):
    # TW-02/TW-09: missing git was a raw FileNotFoundError traceback.
    repo = init_repo(tmp_path)
    monkeypatch.setattr("tokenwatch.main.shutil.which", lambda _name: None)
    code, out, err = run_cli(["scan", str(repo), "--history", "--json"], capsys)
    assert code == 2
    assert_valid_envelope(parse_envelope(out))
    assert "git is required" in err
    assert "Traceback" not in err


def test_hash_file_hashes_raw_bytes(tmp_path):
    # TW-20: hashing a lossy text decode could hide a one-byte change.
    from tokenwatch.main import hash_file

    target = tmp_path / "weird.txt"
    target.write_bytes(b"caf\xe9\x00not-utf8")
    assert hash_file(target) == hashlib.sha256(b"caf\xe9\x00not-utf8").hexdigest()


def test_version_is_not_unknown():
    # TW-15: report JSON used to say "unknown" when running from source.
    import tokenwatch
    assert tokenwatch.__version__ != "unknown"
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert f'version = "{tokenwatch.__version__}"' in pyproject


def test_script_layout_reports_real_version(tmp_path):
    # TW-15: `python tokenwatch/main.py` (zip layout) must not report "unknown".
    import glob
    import subprocess
    import sys

    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("x = 1\n")
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tokenwatch" / "main.py"), "report", str(target)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    report_file = glob.glob(str(target / "reports" / "*.json"))[0]
    assert json.loads(open(report_file).read())["version"] != "unknown"


def test_support_matrix_is_consistent():
    # TW-15: requires-python and classifiers must agree.
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert 'requires-python = ">=3.10"' in pyproject
    for minor in range(10, 15):
        assert f'"Programming Language :: Python :: 3.{minor}"' in pyproject
    assert '"Programming Language :: Python :: 3.9"' not in pyproject
    assert "setuptools>=77" in pyproject


def test_argparse_error_with_json_emits_envelope(capsys):
    # TW-24: usage errors used to leave stdout empty under --json.
    code, out, err = run_cli(["scan", "--timeout", "not-a-number", "--json"], capsys)
    assert code == 2
    assert_valid_envelope(parse_envelope(out))
    assert "invalid float value" in err


def test_readme_documents_exit_code_2():
    # TW-15 / TW-25: exit 2 documented; exit 0 must not claim "workflow intact".
    readme = (REPO_ROOT / "README.md").read_text()
    assert "| 2 |" in readme
    assert "Clean — no findings, workflow intact" not in readme


def test_generated_workflow_hygiene_pip(repo, capsys, monkeypatch):
    # TW-17: pinned install, permissions block, exact scan command.
    _init_workflow(repo, monkeypatch, capsys, pip=True)
    content = (repo / ".github/workflows/tokenwatch.yml").read_text()
    assert "permissions:\n  contents: read" in content
    assert "pip install tokenwatch-cli==" in content
    assert "run: tokenwatch scan . --history" in content
    assert "workflow_hash" in (repo / STATE_FILE).read_text()


def test_generated_workflow_quotes_entrypoint(repo, capsys, monkeypatch):
    # TW-17: entrypoint was interpolated unquoted into a shell line.
    monkeypatch.chdir(repo)
    monkeypatch.setattr("tokenwatch.main.is_pip_installed", lambda: False)
    monkeypatch.setattr(
        "tokenwatch.main.detect_entrypoint",
        lambda _root: "path with space/tokenwatch main.py",
    )
    code, _out, _err = run_cli(["init"], capsys)
    assert code == 0
    content = (repo / ".github/workflows/tokenwatch.yml").read_text()
    assert "run: python 'path with space/tokenwatch main.py' scan . --history" in content
    # ...and the integrity parser accepts the quoted form it generated.
    warnings, tampered = check_workflow_integrity(repo)
    assert tampered is False, warnings


def test_generated_workflow_shell_quotes_hostile_entrypoint(repo, capsys, monkeypatch):
    # An entrypoint path must never be able to inject a second shell command.
    import shlex

    monkeypatch.chdir(repo)
    monkeypatch.setattr("tokenwatch.main.is_pip_installed", lambda: False)
    hostile = 'x"; touch pwned; echo "'
    monkeypatch.setattr("tokenwatch.main.detect_entrypoint", lambda _root: hostile)
    code, _out, _err = run_cli(["init"], capsys)
    assert code == 0

    content = (repo / ".github/workflows/tokenwatch.yml").read_text()
    run_line = next(l for l in content.splitlines() if "scan . --history" in l)
    argv = shlex.split(run_line.strip()[len("run:"):].strip())
    assert argv == ["python", hostile, "scan", ".", "--history"]


def test_init_repairs_missing_state_without_force(repo, capsys, monkeypatch):
    # Deleting state must be repairable by `init`, not a permanent exit 1.
    _init_workflow(repo, monkeypatch, capsys)
    (repo / STATE_FILE).unlink()
    code, _out, _err = run_cli(["init"], capsys)
    assert code == 0
    assert (repo / STATE_FILE).exists()


def test_scan_command_regex_rejects_shell_operators():
    assert _SCAN_COMMAND_RE.match("tokenwatch scan . --history")
    assert _SCAN_COMMAND_RE.match('python "a b/main.py" scan . --history')
    assert _SCAN_COMMAND_RE.match("python -m tokenwatch scan . --history")
    assert _SCAN_COMMAND_RE.match("python3.12 -m tokenwatch.main scan . --history")
    assert not _SCAN_COMMAND_RE.match("tokenwatch scan . --history || true")
    assert not _SCAN_COMMAND_RE.match("tokenwatch scan . --history; exit 0")
    assert not _SCAN_COMMAND_RE.match("tokenwatch scan .")


def test_init_refuses_to_overwrite_without_force(repo, capsys, monkeypatch):
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    wf.write_text(wf.read_text() + "# local modification\n")
    code, _out, err = run_cli(["init"], capsys)
    assert code == 1
    assert "already exists" in err


def test_init_force_restores_tampered_workflow(repo, capsys, monkeypatch):
    _init_workflow(repo, monkeypatch, capsys)
    wf = repo / ".github/workflows/tokenwatch.yml"
    good = wf.read_text()
    wf.write_text(good + "# tampered\n")
    code, _out, _err = run_cli(["init", "--force"], capsys)
    assert code == 0
    assert wf.read_text() == good
    warnings, tampered = check_workflow_integrity(repo)
    assert tampered is False, warnings


def test_self_scan_dogfoods_own_source():
    # TW-18: tokenwatch/* was ignored by its own .tokenwatchignore, and state
    # was gitignored while README said to commit it.
    from tokenwatch.file_walker import iter_scannable_files

    assert "tokenwatch/*" not in (REPO_ROOT / ".tokenwatchignore").read_text()
    assert STATE_FILE not in (REPO_ROOT / ".gitignore").read_text()
    files = {p.relative_to(REPO_ROOT).as_posix() for p in iter_scannable_files(REPO_ROOT)}
    assert "tokenwatch/main.py" in files
    assert "tokenwatch/history_walker.py" in files


def test_verify_command_passes(capsys):
    code, out, _err = run_cli(["verify"], capsys)
    assert code == 0
    assert "0 failed" in out

"""Git history walker regression tests (TW-01, TW-03, TW-04, TW-12, TW-13, TW-19)."""

import subprocess

import pytest

from conftest import AWS_KEY, commit_all, init_repo, run_git
from tokenwatch import history_walker
from tokenwatch.history_walker import (
    BlobBatchReader, GitError, _diff_entries, list_commits, scan_history,
)


def _write(repo, name, text):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_root_commit_is_scanned(tmp_path):
    # TW-01: diff-tree without --root printed nothing for the first commit.
    repo = init_repo(tmp_path)
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    root = commit_all(repo, "root commit with key")
    (repo / "leaked.py").unlink()
    commit_all(repo, "remove key")

    result = scan_history(repo)
    assert any(
        f["label"] == "AWS Access Key ID" and f["commit"] == root[:10]
        for f in result.findings
    )


def test_unicode_path_is_scanned(tmp_path):
    # TW-04: quoted `s\303\251cret.py` from --name-status was unreadable.
    repo = init_repo(tmp_path)
    _write(repo, "sécret.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    run_git(repo, "rm", "-q", "sécret.py")
    commit_all(repo, "remove")

    result = scan_history(repo)
    assert any(f["file"] == "sécret.py" for f in result.findings)


def test_weird_path_characters_are_scanned(tmp_path):
    repo = init_repo(tmp_path)
    name = "sp ace\tand:colon.py"
    _write(repo, name, f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    result = scan_history(repo)
    assert any(f["file"] == name for f in result.findings)


def test_merge_commit_diffed_against_first_parent(tmp_path):
    # TW-04: diff-tree on a merge commit is empty without -m / a parent diff.
    repo = init_repo(tmp_path)
    _write(repo, "base.txt", "base\n")
    commit_all(repo, "base")
    run_git(repo, "checkout", "-q", "-b", "feature")
    _write(repo, "merged_secret.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo, "feature secret")
    run_git(repo, "checkout", "-q", "-")
    run_git(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature")

    merge_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()
    first_parent = run_git(repo, "rev-parse", "HEAD^1").stdout.strip()
    entries = _diff_entries(repo, merge_sha, [first_parent])
    assert any(path == "merged_secret.py" for _status, path, _blob in entries)


def test_unreadable_blob_emits_coverage_gap(tmp_path, monkeypatch):
    # TW-04: read_blob returned None silently.
    repo = init_repo(tmp_path)
    _write(repo, "some.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)

    def broken(self, sha, max_bytes=0):
        return None, "missing"

    monkeypatch.setattr(BlobBatchReader, "read", broken)
    result = scan_history(repo)
    gaps = [f for f in result.findings if f["category"] == "scan-coverage-gap"]
    assert gaps and gaps[0]["non_scored"] is True


def test_history_is_scoped_to_requested_subtree(tmp_path):
    # TW-12: `scan sub --history` used to report files outside sub.
    repo = init_repo(tmp_path)
    _write(repo, "sub/a.txt", "ok\n")
    _write(repo, "outside2.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo, "first")
    _write(repo, "outside2.py", f'aws = "{AWS_KEY}"\n# again\n')
    commit_all(repo, "second")

    result = scan_history(repo / "sub")
    assert result.findings == []


def test_history_path_base_matches_working_tree(tmp_path):
    # TW-12: dedupe breaks if history uses repo-root paths and the tree uses root-relative.
    from tokenwatch.file_walker import scan_directory

    repo = init_repo(tmp_path)
    _write(repo, "sub/secret.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)

    tree_files = {f["file"] for f in scan_directory(repo / "sub")}
    hist_files = {f["file"] for f in scan_history(repo / "sub").findings}
    assert tree_files == hist_files == {"secret.py"}


def test_ignore_all_flags_history_by_default(tmp_path):
    # TW-03: `.tokenwatchignore` containing '*' used to yield clean/exit 0.
    repo = init_repo(tmp_path)
    _write(repo, ".tokenwatchignore", "*\n")
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)

    result = scan_history(repo)
    gaps = [f for f in result.findings if f["label"] == "History hidden by ignore patterns"]
    assert gaps and gaps[0]["non_scored"] is True


def test_ignore_all_can_be_explicitly_allowed(tmp_path):
    repo = init_repo(tmp_path)
    _write(repo, ".tokenwatchignore", "*\n")
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)

    result = scan_history(repo, allow_ignored=True)
    assert not [f for f in result.findings if f["category"] == "scan-coverage-gap"]
    assert result.warnings and "allowed" in result.warnings[0]


def test_timeout_emits_coverage_gap(tmp_path, monkeypatch):
    # TW-13: a soft deadline instead of the suite's 300s kill.
    repo = init_repo(tmp_path)
    _write(repo, "a.txt", "x\n")
    commit_all(repo)
    _write(repo, "a.txt", "y\n")
    commit_all(repo)

    ticks = iter([0.0, 0.0, 1000.0, 1000.0])
    monkeypatch.setattr(history_walker.time, "monotonic", lambda: next(ticks))
    result = scan_history(repo)
    assert any(f["label"] == "History scan timed out" for f in result.findings)


def test_oversized_blob_emits_coverage_gap(tmp_path):
    # TW-19: oversized blobs are discarded in chunks and reported, not buffered.
    repo = init_repo(tmp_path)
    big = repo / "big.txt"
    with open(big, "wb") as fh:
        fh.truncate(6 * 1024 * 1024)
    commit_all(repo)
    result = scan_history(repo)
    assert any("exceeds" in (f.get("description") or "") for f in result.findings)


def test_binary_blob_is_skipped(tmp_path):
    repo = init_repo(tmp_path)
    (repo / "blob.txt").write_bytes(b"abc\x00" + f'aws = "{AWS_KEY}"'.encode())
    commit_all(repo)
    assert scan_history(repo).findings == []


def test_same_secret_reported_once_per_path(tmp_path):
    repo = init_repo(tmp_path)
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n# touched\n')
    commit_all(repo)
    aws = [f for f in scan_history(repo).findings if f["label"] == "AWS Access Key ID"]
    assert len(aws) == 1


def test_same_blob_read_once(tmp_path, monkeypatch):
    # TW-13: blob memoization by object id.
    repo = init_repo(tmp_path)
    content = f'aws = "{AWS_KEY}"\n'
    _write(repo, "leaked.py", content)
    commit_all(repo, "add")
    (repo / "leaked.py").unlink()
    commit_all(repo, "remove")
    _write(repo, "leaked.py", content)  # identical blob reappears
    commit_all(repo, "re-add")

    blob_sha = run_git(repo, "rev-parse", "HEAD:leaked.py").stdout.strip()
    calls = []
    original = BlobBatchReader.read

    def counted(self, sha, *args, **kwargs):
        calls.append(sha)
        return original(self, sha, *args, **kwargs)

    monkeypatch.setattr(BlobBatchReader, "read", counted)
    scan_history(repo)
    assert calls.count(blob_sha) == 1


def test_history_applies_same_name_filters_as_working_tree(tmp_path):
    # TW-19: .min.js stays skipped, secrets.dev.yaml must be scanned.
    repo = init_repo(tmp_path)
    _write(repo, "app.min.js", f'aws = "{AWS_KEY}"\n')
    _write(repo, "secrets.dev.yaml", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    files = {f["file"] for f in scan_history(repo).findings}
    assert "secrets.dev.yaml" in files
    assert "app.min.js" not in files


def test_list_commits_failure_emits_coverage_gap(tmp_path, monkeypatch):
    # TW-22: a git failure while listing commits must not look like an empty
    # repository (which exits 0 with no findings and no gap).
    repo = init_repo(tmp_path)
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)

    original_run_git = history_walker._run_git

    def flaky(args, cwd, timeout=None):
        if args[0] == "rev-list" or (args[0] == "rev-parse" and "--verify" in args):
            raise history_walker.GitTimeoutError("git rev-list timed out after 0.0001s")
        return original_run_git(args, cwd, timeout)

    monkeypatch.setattr(history_walker, "_run_git", flaky)
    result = scan_history(repo)
    gaps = [f for f in result.findings if f["label"] == "History could not be listed"]
    assert gaps and gaps[0]["non_scored"] is True


def test_unborn_head_with_other_branch_emits_coverage_gap(tmp_path):
    # TW-22: HEAD unborn but another branch holds commits is not "empty".
    repo = init_repo(tmp_path)
    _write(repo, "leaked.py", f'aws = "{AWS_KEY}"\n')
    commit_all(repo)
    run_git(repo, "checkout", "-q", "--orphan", "fresh")

    result = scan_history(repo)
    assert any(f["label"] == "History could not be listed" for f in result.findings)


def test_empty_repository_does_not_crash(tmp_path):
    # TW-02: `git log` on an empty repo raised RuntimeError.
    repo = init_repo(tmp_path)
    assert list_commits(repo) == []
    assert scan_history(repo).findings == []


def test_shallow_clone_emits_coverage_gap(tmp_path):
    repo = init_repo(tmp_path)
    for i in range(3):
        _write(repo, "a.txt", f"{i}\n")
        commit_all(repo, f"c{i}")

    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(clone)],
        check=True,
    )
    result = scan_history(clone)
    gaps = [f for f in result.findings if f["label"].startswith("Shallow clone")]
    assert gaps and gaps[0]["non_scored"] is True


def test_missing_git_raises_git_error(tmp_path, monkeypatch):
    repo = init_repo(tmp_path)
    monkeypatch.setattr(history_walker.shutil, "which", lambda _name: None)
    with pytest.raises(GitError, match="git executable not found"):
        scan_history(repo)

"""
history_walker.py — git history scanner for tokenwatch

Walks every commit in a repo's history and scans the files changed in that
commit, reading blob contents straight from git's object database with a
single long-lived `git cat-file --batch` process (never checking anything
out). Catches secrets that were committed and later removed.

Design notes (each maps to an audit finding):
  * paths come from `git diff-tree --raw -z` and blobs are read by object id,
    so quoted/unicode paths and shell-hostile names are handled exactly
    (TW-04);
  * the root commit is diffed with --root, and merge commits are diffed
    against their first parent, so nothing is invisible (TW-01/TW-04);
  * blob reads are memoized by object id and oversized blobs are discarded
    without being buffered (TW-13/TW-19);
  * a soft deadline converts a would-be 300s suite kill into a coverage-gap
    finding (TW-13);
  * paths are rebased onto the scanned subtree so `scan sub --history` never
    reports files outside `sub`, and history/working-tree paths match
    (TW-12).

Requires `git` on PATH. No network calls.
"""

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import NamedTuple

try:
    from tokenwatch.scanner_core import scan_text, decode_bytes, coverage_gap
    from tokenwatch.file_walker import (
        load_ignore_patterns, skip_reason, is_binary_content_bytes,
        MAX_FILE_SIZE_BYTES,
    )
except ImportError:
    from scanner_core import scan_text, decode_bytes, coverage_gap
    from file_walker import (
        load_ignore_patterns, skip_reason, is_binary_content_bytes,
        MAX_FILE_SIZE_BYTES,
    )

# Leave headroom under the suite's 300s per-tool kill so we can emit a
# coverage-gap finding instead of being killed with no output.
HISTORY_SCAN_TIMEOUT_SECONDS = 240

# How many distinct blob outcomes (scanned findings, binary, oversized...) to
# remember. Findings per blob are tiny; this bounds memory on huge repos.
MAX_CACHED_BLOBS = 20000


class GitError(RuntimeError):
    """A git invocation failed, or git is unavailable."""


class GitTimeoutError(GitError):
    """A git invocation exceeded its deadline."""


class HistoryScanResult(NamedTuple):
    findings: list
    warnings: list


def _run_git(args, cwd, timeout=None):
    """Run a git command, return stdout as bytes. Raises GitError on failure."""
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise GitError("git executable not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitTimeoutError(f"git {' '.join(args)} timed out after {timeout}s") from exc
    except NotADirectoryError as exc:
        raise GitError(f"cannot run git in {cwd}: {exc}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8-sig", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {stderr}")
    return result.stdout


def is_git_repo(root):
    try:
        _run_git(["rev-parse", "--is-inside-work-tree"], cwd=root)
        return True
    except GitError:
        return False


def repo_toplevel(root):
    out = _run_git(["rev-parse", "--show-toplevel"], cwd=root)
    # Paths are bytes in the filesystem encoding; fsdecode round-trips them
    # exactly (TW-20).
    return os.fsdecode(out.rstrip(b"\r\n"))


def list_commits(root, timeout=None):
    """Return [(sha, parents_tuple), ...], oldest first.

    Returns [] only when the repository genuinely has no commits at all.
    A timeout, or an unborn HEAD while other refs do have commits, raises
    GitError instead of pretending the repo is empty (a silent [] would turn
    a failed scan into a clean result).
    """
    try:
        _run_git(["rev-parse", "--verify", "--quiet", "HEAD"], cwd=root, timeout=timeout)
    except GitTimeoutError:
        raise
    except GitError as exc:
        # HEAD is unborn. It is only "empty" if no ref anywhere has commits.
        count = _run_git(["rev-list", "--all", "--count"], cwd=root, timeout=timeout).strip()
        if count == b"0":
            return []
        raise GitError(
            "HEAD is unborn but other refs contain commits; the current "
            "branch's history cannot be walked"
        ) from exc
    out = _run_git(["rev-list", "--reverse", "--parents", "HEAD"], cwd=root, timeout=timeout)
    commits = []
    for line in out.decode("ascii", errors="replace").splitlines():
        parts = line.split()
        if parts:
            commits.append((parts[0], tuple(parts[1:])))
    return commits


def is_shallow_clone(root):
    out = _run_git(["rev-parse", "--is-shallow-repository"], cwd=root)
    return out.decode("ascii", errors="replace").strip() == "true"


def shallow_coverage_gap_finding(root, commit_count=None):
    """A shallow clone silently truncates history: emit a first-class
    coverage-gap finding, not a stderr-only warning."""
    if commit_count is None:
        commit_count = len(list_commits(root))
    return coverage_gap(
        ".",
        f"This repository is a shallow clone; history scanning found only "
        f"{commit_count} commit(s) and cannot see anything before the clone's "
        f"truncation point. Any secret committed and later removed prior to "
        f"that point will NOT be detected by --history. Re-run against a full "
        f"clone (`git fetch --unshallow`) for complete coverage.",
        label="Shallow clone — history truncated",
        severity="high",
    )


# ---------------------------------------------------------------------------
# Raw diff parsing
# ---------------------------------------------------------------------------

def _parse_raw_diff(data):
    """Parse `git diff-tree --raw -z` output into [(status, path, new_blob)].

    With -z, an entry is `:oldmode newmode oldsha newsha status\\0path\\0`
    (rename/copy: `... R100\\0oldpath\\0newpath\\0`). Paths are decoded with
    os.fsdecode so they round-trip to the filesystem encoding exactly.
    """
    entries = []
    fields = data.split(b"\0")
    i = 0
    while i < len(fields):
        meta = fields[i]
        if not meta:
            i += 1
            continue
        if not meta.startswith(b":"):
            i += 1
            continue
        parts = meta[1:].split(b" ")
        if len(parts) < 5:
            i += 1
            continue
        new_sha = parts[3].decode("ascii", errors="replace")
        status = parts[4].decode("ascii", errors="replace")
        code = status[:1]
        try:
            if code in ("R", "C"):
                new_path = fields[i + 2]
                i += 3
            else:
                new_path = fields[i + 1]
                i += 2
        except IndexError:
            break
        entries.append((code, os.fsdecode(new_path), new_sha))
    return entries


def _diff_entries(root, sha, parents, timeout=None):
    """Changed entries for one commit.

    Root commit: --root (without it diff-tree prints nothing, TW-01).
    Merge commit: diff against first parent instead of producing an empty
    diff (TW-04).
    """
    args = ["diff-tree", "-r", "--raw", "-z", "--no-commit-id"]
    if parents:
        args += [parents[0], sha]
    else:
        args += ["--root", sha]
    return _parse_raw_diff(_run_git(args, cwd=root, timeout=timeout))


# ---------------------------------------------------------------------------
# Blob reading
# ---------------------------------------------------------------------------

def _read_exact(stream, count):
    chunks = []
    remaining = count
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise GitError("unexpected EOF from git cat-file --batch")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class BlobBatchReader:
    """Streams blobs from one long-lived `git cat-file --batch` process.

    Reading by object id (never by path) sidesteps quoting/encoding issues in
    git path output and avoids one subprocess per file per commit.
    """

    def __init__(self, root):
        try:
            self._proc = subprocess.Popen(
                ["git", "cat-file", "--batch"],
                cwd=str(root),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError as exc:
            raise GitError("git executable not found on PATH") from exc

    def read(self, sha, max_bytes=MAX_FILE_SIZE_BYTES):
        """Return (data, reason).

        data is bytes for a readable blob within max_bytes; otherwise data is
        None and reason is 'missing', 'not-blob' or 'oversized'. Oversized
        content is discarded in chunks, never buffered whole (TW-19).
        """
        proc = self._proc
        try:
            proc.stdin.write(sha.encode("ascii") + b"\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise GitError("git cat-file --batch closed unexpectedly") from exc

        header = proc.stdout.readline()
        if not header:
            raise GitError("git cat-file --batch closed unexpectedly")
        parts = header.split()
        if len(parts) == 2 and parts[1] == b"missing":
            return None, "missing"
        if len(parts) != 3:
            raise GitError(f"unexpected git cat-file header: {header!r}")

        obj_type = parts[1]
        size = int(parts[2])
        if obj_type != b"blob":
            self._discard(size)
            return None, "not-blob"
        if size > max_bytes:
            self._discard(size)
            return None, "oversized"

        data = _read_exact(proc.stdout, size)
        proc.stdout.read(1)  # trailing LF
        return data, None

    def _discard(self, size):
        remaining = size
        while remaining:
            chunk = self._proc.stdout.read(min(65536, remaining))
            if not chunk:
                raise GitError("unexpected EOF from git cat-file --batch")
            remaining -= len(chunk)
        self._proc.stdout.read(1)  # trailing LF

    def close(self):
        if self._proc is None:
            return
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        self._proc = None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


class _BoundedMap:
    """Insertion-ordered map with a hard entry cap (memoization without an
    unbounded memory leak on very large histories)."""

    def __init__(self, max_entries):
        self._max = max_entries
        self._data = {}

    def get(self, key):
        return self._data.get(key)

    def put(self, key, value):
        if key in self._data:
            return
        if len(self._data) >= self._max:
            self._data.pop(next(iter(self._data)))
        self._data[key] = value

    def __len__(self):
        return len(self._data)


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------

def _rebase_path(git_path, prefix):
    """Map a repo-root-relative git path onto the scanned subtree.

    Returns None when the path is outside the requested scan root.
    """
    path = git_path.replace(os.sep, "/")
    if not prefix:
        return path
    if not path.startswith(prefix):
        return None
    return path[len(prefix):]


def scan_history(root, timeout=HISTORY_SCAN_TIMEOUT_SECONDS, allow_ignored=False,
                 stats=None):
    """Scan every commit's changed files for secrets.

    Returns HistoryScanResult(findings, warnings). Findings are tagged with
    commit sha + file path. Coverage gaps (shallow clone, unreadable blob,
    oversized blob, timeout, ignore-hidden history) are findings with
    non_scored=True so the suite gate fails closed.

    stats, when given, is a scanner_core.ScanStats collector. Each unique blob
    is scanned once (memoized by object id), so history counters describe
    unique blobs, not every commit a blob appears in.
    """
    root = Path(root)
    if shutil.which("git") is None:
        raise GitError("git executable not found on PATH")
    if not is_git_repo(root):
        raise GitError(f"{root} is not a git repository")

    toplevel = Path(repo_toplevel(root)).resolve()
    scan_root = root.resolve()
    try:
        prefix = scan_root.relative_to(toplevel).as_posix()
    except ValueError:
        prefix = "."
    prefix = "" if prefix == "." else prefix.rstrip("/") + "/"

    ignore_patterns = load_ignore_patterns(scan_root)

    findings = []
    warnings = []
    gaps = []
    ignored_paths = set()
    seen_secrets = set()
    blob_outcomes = _BoundedMap(MAX_CACHED_BLOBS)
    start = time.monotonic()

    try:
        commits = list_commits(root, timeout=timeout)
    except GitError as exc:
        # Never let a failed listing masquerade as an empty repository: that
        # is a clean exit with no findings and no gap (TW-22).
        commits = []
        gaps.append(coverage_gap(
            ".",
            f"Could not list commits for the history scan: {exc}. History "
            f"coverage is unknown, not clean.",
            label="History could not be listed",
            severity="high",
        ))

    if commits and is_shallow_clone(root):
        gaps.append(shallow_coverage_gap_finding(root, len(commits)))

    reader = BlobBatchReader(root)
    try:
        for index, (sha, parents) in enumerate(commits):
            elapsed = time.monotonic() - start
            if elapsed > timeout:
                gaps.append(coverage_gap(
                    ".",
                    f"History scan exceeded its {timeout:g}s budget after "
                    f"{index}/{len(commits)} commits; results are incomplete. "
                    f"Re-run with a larger --timeout or a narrower path.",
                    label="History scan timed out",
                    severity="high",
                ))
                break
            remaining = max(1.0, timeout - elapsed)
            try:
                entries = _diff_entries(root, sha, parents, timeout=remaining)
            except GitError as exc:
                gaps.append(coverage_gap(
                    ".",
                    f"Could not diff commit {sha[:10]}: {exc}",
                    label="Commit could not be scanned",
                    severity="high",
                ))
                continue

            for status, path, blob_sha in entries:
                if status == "D":
                    continue  # deleted: nothing to read at this revision
                rel = _rebase_path(path, prefix)
                if rel is None:
                    continue  # outside the requested subtree (TW-12)
                reason = skip_reason(rel, ignore_patterns)
                if reason:
                    if reason == "ignored":
                        ignored_paths.add(rel)
                    continue

                outcome = blob_outcomes.get(blob_sha)
                if outcome is None:
                    data, why = reader.read(blob_sha)
                    if why == "missing":
                        gaps.append(coverage_gap(
                            rel,
                            f"blob {blob_sha[:12]} for {rel} at commit "
                            f"{sha[:10]} could not be read from git",
                        ))
                        blob_outcomes.put(blob_sha, ("skipped", ()))
                        continue
                    if why == "oversized":
                        gaps.append(coverage_gap(
                            rel,
                            f"{rel} at commit {sha[:10]} exceeds the "
                            f"{MAX_FILE_SIZE_BYTES} byte scan limit and was skipped",
                        ))
                        blob_outcomes.put(blob_sha, ("skipped", ()))
                        continue
                    if why == "not-blob":
                        blob_outcomes.put(blob_sha, ("skipped", ()))
                        continue
                    if is_binary_content_bytes(data):
                        blob_outcomes.put(blob_sha, ("skipped", ()))
                        continue
                    results = tuple(scan_text(decode_bytes(data), stats=stats))
                    blob_outcomes.put(blob_sha, ("scanned", results))
                    outcome = ("scanned", results)

                kind, results = outcome
                if kind != "scanned":
                    continue
                for f in results:
                    key = (f.get("match_sha256") or f["match"], f["label"], rel)
                    if key in seen_secrets:
                        continue
                    seen_secrets.add(key)
                    finding = dict(f)
                    finding["file"] = rel
                    finding["commit"] = sha[:10]
                    finding["blob"] = blob_sha
                    findings.append(finding)
    finally:
        reader.close()

    if ignored_paths:
        sample = ", ".join(sorted(ignored_paths)[:5])
        suffix = "" if len(ignored_paths) <= 5 else f" (+{len(ignored_paths) - 5} more)"
        message = (
            f".tokenwatchignore excluded {len(ignored_paths)} path(s) that appear "
            f"in git history: {sample}{suffix}"
        )
        if allow_ignored:
            warnings.append(message + " (allowed via --allow-ignored-history)")
        else:
            gaps.append(coverage_gap(
                ".",
                message + " — history coverage is incomplete. Remove the patterns "
                "or re-run with --allow-ignored-history if this is intentional.",
                label="History hidden by ignore patterns",
                severity="high",
            ))

    return HistoryScanResult(findings=gaps + findings, warnings=warnings)


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "."
    result = scan_history(target)

    print(f"scanned git history in {target} — {len(result.findings)} finding(s)")
    for f in result.findings:
        print(f"  [{f.get('commit', 'gap')}] {f['file']}:{f['line']}  "
              f"[{f['severity']}] {f['label']}  {f['match']}")

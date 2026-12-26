"""
file_walker.py — directory scanner for tokenwatch

Walks a project directory, skips things that would just be noise (binary
files, .git internals, node_modules, venvs), applies .tokenwatchignore, and
feeds each readable text file into scanner_core.

Kept separate from scanner_core so the detection logic and the "what files do
we even look at" logic can be tested independently. The same path/content
filters are reused by history_walker so a file is treated identically whether
it is found in the working tree or in a commit (TW-19).
"""

import fnmatch
import hashlib
import os
import stat
from pathlib import Path

try:
    from tokenwatch.scanner_core import scan_text, decode_bytes
except ImportError:
    from scanner_core import scan_text, decode_bytes

# Directories we never walk into — pure noise, huge, or binary-heavy
DEFAULT_EXCLUDE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache",
    "vendor", "target",  # rust/go build output
    "reports",  # tokenwatch report output — skip self-scan
}

# Extensions we skip outright — binary formats where a "secret-looking
# string" is almost certainly just compressed/encoded noise, not a real leak
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar",
    ".gz", ".exe", ".dll", ".so", ".dylib", ".woff", ".woff2", ".ttf",
    ".mp4", ".mp3", ".wav", ".bin", ".pyc", ".class", ".jar",
    ".db", ".sqlite", ".sqlite3",  # database files
}

# Minified/bundled assets are only plausibly machine-generated for these
# extensions. The old check skipped *any* filename containing ".dev." or
# ".prod." — which hid secrets.dev.yaml and friends (TW-08).
MINIFIED_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".css", ".map"})
MINIFIED_NAME_PATTERNS = (".min.", ".bundle.", ".chunk.")

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5MB — skip huge files, likely not source


# Files we never scan — tokenwatch's own generated files
DEFAULT_EXCLUDE_FILES = {
    "tw.state",            # our state file — contains hashes, not secrets
    ".tokenwatch_state",   # legacy state name (migration)
    ".tokenwatchignore",   # our ignore file
    "package-lock.json",   # npm integrity hashes — not secrets
    "yarn.lock",           # yarn integrity hashes
    "poetry.lock",         # poetry integrity hashes
    "Pipfile.lock",        # pipenv integrity hashes
}


def is_minified(fname):
    """True for machine-generated JS/CSS bundles (*.min.js, *.bundle.css...).

    Deliberately extension-scoped: a YAML/JSON/env file whose name merely
    contains '.dev.' or '.prod.' is configuration, not a bundle, and must be
    scanned.
    """
    path = Path(fname)
    if path.suffix.lower() not in MINIFIED_EXTENSIONS:
        return False
    lower = fname.lower()
    return any(p in lower for p in MINIFIED_NAME_PATTERNS)


def is_binary_content_bytes(data):
    """Sniff up to 8 KB for null bytes."""
    return b"\x00" in data[:8192]


def git_blob_sha(data):
    """Git's object id for a blob with this content (sha1 over the header+data).

    Computed locally so working-tree findings can carry the same immutable
    blob identity that history findings get from git, without a subprocess.
    """
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def load_ignore_patterns(root):
    """Read .tokenwatchignore from project root, if present.
    One glob pattern per line, '#' comments allowed, blank lines skipped.
    Patterns are matched against the path relative to root."""
    ignore_path = Path(root) / ".tokenwatchignore"
    patterns = []
    if ignore_path.exists():
        data = ignore_path.read_bytes()
        for line in decode_bytes(data).splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


def is_ignored(rel_path, patterns):
    """Check a relative path against .tokenwatchignore glob patterns.
    Matches both the full relative path and just the filename, so a
    pattern like 'test_fixtures/*' or '*.example' both work as expected."""
    rel_str = str(rel_path).replace(os.sep, "/")
    name = Path(rel_path).name
    for pattern in patterns:
        if fnmatch.fnmatch(rel_str, pattern) or fnmatch.fnmatch(name, pattern):
            return True
    return False


def skip_reason(rel_path, ignore_patterns):
    """Name-based skip decision shared by working-tree and history scans.

    Returns a reason string ('binary-extension', 'excluded-file', 'minified',
    'ignored') or None. Content-based checks (size, binary sniff) are applied
    by the callers because history has blob metadata instead of a real file.
    """
    path = Path(rel_path)
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return "binary-extension"
    if path.name in DEFAULT_EXCLUDE_FILES:
        return "excluded-file"
    if is_minified(path.name):
        return "minified"
    if is_ignored(rel_path, ignore_patterns):
        return "ignored"
    return None


def open_regular_file(path):
    """Open path read-only without following symlinks or blocking on FIFOs.

    Returns a binary file object, or None when path is not a regular file
    (symlink, FIFO, socket, device, missing). O_NOFOLLOW is the key protection:
    os.walk lists symlinked files even when it doesn't follow symlinked dirs,
    and a FIFO would otherwise block a read forever (TW-10).
    """
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
    except OSError:
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def read_regular_file(path, limit=MAX_FILE_SIZE_BYTES):
    """Read at most limit+1 bytes from a regular file.

    Returns (data, size_or_reason):
      (bytes, size)  readable and within the limit
      (None, size)   regular file larger than the limit
      (None, None)   not a regular/unreadable file
    """
    fh = open_regular_file(path)
    if fh is None:
        return None, None
    with fh:
        try:
            size = os.fstat(fh.fileno()).st_size
        except OSError:
            return None, None
        if size > limit:
            return None, size
        data = fh.read(limit + 1)
    if len(data) > limit:
        return None, len(data)
    return data, len(data)


def iter_scannable_files(root, on_skip=None):
    """Yield Path objects for every file worth scanning under root.

    on_skip(rel_path, reason) is called for files skipped for reasons that
    reduce coverage (oversized / unreadable), so callers can surface them as
    coverage-gap findings instead of silently under-scanning.
    """
    root = Path(root)
    ignore_patterns = load_ignore_patterns(root)

    def on_walk_error(err):
        # os.walk silently drops unreadable directories by default; that is a
        # real coverage loss, not noise.
        if on_skip:
            try:
                rel = Path(err.filename).relative_to(root)
            except (TypeError, ValueError):
                rel = Path(".")
            on_skip(rel, "unreadable")

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_walk_error):
        # prune excluded directories in-place so os.walk doesn't descend into them
        dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_EXCLUDE_DIRS)

        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                rel = fpath.relative_to(root)
            except ValueError:
                continue

            if skip_reason(rel, ignore_patterns):
                continue

            try:
                st = os.lstat(fpath)
            except OSError:
                if on_skip:
                    on_skip(rel, "unreadable")
                continue
            if not stat.S_ISREG(st.st_mode):
                # symlink / FIFO / socket / device: never followed by default
                continue
            if st.st_size > MAX_FILE_SIZE_BYTES:
                if on_skip:
                    on_skip(rel, "oversized")
                continue

            yield fpath


def scan_directory(root, on_skip=None, stats=None):
    """Walk root, scan every eligible file, return findings with file paths
    attached (scanner_core findings only carry line numbers).

    stats, when given, is a scanner_core.ScanStats collector filled in place.
    """
    root = Path(root)
    all_findings = []

    for fpath in iter_scannable_files(root, on_skip=on_skip):
        rel = fpath.relative_to(root)
        data, size = read_regular_file(fpath)
        if data is None:
            if on_skip:
                oversized = size is not None and size > MAX_FILE_SIZE_BYTES
                on_skip(rel, "oversized" if oversized else "unreadable")
            continue
        if is_binary_content_bytes(data):
            continue

        blob_sha = git_blob_sha(data)
        findings = scan_text(decode_bytes(data), stats=stats)
        for f in findings:
            f["file"] = rel.as_posix()
            f["blob"] = blob_sha
        all_findings.extend(findings)

    return all_findings


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "."
    results = scan_directory(target)

    print(f"scanned {target} — {len(results)} finding(s)")
    for f in results:
        print(f"  {f['file']}:{f['line']}  [{f['severity']}] {f['label']}  {f['match']}")

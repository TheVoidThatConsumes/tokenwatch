"""Working-tree walker regression tests (TW-08, TW-10, TW-19)."""

import os

import pytest

from conftest import AWS_KEY
from tokenwatch.file_walker import (
    iter_scannable_files, read_regular_file, scan_directory,
)


def _secret_line():
    return f'aws = "{AWS_KEY}"\n'


def test_dev_yaml_is_scanned(tmp_path):
    # TW-08: `.dev.` used to skip secrets.dev.yaml.
    (tmp_path / "secrets.dev.yaml").write_text(_secret_line())
    findings = scan_directory(tmp_path)
    assert any(f["file"] == "secrets.dev.yaml" for f in findings)


def test_prod_env_is_scanned(tmp_path):
    (tmp_path / ".env.prod").write_text(f"AWS_KEY={AWS_KEY}\n")
    findings = scan_directory(tmp_path)
    assert any(f["file"] == ".env.prod" for f in findings)


def test_minified_js_is_still_skipped(tmp_path):
    (tmp_path / "app.min.js").write_text(_secret_line())
    assert scan_directory(tmp_path) == []


def test_minified_heuristic_is_extension_scoped(tmp_path):
    # A JSON/YAML file named *.bundle.* is configuration, not a bundle.
    (tmp_path / "config.bundle.json").write_text(_secret_line())
    findings = scan_directory(tmp_path)
    assert any(f["file"] == "config.bundle.json" for f in findings)


def test_oversized_file_is_reported_as_coverage_gap(tmp_path):
    # TW-08: skipping has to be visible, not silent.
    big = tmp_path / "big.txt"
    with open(big, "wb") as fh:
        fh.truncate(6 * 1024 * 1024)
    skips = []
    assert scan_directory(tmp_path, on_skip=lambda rel, reason: skips.append((rel.as_posix(), reason))) == []
    assert ("big.txt", "oversized") in skips


def test_fifo_is_skipped_without_blocking(tmp_path):
    # TW-10: reading a FIFO used to hang forever.
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert read_regular_file(fifo) == (None, None)
    assert scan_directory(tmp_path) == []


def test_symlinked_file_is_not_followed(tmp_path):
    # TW-10: a symlink inside the scan root must not leak an outside file.
    outside = tmp_path / "outside.txt"
    outside.write_text(_secret_line())
    scan_root = tmp_path / "root"
    scan_root.mkdir()
    (scan_root / "link.txt").symlink_to(outside)
    assert scan_directory(scan_root) == []


def test_symlinked_directory_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text(_secret_line())
    scan_root = tmp_path / "root"
    scan_root.mkdir()
    (scan_root / "linkdir").symlink_to(outside, target_is_directory=True)
    assert scan_directory(scan_root) == []


def test_binary_extension_is_skipped(tmp_path):
    (tmp_path / "image.png").write_text(_secret_line())
    assert scan_directory(tmp_path) == []


def test_binary_content_is_skipped(tmp_path):
    (tmp_path / "blob.txt").write_bytes(b"abc\x00" + _secret_line().encode())
    assert scan_directory(tmp_path) == []


def test_ignore_patterns_apply(tmp_path):
    (tmp_path / ".tokenwatchignore").write_text("*.txt\n")
    (tmp_path / "hidden.txt").write_text(_secret_line())
    (tmp_path / "visible.py").write_text(_secret_line())
    files = {p.name for p in iter_scannable_files(tmp_path)}
    assert files == {"visible.py"}


def test_unreadable_directory_is_reported(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("permissions are not enforced for root")
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "secret.txt").write_text(_secret_line())
    locked.chmod(0o000)
    try:
        skips = []
        scan_directory(tmp_path, on_skip=lambda rel, reason: skips.append((rel.as_posix(), reason)))
        assert ("locked", "unreadable") in skips
    finally:
        locked.chmod(0o755)


def test_unreadable_file_reported(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("permissions are not enforced for root")
    secret = tmp_path / "noread.txt"
    secret.write_text(_secret_line())
    secret.chmod(0o000)
    try:
        skips = []
        scan_directory(tmp_path, on_skip=lambda rel, reason: skips.append((rel.as_posix(), reason)))
        assert ("noread.txt", "unreadable") in skips
    finally:
        secret.chmod(0o644)

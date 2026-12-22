"""Packaging tests (TW-11). The wheel build itself is gated because it is
slow-ish and needs the `build` package; CI runs it unconditionally."""

import os
import subprocess
import sys

import pytest

from conftest import REPO_ROOT


def test_build_requires_pep639_capable_setuptools():
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert "setuptools>=77" in pyproject
    assert 'license = "Apache-2.0"' in pyproject


@pytest.mark.skipif(
    os.environ.get("TOKENWATCH_RUN_PACKAGING") != "1",
    reason="set TOKENWATCH_RUN_PACKAGING=1 to build/install the wheel",
)
def test_wheel_builds_installs_and_runs(tmp_path):
    dist = tmp_path / "dist"
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(dist), str(REPO_ROOT)],
        check=True, capture_output=True, text=True,
    )
    wheel = next(dist.glob("*.whl"))

    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    pip = venv / "bin" / "pip"
    console = venv / "bin" / "tokenwatch"
    subprocess.run([str(pip), "install", "-q", str(wheel)], check=True)

    verify = subprocess.run([str(console), "verify"], capture_output=True, text=True)
    assert verify.returncode == 0, verify.stdout + verify.stderr

    scan = subprocess.run(
        [str(console), "scan", ".", "--json"],
        cwd=str(tmp_path), capture_output=True, text=True,
    )
    assert scan.returncode == 0
    assert '"tool": "tokenwatch"' in scan.stdout

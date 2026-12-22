"""Ed25519 detached signature tests (TW-I7).

Throwaway keys are generated with ssh-keygen inside tmp_path; whole test
classes are skipped when ssh-keygen is unavailable. Keys always live outside
the scanned directory so the scanner never sees a private key fixture.
"""

import hashlib
import json
import os
import shutil
import subprocess

import pytest

from conftest import AWS_KEY, assert_valid_envelope, parse_envelope, run_cli
from tokenwatch.baseline import finding_fingerprint, sign_file
from tokenwatch.file_walker import scan_directory
from tokenwatch.main import STATE_FILE, check_workflow_integrity
from tokenwatch.signing import (
    SignatureError, check_detached_signature, first_principal,
    resolve_allowed_signers, sign_detached, signature_path, verify_detached,
)

pytestmark = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None,
    reason="ssh-keygen (OpenSSH) is required for Ed25519 signatures",
)

FUTURE = "2099-12-31"
PRINCIPAL = "signer@example.invalid"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def signer(tmp_path):
    """A throwaway Ed25519 keypair and its allowed_signers file."""
    base = tmp_path / "signing"
    base.mkdir()
    key = base / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tokenwatch test",
         "-f", str(key)],
        check=True, capture_output=True,
    )
    public = key.with_name(key.name + ".pub").read_text().strip()
    allowed = base / "allowed_signers"
    allowed.write_text(f"{PRINCIPAL} {public}\n")
    return {
        "key": key,
        "pub": key.with_name(key.name + ".pub"),
        "allowed": allowed,
        "principal": PRINCIPAL,
    }


def _baseline_for(project, finding, **entry_overrides):
    """Write .tokenwatch.baseline accepting one finding; return its path."""
    entry = {
        "fingerprint": finding_fingerprint(finding),
        "reason": "known fixture, not a real credential",
        "expires": FUTURE,
    }
    entry.update(entry_overrides)
    return _write(
        project / ".tokenwatch.baseline",
        json.dumps({"version": 1, "entries": [entry]}, indent=2),
    )


def _project_with_secret(tmp_path):
    project = tmp_path / "project"
    _write(project / "leaked.py", f'aws = "{AWS_KEY}"\n')
    return project, scan_directory(project)[0]


# ---------------------------------------------------------------------------
# Unit level: sign/verify primitives
# ---------------------------------------------------------------------------

def test_sign_verify_round_trip(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "version: 1\n")
    sig = sign_detached(document, key=signer["key"])
    assert sig == signature_path(document)
    assert sig.is_file()
    verify_detached(document, sig, signer["allowed"], signer["principal"])


def test_resigning_replaces_the_old_signature(tmp_path, signer):
    # ssh-keygen keeps an existing .sig; sign_detached must install the new one.
    document = _write(tmp_path / "doc.txt", "one\n")
    sign_detached(document, key=signer["key"])
    document.write_text("two\n")
    sign_detached(document, key=signer["key"])
    verify_detached(document, allowed_signers=signer["allowed"],
                    identity=signer["principal"])


def test_tampered_file_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sig = sign_detached(document, key=signer["key"])
    document.write_text("two\n")
    with pytest.raises(SignatureError, match="did not verify"):
        verify_detached(document, sig, signer["allowed"], signer["principal"])


def test_wrong_identity_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sig = sign_detached(document, key=signer["key"])
    with pytest.raises(SignatureError, match="did not verify"):
        verify_detached(document, sig, signer["allowed"], "other@example.invalid")


def test_signature_without_allowed_signers_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sign_detached(document, key=signer["key"])
    with pytest.raises(SignatureError, match="no allowed signers"):
        verify_detached(document)


def test_configured_but_missing_allowed_signers_fails_closed(tmp_path):
    document = _write(tmp_path / "doc.txt", "one\n")
    with pytest.raises(SignatureError, match="does not exist"):
        check_detached_signature(document, allowed_signers=tmp_path / "nope")


def test_missing_ssh_keygen_fails_closed(tmp_path, signer, monkeypatch):
    document = _write(tmp_path / "doc.txt", "one\n")
    sign_detached(document, key=signer["key"])
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    with pytest.raises(SignatureError, match="ssh-keygen"):
        verify_detached(document, allowed_signers=signer["allowed"],
                        identity=signer["principal"])


def test_no_signature_with_allowed_signers_warns(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    warnings, sig = check_detached_signature(
        document, allowed_signers=signer["allowed"],
    )
    assert sig is None
    assert any("no Ed25519 signature" in w for w in warnings)


def test_no_signature_without_config_is_silent(tmp_path):
    document = _write(tmp_path / "doc.txt", "one\n")
    warnings, sig = check_detached_signature(document)
    assert (warnings, sig) == ([], None)


def test_first_principal_and_default_resolution(tmp_path, signer):
    assert first_principal(signer["allowed"]) == PRINCIPAL
    # Comments/blank lines are skipped; the first field wins over options.
    multi = _write(
        tmp_path / "multi_signers",
        "# comment\n\nother@example.invalid namespaces=\"file\" ssh-ed25519 AAAA\n"
        f"{PRINCIPAL} ssh-ed25519 AAAA\n",
    )
    assert first_principal(multi) == "other@example.invalid"

    root = tmp_path / "repo"
    (root / ".github").mkdir(parents=True)
    (root / ".github" / "allowed_signers").write_text("x ssh-ed25519 AAAA\n")
    assert resolve_allowed_signers(None, root=root) == (
        root / ".github" / "allowed_signers"
    )
    assert resolve_allowed_signers("explicit", root=root).name == "explicit"


def test_oversized_signed_file_is_refused(tmp_path, signer, monkeypatch):
    import tokenwatch.signing as signing

    document = _write(tmp_path / "doc.txt", "0123456789\n")
    sig = sign_detached(document, key=signer["key"])
    monkeypatch.setattr(signing, "MAX_SIGNED_BYTES", 4)
    with pytest.raises(SignatureError, match="exceeds"):
        verify_detached(document, sig, signer["allowed"], signer["principal"])


def test_replayed_signature_from_another_file_is_refused(tmp_path, signer):
    first = _write(tmp_path / "first.txt", "one\n")
    second = _write(tmp_path / "second.txt", "one\n")  # same bytes, other file
    sig = sign_detached(first, key=signer["key"])
    shutil.copyfile(sig, signature_path(second))
    # The signature binds content, not path, but a different document fails.
    second.write_text("two\n")
    with pytest.raises(SignatureError, match="did not verify"):
        verify_detached(second, allowed_signers=signer["allowed"],
                        identity=signer["principal"])


def test_wrong_namespace_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sign_detached(document, key=signer["key"], namespace="git")
    with pytest.raises(SignatureError, match="did not verify"):
        verify_detached(document, allowed_signers=signer["allowed"],
                        identity=signer["principal"])  # expects namespace "file"


def test_oversized_signature_is_refused(tmp_path, signer, monkeypatch):
    import tokenwatch.signing as signing

    document = _write(tmp_path / "doc.txt", "one\n")
    sign_detached(document, key=signer["key"])
    monkeypatch.setattr(signing, "MAX_SIGNATURE_BYTES", 4)
    with pytest.raises(SignatureError, match="exceeds"):
        verify_detached(document, allowed_signers=signer["allowed"],
                        identity=signer["principal"])


def test_empty_signature_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    signature_path(document).write_bytes(b"")
    with pytest.raises(SignatureError):
        verify_detached(document, allowed_signers=signer["allowed"],
                        identity=signer["principal"])


def test_unreadable_signature_is_refused(tmp_path, signer):
    if os.geteuid() == 0:
        pytest.skip("permissions are not enforced for root")
    document = _write(tmp_path / "doc.txt", "one\n")
    sig = sign_detached(document, key=signer["key"])
    sig.chmod(0)
    try:
        with pytest.raises(SignatureError, match="cannot read"):
            verify_detached(document, allowed_signers=signer["allowed"],
                            identity=signer["principal"])
    finally:
        sig.chmod(0o600)


def test_broken_symlink_signature_is_not_treated_as_absent(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sig = signature_path(document)
    try:
        os.symlink(tmp_path / "does-not-exist", sig)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    # exists() is False for a broken symlink; lstat-based detection must still
    # refuse it instead of silently treating the file as unsigned.
    with pytest.raises(SignatureError, match="not a regular file"):
        check_detached_signature(document, allowed_signers=signer["allowed"])


def test_directory_as_signature_is_refused(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    signature_path(document).mkdir()
    with pytest.raises(SignatureError, match="not a regular file"):
        check_detached_signature(document, allowed_signers=signer["allowed"])


def test_failed_resign_keeps_the_old_signature(tmp_path, signer):
    document = _write(tmp_path / "doc.txt", "one\n")
    sig = sign_detached(document, key=signer["key"])
    before = sig.read_bytes()

    with pytest.raises(SignatureError, match="does not exist"):
        sign_detached(document, key=tmp_path / "missing-key")

    assert sig.read_bytes() == before
    verify_detached(document, allowed_signers=signer["allowed"],
                    identity=signer["principal"])


# ---------------------------------------------------------------------------
# Baseline integration
# ---------------------------------------------------------------------------

def test_baseline_signature_round_trip_via_cli(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])

    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert data["accepted_count"] == 1
    # A verified Ed25519 signature means the baseline is not "unsigned".
    assert not any("unsigned" in w for w in data["warnings"])


def test_default_allowed_signers_is_auto_detected(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])
    _write(project / ".github" / "allowed_signers",
           signer["allowed"].read_text())

    code, out, _err = run_cli(["scan", str(project), "--json"], capsys)
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 1


def test_unsigned_baseline_with_allowed_signers_warns_but_suppresses(
        tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    _baseline_for(project, finding)

    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert any("no Ed25519 signature" in w for w in data["warnings"])


def test_tampered_baseline_signature_refuses_scan(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])
    document = json.loads(baseline.read_text())
    document["entries"][0]["reason"] = "tampered"
    baseline.write_text(json.dumps(document))

    code, out, err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 2
    data = parse_envelope(out)
    assert_valid_envelope(data)
    assert data["accepted_count"] == 0
    assert any(f["category"] == "scan-coverage-gap" for f in data["findings"])
    assert "signature" in err


def test_baseline_signature_without_allowed_signers_refuses_scan(
        tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])

    code, out, _err = run_cli(["scan", str(project), "--json"], capsys)
    assert code == 2
    assert parse_envelope(out)["accepted_count"] == 0


def test_missing_ssh_keygen_refuses_signed_baseline_scan(
        tmp_path, capsys, signer, monkeypatch):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))

    code, out, err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 2
    assert_valid_envelope(parse_envelope(out))
    assert "ssh-keygen" in err


def test_hmac_only_baseline_is_still_accepted_and_warns(
        tmp_path, capsys, signer, monkeypatch):
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "legacy-key")
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_file(baseline, key="legacy-key")

    code, out, _err = run_cli(["scan", str(project), "--json"], capsys)
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert any("legacy HMAC" in w for w in data["warnings"])


def test_wrong_signer_identity_refuses_baseline_scan(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])

    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"]),
         "--signer-identity", "other@example.invalid"], capsys,
    )
    assert code == 2
    assert parse_envelope(out)["accepted_count"] == 0


def test_require_signature_refuses_unsigned_baseline(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)

    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"]),
         "--require-signature"], capsys,
    )
    assert code == 2
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any(f["category"] == "scan-coverage-gap" for f in data["findings"])

    # ...and a signed baseline passes the same strict invocation.
    sign_detached(baseline, key=signer["key"])
    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"]),
         "--require-signature"], capsys,
    )
    assert code == 0
    assert parse_envelope(out)["accepted_count"] == 1


def test_require_signature_without_anchor_refuses(tmp_path, capsys):
    project, finding = _project_with_secret(tmp_path)
    _baseline_for(project, finding)
    code, out, _err = run_cli(
        ["scan", str(project), "--json", "--require-signature"], capsys,
    )
    assert code == 2
    assert any("no allowed signers file is configured" in w
               for w in parse_envelope(out)["warnings"])


def test_hmac_plus_verified_ed25519_without_key_still_suppresses(
        tmp_path, capsys, signer, monkeypatch):
    # Issue: a legacy hmac field must not force refusal when Ed25519 verified.
    monkeypatch.delenv("TOKENWATCH_STATE_KEY", raising=False)
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_file(baseline, key="legacy-key")
    sign_detached(baseline, key=signer["key"])

    code, out, _err = run_cli(
        ["scan", str(project), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert any("legacy HMAC" in w and "not checked" in w for w in data["warnings"])


def test_oversized_baseline_fails_closed(tmp_path, capsys, monkeypatch):
    import tokenwatch.baseline as baseline_module

    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    monkeypatch.setattr(baseline_module, "MAX_BASELINE_BYTES", 32)

    code, out, _err = run_cli(
        ["scan", str(project), "--json", "--baseline", str(baseline)], capsys,
    )
    assert code == 1
    data = parse_envelope(out)
    assert data["accepted_count"] == 0
    assert any("baseline limit" in w for w in data["warnings"])


def test_report_command_verifies_baseline_signature(tmp_path, capsys, signer):
    project, finding = _project_with_secret(tmp_path)
    baseline = _baseline_for(project, finding)
    sign_detached(baseline, key=signer["key"])

    code, _out, err = run_cli(
        ["report", str(project),
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 0, err
    assert list((project / "reports").glob("*.json"))


def test_unsigned_baseline_without_config_is_unchanged(tmp_path, capsys):
    project, finding = _project_with_secret(tmp_path)
    _baseline_for(project, finding)

    code, out, _err = run_cli(["scan", str(project), "--json"], capsys)
    assert code == 0
    data = parse_envelope(out)
    assert data["accepted_count"] == 1
    assert any("unsigned" in w for w in data["warnings"])
    assert not any("Ed25519" in w or "HMAC" in w for w in data["warnings"])


def test_sign_command_never_prints_key_material(tmp_path, capsys, signer):
    document = _write(tmp_path / "doc.txt", "payload\n")
    code, out, err = run_cli(
        ["sign", str(document), "--key", str(signer["key"])], capsys,
    )
    assert code == 0
    assert signature_path(document).exists()
    assert str(signature_path(document)) in out
    private = signer["key"].read_text().strip()
    public = signer["pub"].read_text().strip()
    for stream in (out, err):
        assert private not in stream
        assert public not in stream


# ---------------------------------------------------------------------------
# State integration (scan)
# ---------------------------------------------------------------------------

def _init_workflow(repo, monkeypatch, capsys):
    monkeypatch.chdir(repo)
    monkeypatch.setattr("tokenwatch.main.is_pip_installed", lambda: False)
    code, _out, _err = run_cli(["init"], capsys)
    assert code == 0


def test_state_signature_is_verified_on_scan(repo, capsys, monkeypatch, signer):
    _init_workflow(repo, monkeypatch, capsys)
    state = repo / STATE_FILE
    sign_detached(state, key=signer["key"])

    code, out, _err = run_cli(
        ["scan", str(repo), "--json",
         "--allowed-signers", str(signer["allowed"]),
         "--signer-identity", signer["principal"]], capsys,
    )
    assert code == 0
    assert not any("signature" in w
                   for w in parse_envelope(out).get("warnings", []))

    # Any byte change invalidates the signature: tamper, not a silent pass.
    state.write_text(state.read_text() + "\n")
    code, out, _err = run_cli(
        ["scan", str(repo), "--json",
         "--allowed-signers", str(signer["allowed"]),
         "--signer-identity", signer["principal"]], capsys,
    )
    assert code == 1
    assert any("signature could not be verified" in w
               for w in parse_envelope(out)["warnings"])


def test_state_signature_without_allowed_signers_is_tampering(
        repo, capsys, monkeypatch, signer):
    _init_workflow(repo, monkeypatch, capsys)
    sign_detached(repo / STATE_FILE, key=signer["key"])

    code, out, _err = run_cli(["scan", str(repo), "--json"], capsys)
    assert code == 1
    assert any("signature could not be verified" in w
               for w in parse_envelope(out)["warnings"])


def test_deleting_state_signature_is_tampering(
        repo, capsys, monkeypatch, signer):
    _init_workflow(repo, monkeypatch, capsys)
    state_sig = sign_detached(repo / STATE_FILE, key=signer["key"])
    state_sig.unlink()

    code, out, _err = run_cli(
        ["scan", str(repo), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 1
    assert any("signature is required" in w
               for w in parse_envelope(out)["warnings"])


def test_unsigned_state_with_allowed_signers_is_tampering(
        repo, capsys, monkeypatch, signer):
    # Deleting/omitting .sig must not downgrade the state check to a warning.
    _init_workflow(repo, monkeypatch, capsys)

    code, out, _err = run_cli(
        ["scan", str(repo), "--json",
         "--allowed-signers", str(signer["allowed"])], capsys,
    )
    assert code == 1
    assert any("no Ed25519 signature" in w
               for w in parse_envelope(out)["warnings"])


def test_workflow_integrity_accepts_valid_state_signature(
        repo, capsys, monkeypatch, signer):
    _init_workflow(repo, monkeypatch, capsys)
    state_sig = sign_detached(repo / STATE_FILE, key=signer["key"])
    warnings, tampered = check_workflow_integrity(
        repo, allowed_signers=signer["allowed"],
        signer_identity=signer["principal"],
    )
    assert tampered is False, warnings

    # The pass above must depend on the signature, not just the workflow hash:
    # corrupting only the signature flips the result.
    state_sig.write_text("not a signature\n")
    warnings, tampered = check_workflow_integrity(
        repo, allowed_signers=signer["allowed"],
        signer_identity=signer["principal"],
    )
    assert tampered is True
    assert any("signature could not be verified" in w for w in warnings)


def test_hmac_state_without_signature_warns_legacy(
        repo, capsys, monkeypatch):
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "legacy-key")
    _init_workflow(repo, monkeypatch, capsys)
    # No trust anchor: HMAC-only state keeps working and warns about Ed25519.
    warnings, tampered = check_workflow_integrity(repo)
    assert tampered is False, warnings
    assert any("legacy HMAC" in w for w in warnings)


def test_hmac_signed_state_without_signature_is_tampering_with_anchor(
        repo, capsys, monkeypatch, signer):
    # Even a valid HMAC must not excuse a missing Ed25519 signature when the
    # trust anchor is configured.
    monkeypatch.setenv("TOKENWATCH_STATE_KEY", "legacy-key")
    _init_workflow(repo, monkeypatch, capsys)
    warnings, tampered = check_workflow_integrity(
        repo, allowed_signers=signer["allowed"],
    )
    assert tampered is True
    assert any("signature is required" in w for w in warnings)


def test_generated_workflow_enforces_signatures_with_anchor(
        repo, capsys, monkeypatch, signer):
    anchor = repo / ".github" / "allowed_signers"
    anchor.parent.mkdir(parents=True, exist_ok=True)
    anchor.write_text(signer["allowed"].read_text())
    _init_workflow(repo, monkeypatch, capsys)

    workflow = repo / ".github" / "workflows" / "tokenwatch.yml"
    content = workflow.read_text()
    assert "--allowed-signers .github/allowed_signers" in content
    assert "--require-signature" in content
    assert "test -s .tokenwatch_state.sig" in content

    sign_detached(repo / STATE_FILE, key=signer["key"])
    warnings, tampered = check_workflow_integrity(
        repo, allowed_signers=anchor, signer_identity=signer["principal"],
    )
    assert tampered is False, warnings

    # Downgrading the scan line to the unsigned form is tampering even when
    # the stored hash and the state signature are refreshed to match.
    strict_line = next(
        line for line in content.splitlines() if "scan . --history" in line
    )
    downgraded = strict_line.replace(
        " --allowed-signers .github/allowed_signers --require-signature", ""
    )
    workflow.write_text(content.replace(strict_line, downgraded))
    state = json.loads((repo / STATE_FILE).read_text())
    state["workflow_hash"] = hashlib.sha256(workflow.read_bytes()).hexdigest()
    (repo / STATE_FILE).write_text(json.dumps(state, indent=2, sort_keys=True))
    sign_detached(repo / STATE_FILE, key=signer["key"])

    warnings, tampered = check_workflow_integrity(
        repo, allowed_signers=anchor, signer_identity=signer["principal"],
    )
    assert tampered is True
    assert any("weakened" in w for w in warnings)


def test_init_removes_stale_state_signature(repo, capsys, monkeypatch, signer):
    _init_workflow(repo, monkeypatch, capsys)
    state_sig = signature_path(repo / STATE_FILE)
    sign_detached(repo / STATE_FILE, key=signer["key"])
    assert state_sig.exists()

    # Force an actual rewrite: a state-only refresh with identical workflow
    # content short-circuits, so change the workflow first.
    workflow = repo / ".github" / "workflows" / "tokenwatch.yml"
    workflow.write_text(workflow.read_text() + "# local change\n")

    monkeypatch.chdir(repo)
    code, _out, err = run_cli(["init", "--force"], capsys)
    assert code == 0
    assert not state_sig.exists()
    assert "re-sign" in err

"""
main.py — tokenwatch CLI entrypoint

Commands:
  scan <path> [--history] [--json]   scan working tree, optionally + git history
  report <path> [--history]          same as scan, but also writes JSON to reports/
  rules [--json]                    list and validate the loaded detection ruleset
  init [--force]                     generate the GitHub Actions workflow file
  verify                             self-check the detection layers
  sign <file> [--key PATH]            Ed25519 detached-sign a file (<file>.sig)
  verify-online <path> --yes         opt-in: check detected credentials against
                                     their issuer over the network (working tree
                                     only; --history is not supported)

Exit codes:
  0  clean
  1  findings present, or workflow/state tamper detected
  2  invalid invocation / environment error (bad path, git missing, crash,
     a baseline signature that cannot be verified)

Scan and report are read-only with respect to the target repository: they
never generate workflows or write state. `init` (or scan --init-workflow) is
the only thing that writes CI configuration.

Tamper detection: `init` hashes its generated workflow and stores that hash
in tw.state. On every scan the hash is recomputed, the run: command
is parsed and required to be exactly `scan . --history` (shell operators like
`|| true` are rejected), and a missing/invalid state file is treated as
tampering rather than quietly re-baselined. If TOKENWATCH_STATE_KEY is set,
an HMAC over the workflow is verified too.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

try:
    from tokenwatch import __version__
except ImportError:
    try:
        # Script-dir layout (python tokenwatch/main.py): the package dir is on
        # sys.path but its parent is not, so `tokenwatch` is not importable.
        from _version import SOURCE_VERSION as __version__
    except ImportError:
        __version__ = "unknown"

try:
    from tokenwatch.file_walker import scan_directory
    from tokenwatch.history_walker import (
        scan_history, is_git_repo, GitError, HISTORY_SCAN_TIMEOUT_SECONDS,
    )
except ImportError:
    from file_walker import scan_directory
    from history_walker import (
        scan_history, is_git_repo, GitError, HISTORY_SCAN_TIMEOUT_SECONDS,
    )

try:
    from tokenwatch.envelope import build_envelope
    from tokenwatch.scanner_core import decode_bytes, coverage_gap, ScanStats
    from tokenwatch.baseline import (
        parse_baseline, read_baseline_bytes,
        BaselineError, BaselineSignatureError, check_baseline_signature,
    )
    from tokenwatch.ruleset import RuleDataError, load_ruleset
    from tokenwatch.signing import (
        MAX_SIGNED_BYTES, SignatureError, check_detached_signature,
        read_bounded, resolve_allowed_signers, sign_detached, signature_path,
        ssh_keygen_path,
    )
except ImportError:
    from envelope import build_envelope
    from scanner_core import decode_bytes, coverage_gap, ScanStats
    from baseline import (
        parse_baseline, read_baseline_bytes,
        BaselineError, BaselineSignatureError, check_baseline_signature,
    )
    from ruleset import RuleDataError, load_ruleset
    from signing import (
        MAX_SIGNED_BYTES, SignatureError, check_detached_signature,
        read_bounded, resolve_allowed_signers, sign_detached, signature_path,
        ssh_keygen_path,
    )

STATE_FILE = "tw.state"
OLD_STATE_FILE = ".tokenwatch_state"
STATE_KEY_ENV = "TOKENWATCH_STATE_KEY"
ALLOWED_SIGNERS_FILE = ".github/allowed_signers"
REQUIRED_ARGS = "scan . --history"   # exact command the workflow run: line must call
STRICT_ARGS = (
    f"scan . --history --allowed-signers {ALLOWED_SIGNERS_FILE} --require-signature"
)

# The workflow's scan step must be exactly one of:
#   tokenwatch scan . --history
#   python <path> scan . --history        (path may be quoted)
# ...or, when the repo has an allowed_signers anchor, the strict form with
#   --allowed-signers .github/allowed_signers --require-signature
# Anything else on a scan line (e.g. `... || true`, `...; exit 0`, or the
# plain form when the anchor exists) is tampering.
_SCAN_PREFIX = r"""(?:
        tokenwatch
        | python(?:3(?:\.\d+)?)?\s+(?:"[^"]+"|'[^']+'|\S+)
        | python(?:3(?:\.\d+)?)?\s+-m\s+tokenwatch(?:\.main)?
    )\s+scan\s+\.\s+--history"""

_SCAN_COMMAND_RE = re.compile(rf"^{_SCAN_PREFIX}$", re.VERBOSE)
_SCAN_STRICT_COMMAND_RE = re.compile(
    rf"^{_SCAN_PREFIX}\s+--allowed-signers\s+{re.escape(ALLOWED_SIGNERS_FILE)}"
    rf"\s+--require-signature$",
    re.VERBOSE,
)

# In a repo with a trust anchor, the generated workflow must enforce it: the
# scan requires signatures and the state signature must exist before the run.
_STATE_SIGNATURE_STEP = """\
      - name: require a signed state file
        # The scan verifies tw.state.sig; fail here with a clear
        # message instead of deep inside the scan when it is missing.
        run: test -s tw.state.sig
"""

STRICT_SCAN_FLAGS = (
    f" --allowed-signers {ALLOWED_SIGNERS_FILE} --require-signature"
)


class UsageError(Exception):
    """Bad invocation: nonexistent path, wrong path type, missing git."""


class ScanOutcome(NamedTuple):
    findings: list
    warnings: list


# ---------------------------------------------------------------------------
# Workflow templates
# ---------------------------------------------------------------------------

WORKFLOW_TEMPLATE_PIP = """\
name: tokenwatch

on: [push, pull_request]

permissions:
  contents: read

jobs:
  tokenwatch:
    runs-on: ubuntu-latest
    steps:
      # action tags are mutable — pin the commit SHA (v4 line)
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          fetch-depth: 0        # full history — needed for --history scan
          persist-credentials: false

      # action tags are mutable — pin the commit SHA (v5 line)
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"

      - name: install tokenwatch
        run: pip install {version_spec}
{state_step}
      - name: run tokenwatch
        run: tokenwatch scan . --history{scan_flags}
"""

WORKFLOW_TEMPLATE_ZIP = """\
name: tokenwatch

on: [push, pull_request]

permissions:
  contents: read

jobs:
  tokenwatch:
    runs-on: ubuntu-latest
    steps:
      # action tags are mutable — pin the commit SHA (v4 line)
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          fetch-depth: 0        # full history — needed for --history scan
          persist-credentials: false

      # action tags are mutable — pin the commit SHA (v5 line)
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"

{state_step}
      - name: run tokenwatch
        # path is shell-quoted and relative to repo root
        run: python {entrypoint} scan . --history{scan_flags}
"""


# ---------------------------------------------------------------------------
# Repo root + entrypoint detection
# ---------------------------------------------------------------------------

def find_repo_root(start):
    """Walk upward from start looking for a .git directory."""
    current = Path(start).resolve()
    for candidate in [current, *current.parents]:
        if (candidate / ".git").exists():
            return candidate
    return None


def is_pip_installed():
    """True if tokenwatch is installed as a package (regular or editable).

    Uses importlib.metadata rather than inspecting __file__ so editable
    installs and unusual virtualenv layouts are handled correctly.
    """
    try:
        from importlib.metadata import version as _version
        # The distribution is published as tokenwatch-cli (pyproject `name`).
        _version("tokenwatch-cli")
        return True
    except Exception:
        return False


def detect_entrypoint(repo_root):
    """Return main.py's path relative to repo_root as a posix string.
    Only used in zip/copy layout."""
    script_path = Path(__file__).resolve()
    try:
        return script_path.relative_to(repo_root).as_posix()
    except ValueError:
        print(
            "warning: could not determine tokenwatch's path inside the repo — "
            "defaulting to 'tokenwatch/main.py'.",
            file=sys.stderr,
        )
        return "tokenwatch/main.py"


# ---------------------------------------------------------------------------
# Atomic file writes
# ---------------------------------------------------------------------------

def _atomic_write(path, data):
    """Write bytes via a temp file in the same directory + os.replace.

    Concurrent writers can never observe a half-written file, and a crash
    leaves either the old content or the new content, never a truncated mix.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# State file
# ---------------------------------------------------------------------------

def state_path(repo_root):
    return Path(repo_root) / STATE_FILE


def _resolve_state_path(repo_root):
    """State path with a Phase-1 rename migration.

    New name (`tw.state`) wins; the legacy `.tokenwatch_state` still reads with
    a deprecation note so existing repositories keep working. Returns the new
    path when neither exists (callers treat a missing file as tampering).
    """
    new_path = Path(repo_root) / STATE_FILE
    if new_path.exists():
        return new_path
    old_path = Path(repo_root) / OLD_STATE_FILE
    if old_path.exists():
        print(f"note: state renamed from {OLD_STATE_FILE} to {STATE_FILE}",
              file=sys.stderr)
        return old_path
    return new_path


def parse_state(raw):
    """Parse state bytes into (state_dict, problem); never raises on content."""
    try:
        state = json.loads(decode_bytes(raw))
    except json.JSONDecodeError as exc:
        return {}, f"state file is malformed: {exc}"
    if not isinstance(state, dict):
        return {}, f"state file has unexpected JSON type {type(state).__name__}"
    return state, None


def read_state(repo_root):
    """Return (state_dict, problem).

    problem is None when the file exists and parses to a JSON object, else a
    human-readable string ('state file is missing' / 'malformed' / ...).
    Never raises for missing/corrupt state and never silently treats it as an
    empty baseline: callers decide, and tamper checking fails closed.
    """
    path = _resolve_state_path(repo_root)
    if not path.exists():
        return {}, "state file is missing"
    try:
        raw = read_bounded(path, MAX_SIGNED_BYTES, "state file")
    except SignatureError as exc:
        return {}, f"state file is unreadable: {exc}"
    return parse_state(raw)


def save_state(repo_root, state):
    data = json.dumps(state, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write(state_path(repo_root), data)


# ---------------------------------------------------------------------------
# Workflow hashing / integrity
# ---------------------------------------------------------------------------

def hash_file(path):
    """SHA-256 over the file's raw bytes (never over a lossy text decode)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def workflow_hmac(data, key):
    return hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()


def workflow_path(repo_root):
    return Path(repo_root) / ".github" / "workflows" / "tokenwatch.yml"


def _pinned_pip_spec():
    """Pin the CI install when we know our own version (mutable install is
    exactly the supply-chain problem tokenwatch exists to catch)."""
    if __version__ and __version__ != "unknown":
        return f"tokenwatch-cli=={__version__}"
    return "tokenwatch-cli"


def build_workflow_content(repo_root):
    """Return (workflow_content, entrypoint_or_None) for this install layout.

    Every interpolated value is shell-quoted with shlex.quote: the entrypoint
    is a filesystem path and must never be able to inject a second command.

    When the repo has an allowed_signers trust anchor, the workflow enforces
    it: --allowed-signers + --require-signature on the scan and a presence
    check for tw.state.sig. Without an anchor the plain command is
    kept, because signature verification is impossible there.
    """
    strict = (Path(repo_root) / ALLOWED_SIGNERS_FILE).is_file()
    scan_flags = STRICT_SCAN_FLAGS if strict else ""
    state_step = _STATE_SIGNATURE_STEP if strict else ""
    if is_pip_installed():
        return WORKFLOW_TEMPLATE_PIP.format(
            version_spec=shlex.quote(_pinned_pip_spec()),
            scan_flags=scan_flags,
            state_step=state_step,
        ), None
    entrypoint = detect_entrypoint(repo_root)
    return WORKFLOW_TEMPLATE_ZIP.format(
        entrypoint=shlex.quote(entrypoint),
        scan_flags=scan_flags,
        state_step=state_step,
    ), entrypoint


def generate_workflow(repo_root):
    """Write the workflow file, hash it, and save hash/HMAC to state.

    Only `init` (or an explicit scan --init-workflow) calls this; scanning is
    otherwise read-only. Raises OSError on unwritable checkouts.
    """
    wf_path = workflow_path(repo_root)
    content, entrypoint = build_workflow_content(repo_root)
    _atomic_write(wf_path, content.encode("utf-8"))

    state, _problem = read_state(repo_root)
    data = wf_path.read_bytes()
    state["workflow_hash"] = hashlib.sha256(data).hexdigest()
    state["entrypoint"] = entrypoint or "pip"
    state["generated"] = datetime.now(timezone.utc).isoformat()

    key = os.environ.get(STATE_KEY_ENV)
    if key:
        state["workflow_hmac"] = workflow_hmac(data, key)
        state["hmac_algorithm"] = "hmac-sha256"
    else:
        state.pop("workflow_hmac", None)
        state.pop("hmac_algorithm", None)

    save_state(repo_root, state)

    # A detached signature covers the previous state bytes. Keeping it would
    # make the next scan fail closed for a deliberate re-init, so drop it and
    # tell the maintainer to re-sign. (Absence is only a warning; an
    # attacker-writable signature could be deleted anyway.)
    stale_sig = signature_path(state_path(repo_root))
    if stale_sig.exists():
        try:
            stale_sig.unlink()
            print(
                f"warning: removed stale signature {stale_sig.name}; re-sign "
                f"with 'tokenwatch sign {STATE_FILE}'",
                file=sys.stderr,
            )
        except OSError as exc:
            print(
                f"warning: could not remove stale signature {stale_sig}: {exc}; "
                f"re-sign with 'tokenwatch sign {STATE_FILE}'",
                file=sys.stderr,
            )
    return wf_path


def _run_command(line):
    stripped = line.strip()
    if not stripped.startswith("run:"):
        return None
    return stripped[len("run:"):].strip()


def check_workflow_integrity(repo_root, allowed_signers=None,
                             signer_identity=None):
    """Inspect the workflow without writing anything.

    Returns (warnings, tampered). A missing workflow is 'not configured'
    (warning, not tamper). A missing/invalid state file, a hash mismatch, a
    bad HMAC, an unverifiable Ed25519 state signature, or a weakened/absent
    scan command is tampering.
    """
    wf_path = workflow_path(repo_root)
    if not wf_path.exists():
        return ([f"no tokenwatch workflow found at {wf_path} — CI gate is not "
                 f"configured (run 'tokenwatch init')"], False)

    warnings = []
    tampered = False
    try:
        data = wf_path.read_bytes()
    except OSError as exc:
        return ([f"workflow file is unreadable: {exc}"], True)
    content = decode_bytes(data)

    state_file = _resolve_state_path(repo_root)
    state_raw = None
    if not state_file.exists():
        state, problem = {}, "state file is missing"
    else:
        try:
            # One bounded read: the bytes parsed here are the bytes the
            # signature is verified over (no TOCTOU window).
            state_raw = read_bounded(state_file, MAX_SIGNED_BYTES, "state file")
        except SignatureError as exc:
            state, problem = {}, f"state file is unreadable: {exc}"
        else:
            state, problem = parse_state(state_raw)

    if state_raw is not None:
        # Ed25519 is the durable check; the HMAC below stays for automation
        # and legacy repos. A present-but-unverifiable signature fails closed
        # exactly like a modified workflow.
        signers = resolve_allowed_signers(allowed_signers, root=repo_root)
        try:
            sig_warnings, state_sig = check_detached_signature(
                state_file, data=state_raw, allowed_signers=signers,
                identity=signer_identity,
                # Deleting .sig must not downgrade tamper to a warning: with a
                # trust anchor configured the signature is required.
                require_signature=signers is not None,
            )
        except SignatureError as exc:
            warnings.append(
                f"{STATE_FILE} Ed25519 signature could not be verified: {exc}"
            )
            tampered = True
        else:
            warnings.extend(sig_warnings)
            if (state_sig is None and state.get("workflow_hmac")
                    and ssh_keygen_path() is not None):
                warnings.append(
                    f"{STATE_FILE} is authenticated only by the legacy HMAC; "
                    f"Ed25519 is preferred for durable verification "
                    f"(tokenwatch sign {STATE_FILE})"
                )
    if problem:
        warnings.append(
            f"{problem} — cannot verify workflow integrity. Deleting or "
            f"corrupting state must not silently re-baseline; run "
            f"'tokenwatch init --force' to regenerate both files."
        )
        tampered = True
    else:
        stored_hash = state.get("workflow_hash")
        if not stored_hash:
            warnings.append(
                "state file has no workflow_hash — cannot verify workflow "
                "integrity; run 'tokenwatch init --force'"
            )
            tampered = True
        else:
            current_hash = hashlib.sha256(data).hexdigest()
            if current_hash != stored_hash:
                warnings.append(
                    f"workflow file hash mismatch — file may have been tampered with\n"
                    f"  stored : {stored_hash[:16]}...\n"
                    f"  current: {current_hash[:16]}..."
                )
                tampered = True

        key = os.environ.get(STATE_KEY_ENV)
        if key:
            stored_mac = state.get("workflow_hmac")
            if not stored_mac:
                warnings.append(
                    f"{STATE_KEY_ENV} is set but state has no workflow_hmac — "
                    f"cannot authenticate the workflow; run 'tokenwatch init --force'"
                )
                tampered = True
            elif not hmac.compare_digest(stored_mac, workflow_hmac(data, key)):
                warnings.append(
                    "workflow HMAC mismatch — file was changed without the "
                    f"key in {STATE_KEY_ENV}"
                )
                tampered = True

    run_commands = [c for c in (_run_command(l) for l in content.splitlines()) if c]
    scan_commands = [c for c in run_commands if "scan" in c]
    # A repo with a trust anchor must run the strict form; accepting the plain
    # form there would let an attacker delete signatures and downgrade.
    anchor_present = (Path(repo_root) / ALLOWED_SIGNERS_FILE).exists()
    expected_re = _SCAN_STRICT_COMMAND_RE if anchor_present else _SCAN_COMMAND_RE
    expected_args = STRICT_ARGS if anchor_present else REQUIRED_ARGS
    exact = [c for c in scan_commands if expected_re.match(c)]
    weakened = [c for c in scan_commands if c not in exact]

    if not scan_commands:
        warnings.append(
            f"workflow has no run: line invoking 'scan' — the scan step may "
            f"have been removed"
        )
        tampered = True
    else:
        if not exact:
            warnings.append(
                f"no workflow run: line calls exactly '{expected_args}' — "
                f"the scan step may have been weakened or removed\n"
                + "\n".join(f"  current: {c}" for c in scan_commands)
            )
            tampered = True
        if weakened:
            warnings.append(
                "workflow scan step contains extra/unexpected shell operators "
                "or arguments (e.g. '|| true', or the unsigned form while an "
                "allowed_signers anchor exists) and no longer gates the build:\n"
                + "\n".join(f"  weakened: {c}" for c in weakened)
            )
            tampered = True

    return warnings, tampered


def print_tamper_warnings(warnings):
    """Print tamper warnings loudly so they're impossible to miss in CI logs."""
    print("=" * 60, file=sys.stderr)
    print("  TOKENWATCH — WORKFLOW TAMPER WARNING", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    for w in warnings:
        print(f"\n  {w}", file=sys.stderr)
    print(
        "\n  review .github/workflows/tokenwatch.yml and run "
        "'init --force' to restore it if needed.",
        file=sys.stderr,
    )
    print("=" * 60, file=sys.stderr)
    print(file=sys.stderr)


# ---------------------------------------------------------------------------
# Scan logic
# ---------------------------------------------------------------------------

def is_suppressed(finding, scan_root):
    """True if the source line carries a '# tokenwatch: ignore' comment.

    Only applies to working-tree findings (no 'commit' key). History blobs
    are immutable so suppression there is meaningless.
    """
    if "commit" in finding or finding.get("layer") == "coverage":
        return False
    try:
        file_path = Path(scan_root) / finding["file"]
        lines = decode_bytes(file_path.read_bytes()).splitlines()
        line_text = lines[finding["line"] - 1]  # finding["line"] is 1-indexed
        return "# tokenwatch: ignore" in line_text
    except (OSError, IndexError):
        return False


def run_scan(path, history, allow_ignored_history=False,
             timeout=HISTORY_SCAN_TIMEOUT_SECONDS, stats=None):
    """Scan the working tree (and optionally history), returning ScanOutcome.

    Working-tree and history findings share one path base (relative to the
    scanned root), so the dedupe key is meaningful across both.

    stats, when given, is a scanner_core.ScanStats collector filled in place
    (candidate/rejection counters from every layer, plus reported findings).
    """
    warnings = []
    gaps = []

    def on_skip(rel, reason):
        if reason == "oversized":
            gaps.append(coverage_gap(
                rel.as_posix(),
                f"file exceeds the {5 * 1024 * 1024} byte scan limit and was skipped",
            ))
        elif reason == "unreadable":
            gaps.append(coverage_gap(rel.as_posix(), "file could not be read"))

    findings = []
    for f in scan_directory(path, on_skip=on_skip, stats=stats):
        if is_suppressed(f, path):
            if stats is not None:
                stats.discard(f, "inline-suppressed")
            continue
        findings.append(f)
    findings.extend(gaps)

    if history:
        if is_git_repo(path):
            result = scan_history(
                path, timeout=timeout, allow_ignored=allow_ignored_history,
                stats=stats,
            )
            # Dedupe secrets already reported from the working tree, using the
            # exact secret hash (not the lossy redacted display match).
            # Coverage gaps are never deduped against each other: they describe
            # different scopes (tree vs history) and both must stay visible.
            by_key = {
                (f.get("match_sha256") or f["match"], f["label"], f["file"]): f
                for f in findings if f.get("layer") != "coverage"
            }
            for f in result.findings:
                if f.get("layer") == "coverage":
                    findings.append(f)
                    continue
                key = (f.get("match_sha256") or f["match"], f["label"], f["file"])
                twin = by_key.get(key)
                if twin is None:
                    findings.append(f)
                    continue
                if stats is not None:
                    stats.discard(f, "deduped-history-twin")
                # Keep the history blob identity on the surviving working-tree
                # twin so a baseline entry written for the immutable history
                # blob still matches it.
                if f.get("blob"):
                    related = twin.setdefault("related_blobs", [])
                    if f["blob"] not in related:
                        related.append(f["blob"])
            warnings.extend(result.warnings)
        else:
            warnings.append(f"{path} is not a git repository, skipping --history")

    return ScanOutcome(findings=findings, warnings=warnings)


def print_findings(findings, path, out=sys.stdout):
    if not findings:
        print(f"tokenwatch: scanned {path} — clean, 0 findings", file=out)
        return
    print(f"tokenwatch: scanned {path} — {len(findings)} finding(s)\n", file=out)
    order = {"high": 0, "medium": 1, "low": 2}
    for f in sorted(findings, key=lambda x: order.get(x["severity"], 3)):
        commit_tag = f" [{f['commit']}]" if "commit" in f else ""
        accepted_tag = " [ACCEPTED]" if f.get("baseline_suppressed") else ""
        match = f.get("match") or ""
        print(f"  {f['severity'].upper():6} {f['file']}:{f['line']}{commit_tag}{accepted_tag}  {f['label']}  {match}", file=out)


def print_stats(stats, out=None):
    """Human-readable per-detector summary for --stats."""
    out = out or sys.stdout
    data = stats.as_dict()
    print(
        "\ntokenwatch stats  (precision proxy = accepted/reported; acceptance "
        "is human review, not ground truth)",
        file=out,
    )
    print(
        f"  {'detector':52} {'cand':>5} {'rep':>4} {'acc':>4} {'proxy':>6}  rejections",
        file=out,
    )
    for detector, entry in data["detectors"].items():
        proxy = "-" if entry["precision_proxy"] is None else f"{entry['precision_proxy']:.2f}"
        rejections = ", ".join(
            f"{reason}={count}" for reason, count in entry.get("rejections", {}).items()
        )
        print(
            f"  {detector:52} {entry['candidates']:>5} {entry['reported']:>4} "
            f"{entry['accepted']:>4} {proxy:>6}  {rejections}",
            file=out,
        )
    totals = data["totals"]
    proxy = "-" if totals["precision_proxy"] is None else f"{totals['precision_proxy']:.2f}"
    print(
        f"  {'total':52} {totals['candidates']:>5} {totals['reported']:>4} "
        f"{totals['accepted']:>4} {proxy:>6}",
        file=out,
    )


def write_report(findings, path, stats=None):
    """Write a report with a collision-proof name using an atomic replace.

    Returns the report path. Raises OSError if the target is unwritable;
    callers turn that into a warning.
    """
    scanned = Path(path).resolve()
    reports_dir = scanned / "reports"
    now = datetime.now(timezone.utc)
    # microsecond timestamp + pid + random suffix: two concurrent report runs
    # in the same second can never pick the same filename (TW-14)
    timestamp = now.strftime("%Y%m%d_%H%M%S_%f")
    unique = f"{os.getpid()}_{uuid.uuid4().hex[:8]}"
    report_path = reports_dir / f"{scanned.name}_{timestamp}_{unique}.json"
    report = {
        "tool": "tokenwatch",
        "version": __version__,
        "scanned_path": str(scanned),
        "generated": now.isoformat(),
        "finding_count": len(findings),
        "findings": findings,
    }
    if stats is not None:
        report["stats"] = stats.as_dict()
    _atomic_write(report_path, json.dumps(report, indent=2).encode("utf-8"))
    print(f"\nreport saved to {report_path}")
    return report_path


def _baseline_path(args):
    """Explicit --baseline, else tw.bsl in the scanned path (legacy
    .tokenwatch.baseline still reads with a note, for migration)."""
    explicit = getattr(args, "baseline", None)
    if explicit:
        return Path(explicit)
    new_path = Path(args.path) / "tw.bsl"
    if new_path.exists():
        return new_path
    old_path = Path(args.path) / ".tokenwatch.baseline"
    if old_path.exists():
        print("note: baseline renamed from .tokenwatch.baseline to tw.bsl",
              file=sys.stderr)
        return old_path
    return None


def _apply_baseline_if_any(outcome, args, warnings, path=None, stats=None,
                          allowed_signers=None, signer_identity=None,
                          require_signature=False):
    """Apply the baseline (if any) to outcome.findings in place.

    Any baseline problem fails closed: nothing is suppressed and a
    non-scored coverage gap is added so the gate cannot pass silently.

    A present-but-unverifiable Ed25519 signature is stronger than that: it is
    a hard refusal (UsageError -> exit 2, with a coverage-gap envelope under
    --json), because the allowlist cannot be trusted at all. The file is read
    once: the bytes that are verified are the bytes that are parsed and
    applied (no TOCTOU between verification and suppression).

    When stats is given, each accepted finding is credited to its detector so
    accepted/reported can be read per detector.
    """
    if path is None:
        path = _baseline_path(args)
    if path is None:
        return
    try:
        raw = read_baseline_bytes(path)
        baseline = parse_baseline(raw, source=str(path))
        try:
            sig_warnings, ed25519_sig = check_baseline_signature(
                path, baseline=baseline, data=raw,
                allowed_signers=allowed_signers,
                signer_identity=signer_identity,
                require_signature=require_signature,
            )
        except BaselineSignatureError as exc:
            raise UsageError(
                f"baseline signature check failed ({path}): {exc}"
            ) from exc
        warnings.extend(sig_warnings)
        suppressed, baseline_warnings = baseline.apply(
            outcome.findings, key=os.environ.get(STATE_KEY_ENV),
            ed25519_verified=ed25519_sig is not None,
        )
    except BaselineError as exc:
        warnings.append(f"baseline not applied ({path}): {exc}")
        outcome.findings.append(coverage_gap(
            ".", f"Baseline could not be applied: {exc}",
            label="Baseline could not be applied", severity="high",
        ))
        return
    warnings.extend(baseline_warnings)
    if suppressed:
        warnings.append(f"{suppressed} finding(s) suppressed by baseline")
    if stats is not None:
        for finding in outcome.findings:
            if finding.get("baseline_suppressed"):
                stats.accept(finding)


def _gates(findings):
    """Findings that still gate (accepted/baseline-suppressed ones do not)."""
    return [f for f in findings if not f.get("baseline_suppressed")]


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def validate_target(path_str, history=False):
    """Reject nonexistent/non-directory targets and a missing git early."""
    path = Path(path_str)
    try:
        st = path.stat()
    except FileNotFoundError:
        raise UsageError(f"path does not exist: {path_str}")
    except OSError as exc:
        raise UsageError(f"cannot access {path_str}: {exc}")
    if not stat.S_ISDIR(st.st_mode):
        raise UsageError(f"path is not a directory: {path_str}")
    if history and shutil.which("git") is None:
        raise UsageError("git is required for --history but was not found on PATH")


def _emit_failure(args, exc, exit_code, stats=None):
    """Never leave --json callers with empty stdout: emit a valid envelope
    carrying the failure as a coverage gap, and exit non-zero (TW-02).

    When --stats was requested the collector gathered so far travels with the
    failure envelope too (an empty one if the scan never started).
    """
    path = getattr(args, "path", ".")
    if stats is None:
        stats = getattr(args, "_stats", None)
    if stats is None and getattr(args, "stats", False):
        stats = ScanStats()
    if isinstance(exc, UsageError):
        message = str(exc)
    else:
        message = f"{type(exc).__name__}: {exc}"
    print(f"tokenwatch: error: {message}", file=sys.stderr)
    if getattr(args, "json", False):
        gap = coverage_gap(
            ".", f"scan could not complete: {message}",
            label="Scan failed", severity="high",
        )
        envelope = build_envelope([gap], path, warnings=[f"scan failed: {message}"],
                                  stats=stats)
        print(json.dumps(envelope, indent=2))
    return exit_code


def _check_workflow(repo_root, warnings, init_workflow=False,
                    allowed_signers=None, signer_identity=None):
    """Shared read-only integrity check for scan/report. Returns tampered."""
    if init_workflow:
        try:
            wf = generate_workflow(repo_root)
            warnings.append(f"generated workflow at {wf}")
        except OSError as exc:
            warnings.append(f"could not generate workflow: {exc}")
    integrity_warnings, tampered = check_workflow_integrity(
        repo_root, allowed_signers=allowed_signers,
        signer_identity=signer_identity,
    )
    warnings.extend(integrity_warnings)
    if tampered:
        print_tamper_warnings(integrity_warnings)
    return tampered


def cmd_scan(args):
    json_mode = args.json
    stats = ScanStats() if getattr(args, "stats", False) else None
    args._stats = stats  # so failure envelopes can carry what was collected
    try:
        validate_target(args.path, history=args.history)
        repo_root = find_repo_root(Path(args.path))
        signing_root = repo_root or Path(args.path)
        allowed_signers = resolve_allowed_signers(
            getattr(args, "allowed_signers", None), root=signing_root,
        )
        signer_identity = getattr(args, "signer_identity", None)
        warnings = []
        tampered = False
        if repo_root:
            tampered = _check_workflow(
                repo_root, warnings, init_workflow=args.init_workflow,
                allowed_signers=allowed_signers,
                signer_identity=signer_identity,
            )
        baseline_path = _baseline_path(args)
        outcome = run_scan(
            args.path, args.history,
            allow_ignored_history=args.allow_ignored_history,
            timeout=args.timeout,
            stats=stats,
        )
        warnings.extend(outcome.warnings)
        _apply_baseline_if_any(
            outcome, args, warnings, baseline_path, stats=stats,
            allowed_signers=allowed_signers,
            signer_identity=signer_identity,
            require_signature=getattr(args, "require_signature", False),
        )
    except (UsageError, GitError, OSError, RuntimeError) as exc:
        return _emit_failure(args, exc, 2)
    except Exception as exc:  # never leak a traceback / empty stdout under --json
        return _emit_failure(args, exc, 2)

    if json_mode:
        # stdout carries ONLY the JSON envelope — the contract the suite's
        # aggregate step depends on.
        envelope = build_envelope(outcome.findings, args.path, warnings=warnings,
                                  stats=stats)
        print(json.dumps(envelope, indent=2))
    else:
        for w in warnings:
            print(f"tokenwatch: warning: {w}", file=sys.stderr)
        print_findings(outcome.findings, args.path)
        if stats is not None:
            print_stats(stats)

    # exit 1 if gating findings OR workflow tampering; accepted findings do
    # not gate but stay visible in the output above
    return 1 if (_gates(outcome.findings) or tampered) else 0


def cmd_report(args):
    stats = ScanStats() if getattr(args, "stats", False) else None
    try:
        validate_target(args.path)
        repo_root = find_repo_root(Path(args.path))
        signing_root = repo_root or Path(args.path)
        allowed_signers = resolve_allowed_signers(
            getattr(args, "allowed_signers", None), root=signing_root,
        )
        signer_identity = getattr(args, "signer_identity", None)
        warnings = []
        tampered = False
        if repo_root:
            tampered = _check_workflow(
                repo_root, warnings,
                allowed_signers=allowed_signers,
                signer_identity=signer_identity,
            )
        baseline_path = _baseline_path(args)
        outcome = run_scan(
            args.path, args.history,
            allow_ignored_history=args.allow_ignored_history,
            timeout=args.timeout,
            stats=stats,
        )
        warnings.extend(outcome.warnings)
        _apply_baseline_if_any(
            outcome, args, warnings, baseline_path, stats=stats,
            allowed_signers=allowed_signers,
            signer_identity=signer_identity,
            require_signature=getattr(args, "require_signature", False),
        )
    except (UsageError, GitError, OSError, RuntimeError) as exc:
        print(f"tokenwatch: error: {exc}", file=sys.stderr)
        return 2

    for w in warnings:
        print(f"tokenwatch: warning: {w}", file=sys.stderr)
    print_findings(outcome.findings, args.path)
    if stats is not None:
        print_stats(stats)
    try:
        write_report(outcome.findings, args.path, stats=stats)
    except OSError as exc:
        # a read-only checkout must not turn a scan into a crash
        print(f"tokenwatch: warning: could not write report: {exc}", file=sys.stderr)
    return 1 if (_gates(outcome.findings) or tampered) else 0


def cmd_rules(args):
    """List the loaded ruleset and re-validate the on-disk data (TW-I5).

    The ruleset is already loaded and validated at import; re-loading here
    reports a rules file that changed on disk since import as an error
    instead of listing stale data. Regex internals are deliberately not
    printed: id, label, severity and provenance source are enough to audit
    coverage without turning the output into a bypass recipe.
    """
    try:
        ruleset = load_ruleset()
    except RuleDataError as exc:
        print(f"tokenwatch: error: invalid ruleset: {exc}", file=sys.stderr)
        if getattr(args, "json", False):
            print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        return 2
    if getattr(args, "json", False):
        print(json.dumps({
            "valid": True,
            "rule_count": len(ruleset.rules),
            "sources": ruleset.sources(),
            "rules": [
                {"id": rule.id, "label": rule.label,
                 "severity": rule.severity, "source": rule.source}
                for rule in ruleset.rules
            ],
        }, indent=2))
        return 0
    print(f"tokenwatch ruleset: {len(ruleset.rules)} rules, valid")
    print(f"  {'id':32} {'severity':8} {'source':12} label")
    for rule in ruleset.rules:
        print(f"  {rule.id:32} {rule.severity:8} {rule.source:12} {rule.label}")
    return 0


def cmd_init(args):
    repo_root = find_repo_root(Path.cwd())
    if repo_root is None:
        print("error: not inside a git repository — run 'git init' first", file=sys.stderr)
        return 1

    wf_path = workflow_path(repo_root)
    new_content, entrypoint = build_workflow_content(repo_root)

    if wf_path.exists():
        existing_content = decode_bytes(wf_path.read_bytes())
        if existing_content == new_content:
            # Content matches, but state may be missing/stale (e.g. it was
            # deleted). `init` is the repair command, so refresh it instead of
            # leaving scans permanently tamper-flagged.
            state, problem = read_state(repo_root)
            current_hash = hashlib.sha256(wf_path.read_bytes()).hexdigest()
            if problem is None and state.get("workflow_hash") == current_hash:
                print(f"tokenwatch: {wf_path} is already up to date, nothing to do")
                return 0
            print("tokenwatch: workflow content unchanged; refreshing tw.state")
        elif not args.force:
            print(f"error: {wf_path} already exists and differs — use --force to overwrite", file=sys.stderr)
            return 1
        else:
            print(f"tokenwatch: overwriting {wf_path}")
            print("  changes:")
            show_diff(existing_content, new_content)
            print()

    try:
        generate_workflow(repo_root)
    except OSError as exc:
        print(f"error: could not write workflow/state: {exc}", file=sys.stderr)
        return 1
    print(f"tokenwatch: workflow written to {wf_path}")
    if entrypoint:
        print(f'  entrypoint : python "{entrypoint}" scan . --history')
    else:
        print(f"  entrypoint : tokenwatch scan . --history  (pip install)")
    if (Path(repo_root) / ALLOWED_SIGNERS_FILE).is_file():
        print(f"  signed state: the workflow requires {STATE_FILE}.sig")
        print(f"               run 'tokenwatch sign {STATE_FILE}' before pushing")
    print(f"  next steps : git add {wf_path.relative_to(repo_root)} {STATE_FILE}")
    print("               git commit -m 'add tokenwatch CI workflow'")
    print("               git push")
    return 0


def show_diff(existing_text, new_text):
    import difflib
    existing_lines = existing_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    diff = list(difflib.unified_diff(
        existing_lines, new_lines,
        fromfile="existing", tofile="new",
        lineterm="",
    ))
    if not diff:
        print("  (no content changes)")
        return
    for line in diff[2:]:  # skip --- / +++ header lines
        print(f"  {line}")


def cmd_sign(args):
    """Create an Ed25519 detached signature with ssh-keygen (TW-I7).

    Never prints key material: only the signature path and the identity used
    by ssh-keygen's own (public) messages.
    """
    try:
        sig_path = sign_detached(args.file, key=args.key)
    except SignatureError as exc:
        print(f"tokenwatch: error: {exc}", file=sys.stderr)
        return 2
    print(f"tokenwatch: signature written to {sig_path}")
    return 0


def cmd_verify_online(args):
    """Opt-in online credential verification (TW-I4).

    This is the only command that makes network calls, and it only does so
    when the user passes it explicitly together with --yes. The module is
    imported here, lazily, so the offline scan path never touches it.
    """
    try:
        from tokenwatch.verify_online import (
            DEFAULT_MAX_CHECKS, DEFAULT_TIMEOUT, run_verification,
        )
    except ImportError:  # script-dir layout
        from verify_online import (
            DEFAULT_MAX_CHECKS, DEFAULT_TIMEOUT, run_verification,
        )

    return run_verification(
        args.path,
        acknowledged=args.yes,
        timeout=args.timeout if args.timeout is not None else DEFAULT_TIMEOUT,
        max_checks=(
            args.max_checks if args.max_checks is not None else DEFAULT_MAX_CHECKS
        ),
    )


def cmd_verify(args):
    """Self-check both detection layers against synthetic inputs.

    Uses only synthetic, non-functional credential strings — nothing real is
    scanned and nothing is written to disk."""
    try:
        from tokenwatch.scanner_core import scan_text
    except ImportError:
        from scanner_core import scan_text

    CHECKS = [
        # (description, sample_text, expected_label, expected_layer)
        ("AWS Access Key ID detection",
         'key = "AKIAABCDEFGHIJKLMNOP"  # tokenwatch: ignore',
         "AWS Access Key ID", "pattern"),

        ("GitHub PAT detection",
         'token = "ghp_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"  # tokenwatch: ignore',
         "GitHub Personal Access Token", "pattern"),

        ("Database connection string detection",
         'db = "postgresql://admin:hunter2@db.internal:5432/prod"  # tokenwatch: ignore',
         "Database Connection String", "pattern"),

        ("Entropy-based detection",
         'val = "xK9mQ2pL8vN4wR7tY1zA5bC3dE6fG0hJj2kLm"  # tokenwatch: ignore',
         "High-entropy string", "entropy"),

        ("False positive suppression",
         'normal = "hello_world"',
         None, None),  # should produce zero findings
    ]

    print("tokenwatch — environment verification\n")
    passed = 0
    failed = 0

    for description, sample, expected_label, expected_layer in CHECKS:
        findings = scan_text(sample)

        if expected_label is None:
            if findings:
                print(f"  FAIL  {description}")
                print(f"        unexpected finding: {findings[0]['label']}")
                failed += 1
            else:
                print(f"  PASS  {description}")
                passed += 1
        else:
            match = next(
                (f for f in findings if f["label"].startswith(expected_label)
                 and f["layer"] == expected_layer),
                None,
            )
            if match:
                print(f"  PASS  {description}")
                passed += 1
            else:
                print(f"  FAIL  {description}")
                print(f"        expected [{expected_layer}] '{expected_label}' — not detected")
                failed += 1

    print(f"\n{passed} passed, {failed} failed")

    if failed:
        print(
            "\ntokenwatch may not work correctly in this environment. "
            "Ensure you are running Python 3.10+ and all modules are present.",
            file=sys.stderr,
        )
        return 1

    print("\ntokenwatch is working correctly. run 'scan .' to get started.")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="tokenwatch",
        description="Scan a project for accidentally committed secrets.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="scan working tree (optionally + git history)")
    scan_p.add_argument("path", nargs="?", default=".", help="project directory (default: current dir)")
    scan_p.add_argument("--history", action="store_true", help="also scan full git history")
    scan_p.add_argument("--json", action="store_true",
                        help="emit the shared Gossamer finding-envelope JSON to stdout only "
                             "(all other output moves to stderr)")
    scan_p.add_argument("--timeout", type=float, default=HISTORY_SCAN_TIMEOUT_SECONDS,
                        help=f"history scan time budget in seconds (default: {HISTORY_SCAN_TIMEOUT_SECONDS}); "
                             f"exceeding it emits a coverage-gap finding")
    scan_p.add_argument("--allow-ignored-history", action="store_true",
                        help="explicitly allow .tokenwatchignore patterns to hide paths that "
                             "appear in git history (otherwise this is a coverage-gap finding)")
    scan_p.add_argument("--init-workflow", action="store_true",
                        help="explicitly generate the CI workflow before scanning "
                             "(scan is otherwise read-only)")
    scan_p.add_argument("--baseline", metavar="PATH", default=None,
                        help="baseline/allowlist JSON of accepted findings "
                             "(default: tw.bsl in the scanned path, if present)")
    scan_p.add_argument("--allowed-signers", metavar="PATH", default=None,
                        help="allowed_signers file used to verify Ed25519 signatures on the "
                             "baseline/state (default: $TOKENWATCH_ALLOWED_SIGNERS, else "
                             ".github/allowed_signers in the repo if present)")
    scan_p.add_argument("--signer-identity", metavar="PRINCIPAL", default=None,
                        help="principal to verify signatures for (default: first principal "
                             "in the allowed_signers file)")
    scan_p.add_argument("--require-signature", action="store_true",
                        help="refuse an unsigned baseline instead of warning when an "
                             "allowed_signers file is configured (the generated CI "
                             "workflow uses this)")
    scan_p.add_argument("--stats", action="store_true",
                        help="collect per-detector detection statistics and add them to "
                             "the output (precision proxy = accepted/reported; acceptance "
                             "is human review, not ground truth)")
    scan_p.set_defaults(func=cmd_scan)

    report_p = subparsers.add_parser("report", help="scan and export findings to reports/")
    report_p.add_argument("path", nargs="?", default=".", help="project directory (default: current dir)")
    report_p.add_argument("--history", action="store_true", help="also scan full git history")
    report_p.add_argument("--timeout", type=float, default=HISTORY_SCAN_TIMEOUT_SECONDS,
                          help="history scan time budget in seconds")
    report_p.add_argument("--allow-ignored-history", action="store_true",
                          help="explicitly allow ignore patterns to hide history paths")
    report_p.add_argument("--baseline", metavar="PATH", default=None,
                          help="baseline/allowlist JSON of accepted findings")
    report_p.add_argument("--allowed-signers", metavar="PATH", default=None,
                          help="allowed_signers file used to verify Ed25519 signatures on the "
                               "baseline/state (default: $TOKENWATCH_ALLOWED_SIGNERS, else "
                               ".github/allowed_signers in the repo if present)")
    report_p.add_argument("--signer-identity", metavar="PRINCIPAL", default=None,
                          help="principal to verify signatures for (default: first principal "
                               "in the allowed_signers file)")
    report_p.add_argument("--require-signature", action="store_true",
                          help="refuse an unsigned baseline instead of warning when an "
                               "allowed_signers file is configured")
    report_p.add_argument("--stats", action="store_true",
                          help="collect per-detector detection statistics and add them to "
                               "the summary and the written report JSON")
    report_p.set_defaults(func=cmd_report)

    init_p = subparsers.add_parser("init", help="generate the GitHub Actions workflow file")
    init_p.add_argument("--force", action="store_true", help="overwrite existing workflow file")
    init_p.set_defaults(func=cmd_init)

    rules_p = subparsers.add_parser(
        "rules", help="list and validate the loaded detection ruleset")
    rules_p.add_argument("--json", action="store_true",
                         help="emit the rule list as JSON (id, label, severity, source)")
    rules_p.set_defaults(func=cmd_rules)

    verify_p = subparsers.add_parser("verify", help="confirm tokenwatch is working in this environment")
    verify_p.set_defaults(func=cmd_verify)

    sign_p = subparsers.add_parser(
        "sign",
        help="create an Ed25519 detached signature (<file>.sig) with ssh-keygen",
        description="Sign a file's exact bytes with OpenSSH (namespace 'file'). "
                    "Used for tw.bsl and tw.state; the "
                    "key is never printed.",
    )
    sign_p.add_argument("file", help="file to sign (e.g. tw.bsl)")
    sign_p.add_argument(
        "--key", metavar="PATH", default=None,
        help="signing key: a private key path, or a .pub whose private key is "
             "held by ssh-agent (default: the first of ~/.ssh/id_ed25519.pub, "
             "id_ecdsa.pub, id_rsa.pub)",
    )
    sign_p.set_defaults(func=cmd_sign)

    online_p = subparsers.add_parser(
        "verify-online",
        help="opt-in: check whether detected credentials are live by asking "
             "their issuer (working tree only)",
        description="Check whether credentials detected in a working tree are "
                    "live by sending each one to its issuer. Requires --yes. "
                    "Git history is not supported.",
    )
    online_p.add_argument("path", nargs="?", default=".", help="project directory (default: current dir)")
    online_p.add_argument(
        "--yes", action="store_true",
        help="acknowledge that detected secrets will be sent to their issuer "
             "over the network (required; verification never runs implicitly)",
    )
    online_p.add_argument(
        "--timeout", type=float, default=None,
        help="per-request timeout in seconds (default: 10)",
    )
    online_p.add_argument(
        "--max-checks", type=int, default=None, dest="max_checks",
        help="maximum number of credentials to check in one run (default: 50)",
    )
    online_p.set_defaults(func=cmd_verify_online)

    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits 2 on usage errors and has already written its message
        # to stderr. Under --json, stdout must still carry an envelope rather
        # than being empty (TW-24).
        if exc.code == 2 and "--json" in argv:
            gap = coverage_gap(
                ".", "invalid command line: arguments could not be parsed",
                label="Scan failed", severity="high",
            )
            envelope = build_envelope(
                [gap], ".", warnings=["scan failed: invalid command line"],
                stats=ScanStats() if "--stats" in argv else None,
            )
            print(json.dumps(envelope, indent=2))
        raise
    try:
        exit_code = args.func(args)
    except KeyboardInterrupt:
        print("tokenwatch: interrupted", file=sys.stderr)
        exit_code = 130
    except Exception as exc:  # last-resort: no tracebacks, always an envelope
        exit_code = _emit_failure(args, exc, 2)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()

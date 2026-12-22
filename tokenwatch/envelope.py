"""
envelope.py — converts tokenwatch's internal finding dicts into the shared
Gossamer finding-envelope schema (schema/finding-envelope.schema.json).

Internal finding shape (from scanner_core.py / history_walker.py):
    {"label": str, "severity": "high"|"medium"|"low", "file": str,
     "line": int, "match": str,
     "layer": "pattern"|"entropy"|"assignment"|"composite"|"coverage",
     "commit": str (optional, history findings only),
     "category": str (optional), "non_scored": bool (optional),
     "description": str (optional)}

Envelope finding shape (required by schema):
    {"id": str, "severity": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"INFO",
     "category": str, "title": str, "location": str}
"""

from datetime import datetime, timezone
from pathlib import Path

try:
    from tokenwatch import __version__
except ImportError:
    try:
        # Script-dir layout, same fallback as main.py.
        from _version import SOURCE_VERSION as __version__
    except ImportError:
        __version__ = "unknown"

SCHEMA_VERSION = "1.0"
CATEGORY = "secret-exposure"  # only category tokenwatch owns, per categories.json

# severity is lowercase internally ("high"/"medium"/"low"); tokenwatch never
# emits CRITICAL or INFO today, so those two are mapped defensively only.
SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

# label prefix -> id subtype code. Subtype codes must match [A-Z0-9]+ because
# the schema's id pattern is ^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$.
LABEL_SUBTYPES = [
    ("AWS Access Key ID", "AWS"),
    ("AWS Access Key Pair", "AWS"),
    ("AWS Secret Access Key", "AWS"),
    ("GitHub Personal Access Token", "GITHUB"),
    ("GitHub Fine-grained Personal Access Token", "GITHUB"),
    ("GitHub Server-to-Server Token", "GITHUB"),
    ("GitHub OAuth", "GITHUB"),
    ("GitHub Token Pair", "GITHUB"),
    ("Stripe Live Secret Key", "STRIPE"),
    ("Generic Bearer Token", "BEARER"),
    ("JWT Structure", "JWT"),
    ("PEM Private Key Header", "PRIVATEKEY"),
    ("Database Connection String", "DBCONN"),
    ("Slack Token", "SLACK"),
    ("Generic API Key Assignment", "GENERICKEY"),
    ("Generic Secret Assignment", "GENERICSECRET"),
    ("GitLab Runner Registration Token", "GITLAB"),
    ("High-entropy string", "ENTROPY"),
    ("Shallow clone", "SHALLOW"),
    ("History scan timed out", "TIMEOUT"),
    ("History could not be listed", "HISTORYGAP"),
    ("History hidden by ignore patterns", "IGNOREHIDDEN"),
    ("Commit could not be scanned", "COMMITGAP"),
    ("Scan coverage gap", "COVERAGE"),
    ("Scan failed", "ERROR"),
    ("Baseline could not be applied", "BASELINE"),
]


def label_to_subtype(label):
    for prefix, subtype in LABEL_SUBTYPES:
        if label.startswith(prefix):
            return subtype
    return "GENERIC"  # unrecognized label — still schema-valid, just unspecific


def _location(f):
    """<path>:<line> for working-tree findings, <commit>:<path>:<line> for
    history findings. Opaque per the schema — never parsed by consumers."""
    if "commit" in f:
        return f"{f['commit']}:{f['file']}:{f['line']}"
    return f"{f['file']}:{f['line']}"


def to_envelope_finding(f, subtype_counters):
    subtype = label_to_subtype(f["label"])
    subtype_counters[subtype] = subtype_counters.get(subtype, 0) + 1
    finding_id = f"TW-{subtype}-{subtype_counters[subtype]:03d}"

    severity = SEVERITY_MAP.get(f.get("severity", "").lower(), "MEDIUM")
    category = f.get("category", CATEGORY)  # findings may override the
                                           # default (e.g. scan-coverage-gap)
    accepted = bool(f.get("baseline_suppressed"))
    original_severity = severity
    if accepted:
        # Keep the finding visible but out of the gate: the suite's aggregate
        # recomputes counts from merged findings, and INFO is the only
        # schema-valid severity that does not block the default HIGH gate.
        # The true severity stays in original_severity.
        severity = "INFO"

    evidence_bits = []
    if f.get("layer") and f["layer"] != "coverage":
        evidence_bits.append(f"{f['layer']} match")
    if "commit" in f:
        evidence_bits.append(f"found in commit {f['commit']}")
    evidence = "; ".join(evidence_bits) or None

    description = f.get("description") or (
        f"{f['label']} detected via {f.get('layer', 'pattern')} matching."
    )

    envelope_finding = {
        "id": finding_id,
        "severity": severity,
        "category": category,
        "title": f["label"],
        "description": description,
        "location": _location(f),
        # --- native fields (schema permits additionalProperties) so dashboards
        #     can render layer/file/line/commit/type without re-parsing ---
        "layer": f.get("layer"),
        "secret_type": subtype,
        "file": f.get("file"),
        "line": f.get("line"),
    }
    # The documented way to build a baseline entry is to take a finding from
    # --json output. Emit the same identity values apply-time matching uses
    # (including the full-secret hash and blob identities) so that round-trip
    # is exact for every finding type, not just PEM (TW-29).
    try:
        from tokenwatch.baseline import finding_fingerprint, finding_fingerprints
    except ImportError:  # script-dir layout
        from baseline import finding_fingerprint, finding_fingerprints
    envelope_finding["fingerprint"] = finding_fingerprint(f)
    envelope_finding["fingerprints"] = sorted(finding_fingerprints(f))
    if "commit" in f:
        envelope_finding["commit"] = f["commit"]
    if evidence:
        envelope_finding["evidence"] = evidence
    if accepted:
        envelope_finding["accepted"] = True
        envelope_finding["baseline_suppressed"] = True
        envelope_finding["original_severity"] = original_severity
        envelope_finding["baseline_reason"] = f.get("baseline_reason")
        envelope_finding["baseline_expires"] = f.get("baseline_expires")
        envelope_finding["baseline_fingerprint"] = f.get("baseline_fingerprint")
    if f.get("non_scored"):
        # DECISIONS.md: non-scored means meaningful evaluation did not happen
        # for this finding's scope; the suite gate fails closed on it.
        envelope_finding["non_scored"] = True
    return envelope_finding


def build_envelope(findings, repo, baseline_commit=None, warnings=None, stats=None):
    """Convert internal finding dicts into a finding-envelope.schema.json-
    conformant report dict.

    stats, when given (a scanner_core.ScanStats, or an already-built dict),
    is attached as an extra top-level `stats` object. The schema allows
    additional top-level properties, and omitting the argument leaves the
    envelope exactly as before.
    """
    subtype_counters = {}
    # stable order: severity rank, then file, then line — keeps id numbering
    # deterministic across runs on unchanged input, which matters for diffing.
    rank = {"high": 0, "medium": 1, "low": 2, "critical": -1, "info": 3}
    ordered = sorted(
        findings,
        key=lambda f: (rank.get(f.get("severity", "").lower(), 4), f.get("file", ""), f.get("line", 0)),
    )

    envelope_findings = [to_envelope_finding(f, subtype_counters) for f in ordered]

    # Accepted (baseline-suppressed) findings stay in `findings` for visibility
    # but are excluded from the summary the gate reads.
    gating = [ef for ef in envelope_findings if not ef.get("baseline_suppressed")]
    summary = {"total": len(gating), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for ef in gating:
        summary[ef["severity"]] += 1
    summary["non_scored_count"] = sum(1 for ef in gating if ef.get("non_scored"))

    envelope = {
        "schema_version": SCHEMA_VERSION,
        "tool": "tokenwatch",
        "tool_version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repo": str(Path(repo).resolve()),
        "findings": envelope_findings,
        "summary": summary,
        "accepted_count": len(envelope_findings) - len(gating),
    }
    if baseline_commit:
        envelope["baseline_commit"] = baseline_commit
    if warnings:
        envelope["warnings"] = list(warnings)
    if stats is not None:
        envelope["stats"] = stats.as_dict() if hasattr(stats, "as_dict") else stats
    return envelope

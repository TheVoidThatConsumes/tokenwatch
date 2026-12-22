"""
baseline.py — fingerprint-based allowlist for accepted findings

A baseline lets a team acknowledge one specific known finding (for example a
fake private key committed as a test fixture) without weakening detection
anywhere else:

  * entries key on a stable fingerprint: rule + path + commit/blob identity +
    a hash of the matched secret. Line numbers are deliberately excluded
    because they move.
  * every entry requires a human `reason` and an `expires` date.
  * a matched finding stays visible (marked accepted, downgraded to INFO in
    the envelope so the suite gate passes) but no longer gates.
  * a new secret in the same file has a different match hash and still gates.
  * expired, stale, unsigned, malformed or unauthenticated baselines fail
    closed or warn loudly -- they can never silently suppress everything.

Format (versioned JSON, see README):

    {
      "version": 1,
      "entries": [
        {
          "fingerprint": "twfp1:<64 hex chars>",
          "path": "optional/for/readability.py",
          "rule": "PRIVATEKEY",
          "reason": "why this is accepted",
          "expires": "2027-06-30",
          "approved_by": "optional"
        }
      ],
      "hmac": "optional hmac-sha256 over the canonical entries"
    }
"""

import hashlib
import hmac
import json
import os
import re
from datetime import date
from pathlib import Path

try:
    from tokenwatch.signing import (
        MAX_SIGNED_BYTES, SignatureError, check_detached_signature,
        ssh_keygen_path,
    )
except ImportError:  # script-dir layout
    from signing import (
        MAX_SIGNED_BYTES, SignatureError, check_detached_signature,
        ssh_keygen_path,
    )

BASELINE_VERSION = 1
# A baseline larger than the signature-verification bound could never be
# verified, and unbounded reads are a memory DoS: refuse it at load time.
MAX_BASELINE_BYTES = MAX_SIGNED_BYTES
FINGERPRINT_PREFIX = "twfp1"
FINGERPRINT_RE = re.compile(r"^twfp1:[0-9a-f]{64}$")

_WILDCARDS = set("*?[]")


class BaselineError(ValueError):
    """Baseline unreadable, malformed, or failed authentication."""


class BaselineSignatureError(BaselineError):
    """A present Ed25519 signature could not be verified (fail closed)."""


# ---------------------------------------------------------------------------
# Fingerprints
# ---------------------------------------------------------------------------

def _rule_for(finding):
    """Stable rule/secret-type name (envelope subtype, e.g. PRIVATEKEY)."""
    if finding.get("secret_type"):
        return finding["secret_type"]
    try:
        from tokenwatch.envelope import label_to_subtype
    except ImportError:  # script-dir layout
        from envelope import label_to_subtype
    return label_to_subtype(finding.get("label", ""))


def _identities_for(finding):
    """Candidate commit/blob identities for a finding.

    History findings bind to the immutable blob sha they were read from (so
    an entry survives edits around the secret). Working-tree findings offer
    both a stable `worktree` identity and the git blob id of the file's bytes,
    so one baseline entry can match the same secret whether it is reported
    from the working tree or from history.
    """
    blob = finding.get("blob")
    if finding.get("commit"):
        identities = [f"commit:{finding['commit']}"]
        if blob:
            identities.insert(0, f"blob:{blob}")
        return identities
    identities = ["worktree"]
    for related in finding.get("related_blobs") or []:
        identities.append(f"blob:{related}")
    if blob:
        identities.append(f"blob:{blob}")
    return identities


def _match_hash(finding):
    value = finding.get("match_sha256")
    if value:
        return value
    # Fallback for hand-built findings (tests, older callers): hash the
    # redacted match rather than crashing.
    return hashlib.sha256(
        str(finding.get("match", "")).encode("utf-8", "surrogatepass")
    ).hexdigest()


def _fingerprint_for(finding, identity):
    parts = [
        FINGERPRINT_PREFIX,
        _rule_for(finding),
        str(finding.get("file", "")).replace("\\", "/"),
        identity,
        _match_hash(finding),
    ]
    digest = hashlib.sha256(
        "\x1f".join(parts).encode("utf-8", "surrogatepass")
    ).hexdigest()
    return f"{FINGERPRINT_PREFIX}:{digest}"


def finding_fingerprints(finding):
    """All stable identities for one finding (see _identities_for).

    Envelope findings carry an explicit `fingerprints` list computed from the
    internal finding at scan time, so a baseline entry generated from JSON
    uses exactly the same identity inputs as apply-time matching.
    """
    explicit = finding.get("fingerprints")
    if explicit:
        return set(explicit)
    return {_fingerprint_for(finding, identity) for identity in _identities_for(finding)}


def finding_fingerprint(finding):
    """Primary stable identity (line-number independent) for display.

    Envelope findings carry the primary `fingerprint` explicitly for the same
    reason as `fingerprints` above.
    """
    explicit = finding.get("fingerprint")
    if explicit:
        return explicit
    return _fingerprint_for(finding, _identities_for(finding)[0])


# ---------------------------------------------------------------------------
# Loading / validation
# ---------------------------------------------------------------------------

def _validate_entry(entry, index):
    where = f"entries[{index}]"
    if not isinstance(entry, dict):
        return [f"{where} is not an object"]
    problems = []

    fingerprint = entry.get("fingerprint")
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.match(fingerprint):
        problems.append(f"{where}.fingerprint must look like '{FINGERPRINT_PREFIX}:<64 hex chars>'")

    for field in ("path", "rule"):
        value = entry.get(field)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{where}.{field} must be a non-empty string when present")
        elif any(ch in value for ch in _WILDCARDS):
            # A baseline entry is an exact identity, never a glob.
            problems.append(f"{where}.{field} must not contain glob/wildcard characters")

    reason = entry.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        problems.append(f"{where}.reason is required")

    expires = entry.get("expires")
    if not isinstance(expires, str):
        problems.append(f"{where}.expires is required (YYYY-MM-DD)")
    else:
        try:
            date.fromisoformat(expires)
        except ValueError:
            problems.append(f"{where}.expires must be a YYYY-MM-DD date")

    return problems


class Baseline:
    """A loaded, validated baseline file."""

    def __init__(self, entries, hmac_value=None, source=None, document=None):
        self.entries = entries
        self.hmac = hmac_value
        self.source = source
        # Whole parsed document (including unknown top-level fields) so the
        # HMAC covers everything the file carries, not just `entries`.
        self.document = document if document is not None else {
            "version": BASELINE_VERSION, "entries": entries,
        }

    def apply(self, findings, key=None, today=None, ed25519_verified=False):
        """Mark matching findings in place; return (suppressed_count, warnings).

        Raises BaselineError when the baseline is signed but cannot be
        authenticated -- callers must then suppress nothing. ed25519_verified
        is set by the caller after verifying a detached signature, so a
        baseline that is signed that way is not warned about as unsigned.
        """
        today = today or date.today()
        warnings = []

        if self.hmac is not None:
            if not key:
                if ed25519_verified:
                    # The HMAC is legacy/automation evidence. A verified
                    # Ed25519 signature is stronger, so an uncheckable HMAC
                    # field must not refuse an otherwise authenticated file.
                    warnings.append(
                        "baseline carries a legacy HMAC but TOKENWATCH_STATE_KEY "
                        "is not set; the verified Ed25519 signature is "
                        "authoritative and the HMAC was not checked"
                    )
                else:
                    raise BaselineError(
                        "baseline is signed but TOKENWATCH_STATE_KEY is not set; "
                        "refusing to suppress"
                    )
            else:
                expected = compute_hmac(self.document, key)
                if not hmac.compare_digest(self.hmac, expected):
                    raise BaselineError(
                        "baseline HMAC does not match its document; refusing to suppress"
                    )

        live = []
        for entry in self.entries:
            expiry = date.fromisoformat(entry["expires"])
            if today <= expiry:
                live.append(entry)
            else:
                warnings.append(
                    f"baseline entry expired on {entry['expires']} and no longer "
                    f"suppresses: {entry['fingerprint'][:20]}... "
                    f"({entry.get('path', '?')})"
                )

        by_fingerprint = {}
        for entry in live:
            fingerprint = entry["fingerprint"]
            if fingerprint in by_fingerprint:
                warnings.append(
                    f"duplicate baseline entry ignored: {fingerprint[:20]}..."
                )
                continue
            by_fingerprint[fingerprint] = entry

        matched = set()
        suppressed = 0
        for finding in findings:
            # Already accepted earlier in this process: count the entry as
            # matched again instead of warning it is stale.
            if finding.get("baseline_suppressed") and finding.get("baseline_fingerprint"):
                if finding["baseline_fingerprint"] in by_fingerprint:
                    matched.add(finding["baseline_fingerprint"])
                continue
            if finding.get("layer") == "coverage" or finding.get("category") == "scan-coverage-gap":
                continue  # coverage gaps are never suppressible
            fingerprint = finding_fingerprint(finding)
            entry = by_fingerprint.get(fingerprint)
            if entry is None:
                for candidate in finding_fingerprints(finding):
                    if candidate in by_fingerprint:
                        entry = by_fingerprint[candidate]
                        fingerprint = candidate
                        break
            if entry is None:
                continue
            # fingerprint is authoritative; path/rule are readability labels.
            # If they disagree with the finding, refuse rather than guess.
            entry_path = entry.get("path")
            if entry_path is not None and entry_path.replace("\\", "/") != str(
                finding.get("file", "")
            ).replace("\\", "/"):
                continue
            entry_rule = entry.get("rule")
            if entry_rule is not None and entry_rule != _rule_for(finding):
                continue

            finding["baseline_suppressed"] = True
            finding["baseline_reason"] = entry["reason"]
            finding["baseline_expires"] = entry["expires"]
            finding["baseline_fingerprint"] = fingerprint
            matched.add(fingerprint)
            suppressed += 1

        for entry in live:
            if entry["fingerprint"] not in matched:
                warnings.append(
                    f"baseline entry did not match any finding (stale, prune it): "
                    f"{entry['fingerprint'][:20]}... ({entry.get('path', '?')})"
                )

        if suppressed and self.hmac is None and not ed25519_verified:
            warnings.append(
                f"baseline is unsigned; {suppressed} finding(s) were suppressed "
                f"by an attacker-writable allowlist. Sign it with "
                f"TOKENWATCH_STATE_KEY when a key is available."
            )

        return suppressed, warnings


def read_baseline_bytes(path):
    """Read a baseline file with a hard size bound (memory-DoS guard)."""
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_BASELINE_BYTES + 1)
    except OSError as exc:
        raise BaselineError(f"cannot read {path}: {exc}") from exc
    if len(raw) > MAX_BASELINE_BYTES:
        raise BaselineError(
            f"{path} exceeds the {MAX_BASELINE_BYTES}-byte baseline limit"
        )
    return raw


def parse_baseline(raw, source="<baseline>"):
    """Validate baseline bytes. Raises BaselineError on any problem.

    Callers that also verify a detached signature pass the same `raw` bytes to
    both, so the verified document and the applied document cannot differ.
    """
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"{source} is not valid JSON: {exc}") from exc

    if not isinstance(document, dict):
        raise BaselineError("baseline must be a JSON object")
    version = document.get("version")
    if type(version) is not int or version != BASELINE_VERSION:
        raise BaselineError(
            f"unsupported baseline version {version!r} "
            f"(expected {BASELINE_VERSION})"
        )
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise BaselineError("baseline.entries must be an array")

    problems = []
    for index, entry in enumerate(entries):
        problems.extend(_validate_entry(entry, index))
    if problems:
        raise BaselineError("; ".join(problems))

    hmac_value = document.get("hmac")
    if hmac_value is not None:
        if not isinstance(hmac_value, str) or not re.fullmatch(r"[0-9a-f]{64}", hmac_value):
            raise BaselineError("baseline.hmac must be a 64-character lowercase hex HMAC")

    return Baseline(entries, hmac_value, str(source), document=document)


def load_baseline(path):
    """Load and validate a baseline file. Raises BaselineError on any problem."""
    return parse_baseline(read_baseline_bytes(path), source=str(path))


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------

def canonical_document(document):
    """Canonical byte form signed by the HMAC.

    Covers the whole document except the `hmac` field itself: version,
    entries (with every entry field), and any unknown top-level fields a
    future version may add. Order-independent and compact.
    """
    body = {key: value for key, value in document.items() if key != "hmac"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def compute_hmac(document, key):
    return hmac.new(
        key.encode("utf-8"), canonical_document(document), hashlib.sha256,
    ).hexdigest()


def sign_file(path, key=None):
    """(Re)write the baseline's `hmac` field using `key` or TOKENWATCH_STATE_KEY.

    The HMAC covers the whole document (entries + every other field), so any
    later edit fails verification.

    Documented one-liner for users:
        python -c "from tokenwatch.baseline import sign_file; sign_file('.tokenwatch.baseline')"
    """
    key = key or os.environ.get("TOKENWATCH_STATE_KEY")
    if not key:
        raise BaselineError("no signing key: pass key= or set TOKENWATCH_STATE_KEY")
    path = Path(path)
    load_baseline(path)  # validate first
    document = json.loads(path.read_bytes().decode("utf-8-sig"))
    document["hmac"] = compute_hmac(document, key)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Ed25519 detached signatures (TW-I7)
# ---------------------------------------------------------------------------

def check_baseline_signature(path, baseline=None, data=None, allowed_signers=None,
                             signer_identity=None, timeout=None,
                             require_signature=False):
    """Verify `<baseline>.sig` when present; return (warnings, signature).

    Fail-closed policy: a signature that is present but cannot be verified
    (missing trust anchor, bad signature, missing ssh-keygen) raises
    BaselineSignatureError and callers must refuse to suppress anything.
    With no signature, a configured allowed_signers warns (or refuses when
    require_signature is set). A baseline authenticated only by the legacy
    HMAC warns that Ed25519 is preferred (HMAC remains supported).

    data, when given, is the exact baseline bytes the caller will parse; the
    signature is verified against those bytes rather than a second read.
    signature is the verified Path, or None; callers pass
    `ed25519_verified=signature is not None` to Baseline.apply().
    """
    path = Path(path)
    kwargs = {
        "allowed_signers": allowed_signers,
        "identity": signer_identity,
        "require_signature": require_signature,
    }
    if data is not None:
        kwargs["data"] = data
    if timeout is not None:
        kwargs["timeout"] = timeout
    try:
        warnings, signature = check_detached_signature(path, **kwargs)
    except SignatureError as exc:
        raise BaselineSignatureError(str(exc)) from exc

    has_hmac = baseline is not None and baseline.hmac is not None
    if (signature is None and has_hmac and ssh_keygen_path() is not None):
        warnings.append(
            f"baseline {path} is authenticated only by the legacy HMAC; "
            f"Ed25519 is preferred for durable verification "
            f"(tokenwatch sign {path})"
        )
    return warnings, signature

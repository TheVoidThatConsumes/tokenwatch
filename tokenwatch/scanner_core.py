"""
scanner_core.py — detection layer for tokenwatch

Three independent signals, combined by scan_text():
  1. PATTERNS      — regex signatures for known secret formats
  2. assignments   — keyword = value pairs (quoted OR unquoted, e.g. .env files)
  3. entropy()     — Shannon entropy scoring for high-randomness strings that
                     don't match a known pattern, with an alphabet-aware
                     threshold so restricted alphabets (hex) can still score.

Kept dependency-free (stdlib `re` + `math` only) so tokenwatch works as a
zero-install, copy-paste-friendly CLI.
"""

import hashlib
import math
import re
from collections import Counter

# ---------------------------------------------------------------------------
# Decoding policy
# ---------------------------------------------------------------------------
# Every text read in tokenwatch goes through this: one explicit encoding, no
# dependence on the process locale, BOM stripped, undecodable bytes replaced
# rather than silently dropped (errors="ignore" can splice two tokens into a
# fake one or hide a secret entirely).

def decode_bytes(data):
    """Decode scanned/read content deterministically, independent of locale."""
    return data.decode("utf-8-sig", errors="replace")


# ---------------------------------------------------------------------------
# Finding helpers
# ---------------------------------------------------------------------------

def match_sha256(raw):
    """One-way hash of the *full* matched text.

    Findings only carry a redacted match for display, which is lossy and
    unsuitable for identity. This hash lets a baseline entry bind to the exact
    secret without storing it, and without line numbers.
    """
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()


def coverage_gap(file, description, label="Scan coverage gap", severity="medium"):
    """Build a first-class coverage-gap finding.

    non_scored is True: per gossamer-suite/DECISIONS.md a coverage gap means
    meaningful evaluation did not happen for this scope, so the suite gate
    must fail closed on it regardless of severity threshold.
    """
    return {
        "label": label,
        "severity": severity,
        "category": "scan-coverage-gap",
        "file": file,
        "line": 1,
        "match": None,
        "layer": "coverage",
        "description": description,
        "non_scored": True,
    }


# ---------------------------------------------------------------------------
# Layer 1: pattern matching
# ---------------------------------------------------------------------------
# Each entry: (label, compiled regex, severity)
# severity is just a hint for report formatting — not a hard gate.

PATTERNS = [
    ("AWS Access Key ID",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),

    ("AWS Secret Access Key (heuristic)",
     re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), "high"),

    ("GitHub Personal Access Token",
     re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "high"),

    ("GitHub Fine-grained Personal Access Token",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "high"),

    ("GitHub Server-to-Server Token",
     re.compile(r"\bghs_[A-Za-z0-9]{36}\b"), "high"),

    ("GitHub OAuth / App Token",
     re.compile(r"\bgho_[A-Za-z0-9]{36}\b"), "high"),

    ("Stripe Live Secret Key",
     re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), "high"),

    ("Generic Bearer Token",
     re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_.=]{20,}"), "medium"),

    ("JWT Structure",
     re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "medium"),

    ("PEM Private Key Header",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"), "high"),

    ("Database Connection String",
     re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+"), "high"),

    ("Slack Token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "medium"),

    ("Generic API Key Assignment",
     re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[=:]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"), "medium"),

    ("GitLab Runner Registration Token",
     re.compile(r"\bGR1348[0-9A-Za-z_\-]{20}\b"), "high"),
]


# PEM blocks: the *identity* of a key is the whole block (header + body +
# footer), even though only the header is displayed. Otherwise two different
# keys sharing a header are indistinguishable to a baseline.
_PEM_END_RE = re.compile(r"-----END (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")


def _identity_text(label, match, text):
    """Text hashed for a finding's stable identity.

    Usually the raw match. For PEM keys, extend through the footer so the
    private-key body participates in the hash (TW-28); the displayed match is
    still the redacted header.
    """
    if label == "PEM Private Key Header":
        end = _PEM_END_RE.search(text, match.end())
        if end:
            return text[match.start():end.end()]
    return match.group(0)


def scan_patterns(text):
    """Return list of finding dicts for every pattern match in text."""
    findings = []
    for label, pattern, severity in PATTERNS:
        for m in pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "label": label,
                "severity": severity,
                "match": _redact(m.group(0)),
                "match_sha256": match_sha256(_identity_text(label, m, text)),
                "line": line_no,
                "layer": "pattern",
            })
    return findings


def _redact(s):
    """Mask a secret, keeping at most 25% of its characters total.

    The old fixed 4+4 scheme exposed 8 of 12 characters for a 12-char secret.
    Here the kept budget is proportional (n // 4), split front/back, and short
    values are masked completely.
    """
    n = len(s)
    if n < 8:
        return "*" * n
    budget = max(2, n // 4)
    front = max(1, budget // 2)
    back = max(1, budget - front)
    return s[:front] + "*" * (n - front - back) + s[-back:]


# ---------------------------------------------------------------------------
# Layer 2: keyword assignments (quoted or unquoted)
# ---------------------------------------------------------------------------
# Covers .env-style `DB_PASSWORD=...` (unquoted), which the quoted-only generic
# pattern and the quoted-only entropy candidate regex both missed.

_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9])(?P<keyword>
        password | passwd | pwd | secret | token | api[_-]?key | apikey |
        auth[_-]?key | access[_-]?key | private[_-]?key | client[_-]?secret |
        secret[_-]?key | credentials?
    )\b
    \s*[=:]\s*
    ['"]?(?P<bare>[A-Za-z0-9+/=_\-\.]{8,512})['"]?
    """
)

# Values that are clearly code, a placeholder, or an env-var reference rather
# than a literal credential.
_ASSIGNMENT_IGNORE_PREFIXES = (
    "os.", "process.", "self.", "this.", "env.", "getenv", "environ",
    "config.", "settings.", "sys.", "null", "none", "true", "false",
)
_ASSIGNMENT_IGNORE_VALUES = {
    "changeme", "password", "secret", "token", "example", "placeholder",
    "redacted", "undefined", "required", "optional",
}


def scan_assignments(text):
    """Keyword=value hits, including unquoted values, gated by entropy."""
    findings = []
    for m in _ASSIGNMENT_RE.finditer(text):
        bare = m.group("bare")
        lower = bare.lower()
        if lower in _ASSIGNMENT_IGNORE_VALUES:
            continue
        if lower.startswith(_ASSIGNMENT_IGNORE_PREFIXES):
            continue
        if bare.isdigit():
            continue
        if set(bare) == {"x"} or set(bare) == {"*"}:
            continue
        if (not any(ch.isdigit() for ch in bare)
                and (_CAMEL_IDENTIFIER_RE.match(bare) or _DOTTED_IDENTIFIER_RE.match(bare))):
            continue  # getElementById / config.password, not a literal secret
        if text[m.end():m.end() + 1] == "(":
            continue  # function call, not a literal value
        # Context is already strong (keyword = value), so do not require
        # multiple character classes here; just require secret-like entropy.
        if shannon_entropy(bare) < entropy_threshold(bare):
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        findings.append({
            "label": "Generic Secret Assignment",
            "severity": "medium",
            "match": _redact(bare),
            "match_sha256": match_sha256(bare),
            "line": line_no,
            "layer": "assignment",
        })
    return findings


# ---------------------------------------------------------------------------
# Layer 3: entropy scoring
# ---------------------------------------------------------------------------
# Catches secrets that don't match a known format — e.g. a freshly generated
# API key from some internal service, or a random-looking config value.

ENTROPY_THRESHOLD = 4.5          # bits/char ceiling
MIN_CANDIDATE_LEN = 20           # generic quoted strings shorter than this are too noisy;
                                # short secrets are still covered in assignment context
MAX_CANDIDATE_LEN = 512          # was 100: long tokens are real secrets too

# Quoted, unbroken runs of secret-ish characters.
CANDIDATE_RE = re.compile(
    r"""['"]([A-Za-z0-9+/=_\-\.]{%d,%d})['"]""" % (MIN_CANDIDATE_LEN, MAX_CANDIDATE_LEN)
)


# Candidates that look like file/module paths are almost never secrets.
_PATH_LIKE_RE = re.compile(
    r"""^(?:[./\\])|\.(png|jpe?g|gif|svg|js|mjs|cjs|ts|jsx|tsx|css|vue|html?|woff2?|
          lock|txt|md|json|ya?ml|toml|cfg|ini|py|sh|rb|go|rs|java)$""",
    re.IGNORECASE | re.VERBOSE,
)

# npm/yarn/pip integrity hashes — sha1- and sha512- prefixed base64
_INTEGRITY_HASH_RE = re.compile(r"^sha\d+-", re.IGNORECASE)

# UUIDs are identifiers, not credentials.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Restricted-alphabet families, used to pick a realistic entropy ceiling.
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE32_RE = re.compile(r"^[A-Z2-7]+=*$")

# camelCase / dotted identifiers are code, not credentials.
_CAMEL_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9]*(?:[A-Z][A-Za-z0-9]*)+$")
_DOTTED_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")

# A hex-looking value right after one of these words is a checksum/digest/commit
# id, not a secret.
_CHECKSUM_CONTEXT_RE = re.compile(
    r"(?i)(?:sha\d*|md5|hmac|checksum|digest|hash|integrity|etag|fingerprint|commit)[\"']?[\s:=_\-]*$"
)

# Symbols that make a candidate secret-ish even without a digit.
_SECRET_SYMBOLS = set("+=$")


def shannon_entropy(s):
    """Bits of entropy per character. Higher = more random-looking."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def entropy_threshold(s):
    """Alphabet-aware threshold: a fixed 4.5 bits/char is unreachable for
    hex (theoretical max 4.0) or for short strings (max log2(len)).

    Use 85% of the theoretical maximum for the candidate's likely alphabet
    and length, capped at the global threshold. The alphabet is inferred from
    the character set actually used (hex / base32 / general), not from the
    number of distinct characters, so an ordinary word that happens to use
    few distinct letters isn't treated as a restricted-alphabet secret.
    """
    if _HEX_RE.match(s):
        alphabet_bits = 4.0
    elif _BASE32_RE.match(s):
        alphabet_bits = 5.0
    else:
        alphabet_bits = 6.0
    max_bits = min(alphabet_bits, math.log2(max(1, len(s))) or 1.0)
    return min(ENTROPY_THRESHOLD, max(2.5, max_bits * 0.85))


def _character_classes(s):
    return sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))


def scan_entropy(text):
    """Return findings for high-entropy quoted strings not caught elsewhere."""
    findings = []
    for m in CANDIDATE_RE.finditer(text):
        candidate = m.group(1)
        if _PATH_LIKE_RE.search(candidate):
            continue  # file/module path, not a secret
        if _INTEGRITY_HASH_RE.match(candidate):
            continue  # SRI integrity hash, not a secret
        if _UUID_RE.match(candidate):
            continue  # identifier, not a credential
        is_hex = bool(_HEX_RE.match(candidate))
        is_base32 = bool(_BASE32_RE.match(candidate))
        if not is_hex and not is_base32:
            # Plain words/identifiers/paths have neither digits nor secret-ish
            # symbols; random tokens almost always do. This is what keeps
            # "Content-Type", "getElementById" and "America/Los_Angeles" quiet.
            if (not any(ch.isdigit() for ch in candidate)
                    and not (set(candidate) & _SECRET_SYMBOLS)):
                continue
        if is_hex and _CHECKSUM_CONTEXT_RE.search(text[max(0, m.start() - 48):m.start()]):
            continue  # sha1/sha256/etag/commit-id style digest
        # Random secrets mix character classes; a long lowercase word does not.
        # Without this, alphabet-aware thresholds flag things like
        # "abcdefghijklmnopqrst" (all unique, one class).
        if _character_classes(candidate) < 2:
            continue
        score = shannon_entropy(candidate)
        if score >= entropy_threshold(candidate):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "label": f"High-entropy string (score {score:.2f})",
                "severity": "low",
                "match": _redact(candidate),
                "match_sha256": match_sha256(candidate),
                "line": line_no,
                "layer": "entropy",
            })
    return findings


def scan_text(text):
    """Run all layers on a text blob, dedupe overlapping hits per line."""
    pattern_hits = scan_patterns(text)
    assignment_hits = scan_assignments(text)
    entropy_hits = scan_entropy(text)

    # Dedupe: if a more specific layer already caught something on this line,
    # don't also report it as a generic entropy/assignment hit.
    claimed_lines = {f["line"] for f in pattern_hits}
    assignment_hits = [f for f in assignment_hits if f["line"] not in claimed_lines]
    claimed_lines |= {f["line"] for f in assignment_hits}
    entropy_hits = [f for f in entropy_hits if f["line"] not in claimed_lines]

    return pattern_hits + assignment_hits + entropy_hits

"""
scanner_core.py — detection layer for tokenwatch

Four signals, combined by scan_text():
  1. PATTERNS      — regex signatures for known secret formats
  2. assignments   — keyword = value pairs (quoted OR unquoted, e.g. .env files)
  3. entropy()     — Shannon entropy scoring for high-randomness strings that
                     don't match a known pattern, with an alphabet-aware
                     threshold so restricted alphabets (hex) can still score.
  4. decoding      — base64/hex/percent-encoded runs are decoded and rescanned
                     (bounded depth/size), because secrets are often hidden one
                     encoding deep (TW-I1).

Kept dependency-free (stdlib only) so tokenwatch works as a zero-install,
copy-paste-friendly CLI.
"""

import base64
import hashlib
import heapq
import math
import re
import urllib.parse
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


# ---------------------------------------------------------------------------
# Layer 4: recursive decoding (TW-I1)
# ---------------------------------------------------------------------------
# Secrets are often hidden one encoding deep: base64 in a config value,
# percent-encoding in a URL, hex in a fixture. Decode bounded candidates and
# rescan the result with the normal layers. Every finding is attributed to the
# line of the *outer* encoded blob and its label records the decode chain.
#
# Bounds matter more than depth: a 1 MiB file scanned across history must not
# turn into an exponential decode. Candidates, decoded bytes, depth and
# emitted findings are all capped, and binary/non-UTF-8 decodes are dropped.

DECODE_MAX_DEPTH = 3
_DECODE_MIN_LEN = 16
_DECODE_MAX_CANDIDATE = 4096
_DECODE_MAX_TOTAL = 64 * 1024      # decoded characters per text blob
_DECODE_MAX_CANDIDATES = 512       # decode attempts per text blob
_DECODE_MAX_FINDINGS = 32
_DECODE_PRINTABLE_RATIO = 0.90
_DECODE_MIN_RUN = 12

_B64_CANDIDATE_RE = re.compile(
    # base64url's -_ are translated to +/ before decoding.
    r"[A-Za-z0-9+/_-]{%d,%d}={0,2}" % (_DECODE_MIN_LEN, _DECODE_MAX_CANDIDATE))
# No lookarounds here: a failing lookahead after a greedy bounded repeat
# backtracks over the whole run (quadratic on a long alphanumeric line). The
# token boundaries are checked in code instead.
_HEX_CANDIDATE_RE = re.compile(
    r"[0-9a-fA-F]{%d,%d}" % (_DECODE_MIN_LEN, _DECODE_MAX_CANDIDATE))
_PERCENT_CANDIDATE_RE = re.compile(
    # Same character cap as the other decoders (each %XX is 3 chars).
    r"(?:%%[0-9A-Fa-f]{2}){%d,%d}"
    % (_DECODE_MIN_LEN // 2, _DECODE_MAX_CANDIDATE // 3))
# Wrapped/MIME base64: pure-base64 lines belong together (YAML block
# scalars, MIME bodies). Grouped in code (linear) rather than with a regex:
# a multi-line alternation backtracks badly on long single-line inputs.
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_WRAPPED_JOIN_CAP = 64 * 1024
_PRINTABLE_RUN_RE = re.compile(
    r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]{%d,}" % _DECODE_MIN_RUN)
_B64URL_TRANS = str.maketrans("-_", "+/")


def _decode_text(raw):
    """UTF-8 when valid, else latin-1 (never fails, one char per byte).

    A strict-only decode would drop a whole blob because of a few binary
    bytes around an intact secret; latin-1 keeps the ASCII runs intact and
    the printable-run filter in _scan_decoded_content decides what is
    scanned.
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _decode_base64(s):
    try:
        raw = base64.b64decode(
            s.translate(_B64URL_TRANS) + "=" * (-len(s) % 4), validate=True)
    except ValueError:
        return None
    return _decode_text(raw)


def _decode_hex(s):
    if len(s) % 2:
        return None  # not a clean hex payload; never guess a truncated one
    try:
        return _decode_text(bytes.fromhex(s))
    except ValueError:
        return None


def _decode_percent(s):
    return _decode_text(urllib.parse.unquote_to_bytes(s))


_DECODERS = (
    ("base64", _B64_CANDIDATE_RE, _decode_base64),
    ("hex", _HEX_CANDIDATE_RE, _decode_hex),
    ("percent", _PERCENT_CANDIDATE_RE, _decode_percent),
)


def _printable_ratio(s):
    if not s:
        return 0.0
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\n\r\t")
    return printable / len(s)


def _wrapped_b64_blocks(text):
    """Yield (offset, joined) for runs of consecutive pure-base64 lines."""
    block = []
    block_len = 0
    start = 0
    for line, offset in _iter_lines(text):
        stripped = line.strip()
        # The last line of a wrapped block is short (padded or not).
        continues = bool(block) and len(stripped) >= 4
        if (len(stripped) >= 12 or continues) and _B64_LINE_RE.match(stripped):
            if not block:
                start = offset
            if block_len + len(stripped) <= _WRAPPED_JOIN_CAP:
                block.append(stripped)
                block_len += len(stripped)
            # past the cap the rest of the block is ignored, not accumulated
        else:
            if len(block) >= 2:
                yield start, "".join(block)
            block = []
            block_len = 0
    if len(block) >= 2:
        yield start, "".join(block)


def _iter_lines(text):
    """Yield (line, offset) without materializing the whole line list."""
    start = 0
    while start < len(text):
        end = text.find("\n", start)
        if end < 0:
            yield text[start:], start
            return
        yield text[start:end + 1], start
        start = end + 1


def _matches_for(text, name, regex, decode):
    """One decoder's matches, in offset order (a sorted stream)."""
    for m in regex.finditer(text):
        if name == "hex":
            start, end = m.start(), m.end()
            if ((start and text[start - 1].isalnum())
                    or (end < len(text) and text[end].isalnum())):
                continue  # slice of a longer alphanumeric token, not hex
        yield m.start(), name, m.group(0), decode


def _decoder_streams(text):
    """One offset-sorted stream per decoder: heapq.merge requires sorted inputs."""
    return (_matches_for(text, name, regex, decode)
            for name, regex, decode in _DECODERS)


def _wrapped_stream(text):
    for offset, joined in _wrapped_b64_blocks(text):
        yield offset, "base64", joined, _decode_base64


def _decoded_candidates(text):
    """Yield (chain_name, offset, decoded_text) in document order, lazily.

    Document order matters: the attempt budget is global, so a secret on
    line 1 must not be starved by decodable junk after it. Lazy matters too:
    the consumer's caps must bound the work, not just the findings, so
    nothing is decoded before it is actually consumed.
    """
    streams = (*_decoder_streams(text), _wrapped_stream(text))
    for offset, name, raw, decode in heapq.merge(
            *streams, key=lambda item: item[0]):
        decoded = decode(raw)
        if not decoded or decoded.strip() == raw.strip():
            continue
        if (_printable_ratio(decoded) < 0.5
                and not _PRINTABLE_RUN_RE.search(decoded)):
            continue  # binary payload with no intact text run at all
        yield name, offset, decoded


def _scan_layers(text):
    """Run the three direct layers on a text blob, dedupe per line."""
    pattern_hits = scan_patterns(text)
    assignment_hits = scan_assignments(text)
    entropy_hits = scan_entropy(text)

    claimed_lines = {f["line"] for f in pattern_hits}
    assignment_hits = [f for f in assignment_hits if f["line"] not in claimed_lines]
    claimed_lines |= {f["line"] for f in assignment_hits}
    entropy_hits = [f for f in entropy_hits if f["line"] not in claimed_lines]

    return pattern_hits + assignment_hits + entropy_hits


def _scan_decoded_content(decoded):
    """Scan a decoded blob; mostly-binary blobs contribute only printable runs.

    A whole-blob printable-ratio filter would drop an intact ASCII key padded
    with a few NUL bytes, so binary data is split into printable runs instead.

    Entropy-only hits are deliberately dropped here: decoded content is
    opaque by nature and the entropy heuristic on it is a false-positive
    surface (e.g. a base64 JSON id field), while pattern and assignment hits
    keep the strong signals.
    """
    if _printable_ratio(decoded) >= _DECODE_PRINTABLE_RATIO:
        contents = [decoded]
    else:
        # Scan each printable run on its own: joining runs would fabricate
        # adjacency across the binary bytes between them.
        contents = [run for run in _PRINTABLE_RUN_RE.findall(decoded) if run.strip()]
    found = []
    for content in contents:
        found.extend(f for f in _scan_layers(content) if f["layer"] != "entropy")
    return found


def scan_decoded(text, direct_findings):
    """Rescan base64/hex/percent-decoded content, bounded (TW-I1).

    Breadth-first so the shallowest encoding wins, deduped by secret identity
    against direct findings and against itself. The attempt budget is charged
    only for unique content, in document order, and an oversized decode is
    truncated to the remaining budget (never dropped whole).
    """
    direct_hashes = {f["match_sha256"] for f in direct_findings}
    emitted = set()
    findings = []
    seen_content = {text}
    # (content, chain, depth, outer_line or None when content is the original)
    frontier = [(text, (), 0, None)]
    head = 0
    attempts = 0
    total_decoded = 0

    while head < len(frontier) and len(findings) < _DECODE_MAX_FINDINGS:
        content, chain, depth, outer_line = frontier[head]
        head += 1
        if depth >= DECODE_MAX_DEPTH:
            continue
        for name, offset, decoded in _decoded_candidates(content):
            if decoded in seen_content:
                continue  # duplicates cost nothing
            seen_content.add(decoded)
            attempts += 1
            if attempts > _DECODE_MAX_CANDIDATES:
                return findings
            remaining = _DECODE_MAX_TOTAL - total_decoded
            if remaining < _DECODE_MIN_LEN:
                return findings
            truncated = len(decoded) > remaining
            if truncated:
                decoded = decoded[:remaining]
            total_decoded += len(decoded)
            new_chain = chain + (name,)
            line = outer_line
            if line is None:
                line = text.count("\n", 0, offset) + 1
            for f in _scan_decoded_content(decoded):
                if f["match_sha256"] in direct_hashes or f["match_sha256"] in emitted:
                    continue
                inner = dict(f)
                inner["label"] = f"{f['label']} [decoded: {'->'.join(new_chain)}]"
                inner["line"] = line
                emitted.add(f["match_sha256"])
                findings.append(inner)
                if len(findings) >= _DECODE_MAX_FINDINGS:
                    return findings
            if truncated:
                return findings
            frontier.append((decoded, new_chain, depth + 1, line))
    return findings


def scan_text(text):
    """Run all layers on a text blob, dedupe overlapping hits per line."""
    direct = _scan_layers(text)
    return direct + scan_decoded(text, direct)

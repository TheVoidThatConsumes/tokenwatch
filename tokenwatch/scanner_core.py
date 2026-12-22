"""
scanner_core.py — detection layer for tokenwatch

Five signals, combined by scan_text():
  1. PATTERNS      — declarative regex rules for known secret formats
                     (tokenwatch/rules/*.json, validated and compiled at
                     import), with keyword gating and per-rule allowlists
  2. assignments   — keyword = value pairs (quoted OR unquoted, e.g. .env files)
  3. entropy()     — Shannon entropy scoring for high-randomness strings that
                     don't match a known pattern, with an alphabet-aware
                     threshold so restricted alphabets (hex) can still score.
  4. decoding      — base64/hex/percent-encoded runs are decoded and rescanned
                     (bounded depth/size), because secrets are often hidden one
                     encoding deep (TW-I1).
  5. composites    — two related signals that are only conclusive together
                     (an AWS access key ID next to its secret, a GitHub token
                     next to its use context) become one finding, replacing
                     the weaker single-signal findings they cover (TW-I2).

Kept dependency-free (stdlib only) so tokenwatch works as a zero-install,
copy-paste-friendly CLI.
"""

import base64
import bisect
import hashlib
import heapq
import math
import re
import urllib.parse
from collections import Counter, namedtuple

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
# Detection statistics (TW-I3)
# ---------------------------------------------------------------------------
# Per-detector counters for tuning precision from real runs. Collection is
# opt-in: every layer takes an optional `stats` collector and does nothing
# extra when it is None, so default scans are byte-for-byte unchanged.
#
# Definitions:
#   candidates -- items the detector examined (regex matches, quoted entropy
#                 candidates, pairing strong halves, decode outcomes)
#   reported   -- findings that survived into the scan result
#   accepted   -- reported findings a baseline accepted (human review)
#
# Invariant: for every detector bucket,
#     candidates == reported + sum(rejections.values())
# Each candidate is counted exactly once, at the point its outcome is known:
# it either becomes a reported finding or is rejected with a named reason.
# A decode attempt that yields several findings counts one candidate per
# finding; an attempt that yields none counts one candidate plus a rejection.
#
# accepted/reported is a *proxy* for precision: acceptance is a reviewer's
# decision, not ground truth, so a detector can only be as honest as its
# baseline. It is null (not 0.0) until something has been accepted, so an
# unreviewed detector is never scored as a false positive.

STATS_NOTE = (
    "precision is a proxy: accepted/reported from baseline review (human), "
    "null until a finding is accepted; not ground truth"
)


def detector_for_finding(finding):
    """Stable detector key for a finding: layer[:label].

    Decoded findings are attributed to the decoding layer as a whole (their
    label carries the decode chain), and entropy findings share one key
    because their label embeds a score that changes run to run.
    """
    label = finding.get("label", "")
    layer = finding.get("layer", "unknown")
    if " [decoded: " in label:
        return "decoding"
    if layer in ("entropy", "assignment"):
        return layer
    return f"{layer}:{label}"


class ScanStats:
    """Bounded per-detector counters for one scan (TW-I3).

    Buckets are created lazily and their keys are fixed detector/rejection
    names defined in this module, so memory stays constant regardless of the
    input size. Counters are plain integers; nothing stores matched text.
    """

    def __init__(self):
        self._detectors = {}

    def _bucket(self, detector):
        bucket = self._detectors.get(detector)
        if bucket is None:
            bucket = self._detectors[detector] = {
                "candidates": 0,
                "reported": 0,
                "accepted": 0,
                "rejections": Counter(),
            }
        return bucket

    def candidate(self, detector, count=1):
        if count > 0:
            self._bucket(detector)["candidates"] += count

    def rejection(self, detector, reason, count=1):
        if count > 0:
            self._bucket(detector)["rejections"][reason] += count

    def report(self, finding):
        self._bucket(detector_for_finding(finding))["reported"] += 1

    def accept(self, finding):
        self._bucket(detector_for_finding(finding))["accepted"] += 1

    def discard(self, finding, reason):
        """Undo a reported count for a finding a later stage dropped.

        Inline suppression (and the history/working-tree twin dedupe) happens
        after scanning, so without this a detector would look credited for a
        finding the user never sees. The rejection replaces the reported count,
        keeping the candidates == reported + rejections invariant.
        """
        bucket = self._bucket(detector_for_finding(finding))
        if bucket["reported"] > 0:
            bucket["reported"] -= 1
            bucket["rejections"][reason] += 1

    @staticmethod
    def _precision(reported, accepted):
        # None (not 0.0) without review evidence: nothing reported, or
        # nothing accepted yet. 0.0 would claim a false positive that was
        # never actually reviewed.
        if not reported or not accepted:
            return None
        return round(accepted / reported, 4)

    def unbalanced(self):
        """Detector buckets violating candidates == reported + rejections."""
        problems = {}
        for detector, bucket in self._detectors.items():
            rejected = sum(bucket["rejections"].values())
            if bucket["candidates"] != bucket["reported"] + rejected:
                problems[detector] = {
                    "candidates": bucket["candidates"],
                    "reported": bucket["reported"],
                    "rejections": rejected,
                }
        return problems

    def as_dict(self):
        """JSON-ready snapshot: sorted detectors, fixed keys, bounded size."""
        detectors = {}
        for detector in sorted(self._detectors):
            bucket = self._detectors[detector]
            entry = {
                "candidates": bucket["candidates"],
                "reported": bucket["reported"],
                "accepted": bucket["accepted"],
                "precision_proxy": self._precision(
                    bucket["reported"], bucket["accepted"]),
            }
            if bucket["rejections"]:
                entry["rejections"] = dict(sorted(bucket["rejections"].items()))
            detectors[detector] = entry
        totals = {
            "candidates": sum(b["candidates"] for b in self._detectors.values()),
            "reported": sum(b["reported"] for b in self._detectors.values()),
            "accepted": sum(b["accepted"] for b in self._detectors.values()),
        }
        totals["precision_proxy"] = self._precision(
            totals["reported"], totals["accepted"])
        return {
            "note": STATS_NOTE,
            "detectors": detectors,
            "totals": totals,
        }


# ---------------------------------------------------------------------------
# Layer 1: pattern matching
# ---------------------------------------------------------------------------
# The ruleset is declarative data (tokenwatch/rules/*.json) loaded, validated
# and compiled at import by ruleset.py: id, label, regex, severity, optional
# keyword context, per-rule allowlist and source. A broken ruleset is recorded
# there and raised by require_ruleset() from every scan entry point, so the
# scanner refuses to run with a partial or empty ruleset (fail closed) while
# the `rules` command can still report the problem.
#
# PATTERNS keeps the historical (label, compiled regex, severity) shape for
# verify_online, which pairs the exact same shapes instead of maintaining a
# second, drifting copy.

try:
    from tokenwatch.ruleset import (  # noqa: F401
        RULES, RULES_BY_ID, RuleDataError, require_ruleset,
    )
except ImportError:
    from ruleset import (  # noqa: F401
        RULES, RULES_BY_ID, RuleDataError, require_ruleset,
    )

PATTERNS = [(rule.label, rule.regex, rule.severity) for rule in RULES]

_GITHUB_TOKEN_RULE_IDS = (
    "github-pat", "github-fine-grained-pat", "github-server-token",
    "github-oauth-token",
)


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


def scan_patterns(text, stats=None):
    """Return list of finding dicts for every rule match in text.

    A match is a candidate; it is rejected with a named reason when the
    rule's keyword context is missing or the matched text is allowlisted.
    """
    require_ruleset()
    findings = []
    for rule in RULES:
        detector = f"pattern:{rule.label}"
        for m in rule.regex.finditer(text):
            if stats is not None:
                stats.candidate(detector)
            if not rule.keyword_context_ok(text, m.start(), m.end()):
                if stats is not None:
                    stats.rejection(detector, "keyword-missing")
                continue
            if rule.is_allowlisted(m.group(0)):
                if stats is not None:
                    stats.rejection(detector, "allowlisted")
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "label": rule.label,
                "severity": rule.severity,
                "match": _redact(m.group(0)),
                "match_sha256": match_sha256(_identity_text(rule.label, m, text)),
                "line": line_no,
                "layer": "pattern",
                # Internal only (stripped by _scan_layers): lets composite
                # pairing suppress exactly the findings it covers by span.
                "_span": (m.start(), m.end()),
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
# Composite pairing (TW-I2) — the fifth signal
# ---------------------------------------------------------------------------
# One signal is often ambiguous; two related ones together are conclusive.
# Pair the strongest half of a known secret shape with its use context and
# emit ONE finding covering both. Only the exact single findings for the
# halves are superseded, matched by span overlap: an unrelated secret that
# merely shares a line (a Stripe key next to an AWS pair, a JWT next to a
# token) is still reported. A pair is one finding, never three.
#
# Pairing is bounded: regex scans are linear, each strong half looks up its
# nearest weak half with a binary search (O(log n)), candidate lists and
# emitted findings are capped, and duplicate pairs are deduped by identity.
#
# Assignment rule (documented limitation): each strong half independently
# picks the nearest weak half by line, ties broken by offset distance, and a
# weak half may serve several strong halves. Reordering lines can therefore
# re-pair halves and change a pair's fingerprint; the halves themselves are
# still reported either way.

_COMPOSITE_MAX_FINDINGS = 32      # per text blob, like the decoding layer
_COMPOSITE_MAX_CANDIDATES = 2048  # per half list; a hostile file cannot blow up pairing
_COMPOSITE_MAX_LINE_DISTANCE = 5  # halves further apart stay independent findings

# What a composite superseded. `lines` drives the weaker-layer dedupe,
# `hashes` keeps the decoding layer from resurfacing a lone half, and `spans`
# lets callers suppress only overlapping pattern findings.
_CompositeCoverage = namedtuple("_CompositeCoverage", "lines hashes spans")

# The AWS secret pattern stops after 40 chars; identity must still cover the
# whole value, or two values differing only past char 40 share a fingerprint.
_SECRET_VALUE_TAIL_RE = re.compile(r"[A-Za-z0-9/+=]+")

# GitHub use context: a GitHub-specific assignment name or an auth header.
# Deliberately not a bare `token =`: existing single-token behavior is kept.
_GITHUB_CONTEXT_RE = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9])
    (?P<context>
        github[_-]?(?:token|pat|access[_-]?token|api[_-]?token)
      | gh[_-]?(?:token|pat)
      | authorization
      | x-github-token
      | x-auth-token
    )
    \b \s* [:=] \s* (?:bearer\s+|token\s+)?
    """
)


class _LineTracker:
    """Line numbers for offsets supplied in non-decreasing order.

    O(1) memory and O(n) total work: the newline cursor only moves forward.
    Storing every newline offset as a Python int in a list costs many times
    the blob size on newline-heavy input, which matters for history scans.
    """

    __slots__ = ("_text", "_next", "_line")

    def __init__(self, text):
        self._text = text
        self._next = 0
        self._line = 1

    def line_at(self, offset):
        while True:
            newline = self._text.find("\n", self._next)
            if newline < 0 or newline >= offset:
                return self._line
            self._line += 1
            self._next = newline + 1


def _overlaps(first, second):
    """True when two (start, end) spans share at least one character."""
    return first[0] < second[1] and second[0] < first[1]


def _collect_streams(streams, text):
    """Merge offset-sorted match streams, capped in document order."""
    lines = _LineTracker(text)
    items = []
    for offset, value, raw in heapq.merge(*streams, key=lambda item: item[0]):
        if len(items) >= _COMPOSITE_MAX_CANDIDATES:
            break
        items.append((offset, lines.line_at(offset), value, raw))
    return items


def _collect(regexes, text, value_group=0):
    """(offset, line, value, raw_match) per match, capped in document order.

    Every regex stream is already offset-sorted; heapq.merge keeps the cap in
    true document order across them (stable on ties, and it never compares
    match objects). _LineTracker relies on that ordering.
    """
    return _collect_streams(
        (((m.start(), m.group(value_group), m.group(0))
          for m in regex.finditer(text)) for regex in regexes),
        text,
    )


def _collect_rules(rules, text, value_group=0):
    """_collect for Rule objects, honoring keyword gating and allowlists.

    A half dropped by its own rule must not come back as part of a pair. The
    shipped core rules have neither keywords nor allowlists on these shapes,
    so this is identical to _collect over their regexes.
    """
    return _collect_streams(
        (((m.start(), m.group(value_group), m.group(0))
          for m in rule.regex.finditer(text)
          if rule.keyword_context_ok(text, m.start(), m.end())
          and not rule.is_allowlisted(m.group(0)))
         for rule in rules),
        text,
    )


def _span(item):
    """Span of an item's raw match."""
    return item[0], item[0] + len(item[3])


def _value_span(item):
    """Span of the captured value inside the raw match."""
    start = item[0] + item[3].index(item[2])
    return start, start + len(item[2])


def _full_secret_value_span(text, item):
    """The whole value run, not just the 40 chars the AWS pattern matched."""
    start, end = _value_span(item)
    tail = _SECRET_VALUE_TAIL_RE.match(text, end)
    return start, (tail.end() if tail else end)


def _pair_nearest(strong, weak):
    """Yield (strong, weak) pairs nearest by line, ties by offset distance.

    Both lists are in document order, so the nearest weak half is always one
    of the two entries around the strong half's line in the sorted list. A
    weak half may pair with several strong halves (two secrets next to one
    key); every distinct pair is a distinct finding.
    """
    if not weak:
        return
    weak_lines = [w[1] for w in weak]
    for s in strong:
        index = bisect.bisect_left(weak_lines, s[1])
        best = None
        for candidate in (index - 1, index):
            if not 0 <= candidate < len(weak):
                continue
            w = weak[candidate]
            distance = abs(w[1] - s[1])
            if distance > _COMPOSITE_MAX_LINE_DISTANCE:
                continue
            score = (distance, abs(w[0] - s[0]))
            if best is None or score < best[0]:
                best = (score, w)
        if best is not None:
            yield s, best[1]


def scan_composites(text, stats=None):
    """Pair related signals into one finding (TW-I2).

    Returns (findings, coverage) where coverage is a _CompositeCoverage:
      lines  -- every half line, for both rules (AWS key + secret, GitHub
                token + context); the weaker assignment/entropy layers are
                deduped per line against these, as against any pattern hit
      hashes -- match hashes of the single findings replaced, so the decoding
                layer does not resurface a lone half of an already-reported pair
      spans  -- spans of the halves, so callers suppress only overlapping
                pattern findings and never an unrelated secret on the line

    Findings are capped and deduped by identity: the same pair is never
    reported twice; a later duplicate keeps its single-signal finding.
    """
    require_ruleset()
    findings = []
    lines = set()
    hashes = set()
    spans = []
    emitted = set()

    def emit(detector, label, display, material, line, half_lines, half_spans, half_hashes):
        if len(findings) >= _COMPOSITE_MAX_FINDINGS:
            if stats is not None:
                stats.rejection(detector, "cap-reached")
            return
        identity = match_sha256("\x1f".join(material))
        if identity in emitted:
            if stats is not None:
                stats.rejection(detector, "duplicate-identity")
            return
        emitted.add(identity)
        findings.append({
            "label": label,
            "severity": "high",
            "match": display,
            "match_sha256": identity,
            "line": line,
            "layer": "composite",
        })
        lines.update(half_lines)
        spans.extend(half_spans)
        hashes.update(half_hashes)

    # AWS: access key ID + a 40-char secret assigned to aws_secret_access_key.
    # The secret is the conclusive half, so the finding points at its line.
    aws_detector = "composite:AWS Access Key Pair"
    aws_keys = _collect_rules((RULES_BY_ID["aws-access-key-id"],), text)
    aws_secrets = _collect_rules(
        (RULES_BY_ID["aws-secret-access-key"],), text, value_group="secret")
    aws_pairs = list(_pair_nearest(aws_secrets, aws_keys))
    if stats is not None:
        stats.candidate(aws_detector, len(aws_secrets))
        stats.rejection(aws_detector, "no-context-in-range", len(aws_secrets) - len(aws_pairs))
    for secret_item, key_item in aws_pairs:
        secret_span = _full_secret_value_span(text, secret_item)
        if _overlaps(_span(key_item), secret_span):
            if stats is not None:
                stats.rejection(aws_detector, "overlapping-halves")
            continue  # key-id-shaped run inside the secret value: not a pair
        key_id = key_item[2]
        emit(
            aws_detector,
            "AWS Access Key Pair",
            f"{_redact(key_id)} / {_redact(secret_item[2])}",
            (key_id, text[secret_span[0]:secret_span[1]]),
            secret_item[1],
            (key_item[1], secret_item[1]),
            (_span(key_item), _span(secret_item)),
            (match_sha256(key_item[3]), match_sha256(secret_item[3])),
        )

    # GitHub: token + GitHub-specific use context. The token is the
    # conclusive half, so the finding points at its line. The context is
    # normalized (GITHUB_TOKEN, AUTHORIZATION, ...) so reformatting the
    # assignment does not change the fingerprint.
    github_detector = "composite:GitHub Token Pair"
    github_tokens = _collect_rules(
        tuple(RULES_BY_ID[rule_id] for rule_id in _GITHUB_TOKEN_RULE_IDS), text)
    github_contexts = _collect((_GITHUB_CONTEXT_RE,), text, value_group="context")
    github_pairs = list(_pair_nearest(github_tokens, github_contexts))
    if stats is not None:
        stats.candidate(github_detector, len(github_tokens))
        stats.rejection(github_detector, "no-context-in-range",
                        len(github_tokens) - len(github_pairs))
    for token_item, context_item in github_pairs:
        token_text = token_item[2]
        role = re.sub(r"[-_]", "_", context_item[2]).upper()
        emit(
            github_detector,
            "GitHub Token Pair",
            f"{_redact(token_text)} in {role}",
            (token_text, role),
            token_item[1],
            (token_item[1], context_item[1]),
            (_span(token_item),),
            (match_sha256(token_item[3]),),
        )

    return findings, _CompositeCoverage(lines, hashes, spans)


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


def scan_assignments(text, stats=None):
    """Keyword=value hits, including unquoted values, gated by entropy."""
    findings = []
    detector = "assignment"

    def reject(reason):
        if stats is not None:
            stats.rejection(detector, reason)

    for m in _ASSIGNMENT_RE.finditer(text):
        if stats is not None:
            stats.candidate(detector)
        bare = m.group("bare")
        lower = bare.lower()
        if lower in _ASSIGNMENT_IGNORE_VALUES:
            reject("placeholder-value")
            continue
        if lower.startswith(_ASSIGNMENT_IGNORE_PREFIXES):
            reject("code-reference")
            continue
        if bare.isdigit():
            reject("numeric-value")
            continue
        if set(bare) == {"x"} or set(bare) == {"*"}:
            reject("masked-value")
            continue
        if (not any(ch.isdigit() for ch in bare)
                and (_CAMEL_IDENTIFIER_RE.match(bare) or _DOTTED_IDENTIFIER_RE.match(bare))):
            reject("identifier")
            continue  # getElementById / config.password, not a literal secret
        if text[m.end():m.end() + 1] == "(":
            reject("function-call")
            continue  # function call, not a literal value
        # Context is already strong (keyword = value), so do not require
        # multiple character classes here; just require secret-like entropy.
        if shannon_entropy(bare) < entropy_threshold(bare):
            reject("below-entropy-threshold")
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


def scan_entropy(text, stats=None):
    """Return findings for high-entropy quoted strings not caught elsewhere."""
    findings = []
    detector = "entropy"

    def reject(reason):
        if stats is not None:
            stats.rejection(detector, reason)

    for m in CANDIDATE_RE.finditer(text):
        if stats is not None:
            stats.candidate(detector)
        candidate = m.group(1)
        if _PATH_LIKE_RE.search(candidate):
            reject("path-like")
            continue  # file/module path, not a secret
        if _INTEGRITY_HASH_RE.match(candidate):
            reject("integrity-hash")
            continue  # SRI integrity hash, not a secret
        if _UUID_RE.match(candidate):
            reject("uuid")
            continue  # identifier, not a credential
        is_hex = bool(_HEX_RE.match(candidate))
        is_base32 = bool(_BASE32_RE.match(candidate))
        if not is_hex and not is_base32:
            # Plain words/identifiers/paths have neither digits nor secret-ish
            # symbols; random tokens almost always do. This is what keeps
            # "Content-Type", "getElementById" and "America/Los_Angeles" quiet.
            if (not any(ch.isdigit() for ch in candidate)
                    and not (set(candidate) & _SECRET_SYMBOLS)):
                reject("no-digit-no-symbol")
                continue
        if is_hex and _CHECKSUM_CONTEXT_RE.search(text[max(0, m.start() - 48):m.start()]):
            reject("checksum-context")
            continue  # sha1/sha256/etag/commit-id style digest
        # Random secrets mix character classes; a long lowercase word does not.
        # Without this, alphabet-aware thresholds flag things like
        # "abcdefghijklmnopqrst" (all unique, one class).
        if _character_classes(candidate) < 2:
            reject("single-character-class")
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
        else:
            reject("below-threshold")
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


def _decoded_candidates(text, stats=None):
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
            if stats is not None:
                stats.candidate("decoding")
                stats.rejection("decoding", "unchanged-or-empty")
            continue
        if (_printable_ratio(decoded) < 0.5
                and not _PRINTABLE_RUN_RE.search(decoded)):
            if stats is not None:
                stats.candidate("decoding")
                stats.rejection("decoding", "binary-payload")
            continue  # binary payload with no intact text run at all
        yield name, offset, decoded


def _scan_layers(text, stats=None):
    """Run the direct layers on a text blob, dedupe per line.

    Composite pairing runs first and supersedes the single findings for its
    halves: a key ID that is part of a pair is reported once, as the pair,
    not again on its own. A pattern finding is superseded only when its span
    overlaps a paired half, so an unrelated secret sharing the line survives.
    The weaker assignment/entropy layers are deduped per line against the
    half lines, as they are against any pattern hit.

    Returns (findings, covered_hashes): the hashes are the single findings a
    composite replaced, so scan_decoded can suppress a decoded lone half.
    """
    composite_hits, coverage = scan_composites(text, stats=stats)
    pattern_hits = []
    for finding in scan_patterns(text, stats=stats):
        span = finding.pop("_span")
        if any(_overlaps(span, half) for half in coverage.spans):
            if stats is not None:
                stats.rejection(f"pattern:{finding['label']}", "superseded-by-composite")
            continue
        pattern_hits.append(finding)
    assignment_hits = scan_assignments(text, stats=stats)
    entropy_hits = scan_entropy(text, stats=stats)

    claimed_lines = set(coverage.lines)
    claimed_lines.update(f["line"] for f in pattern_hits)
    kept_assignments = []
    for finding in assignment_hits:
        if finding["line"] in claimed_lines:
            if stats is not None:
                stats.rejection("assignment", "deduped-line")
        else:
            kept_assignments.append(finding)
    assignment_hits = kept_assignments
    claimed_lines |= {f["line"] for f in assignment_hits}
    kept_entropy = []
    for finding in entropy_hits:
        if finding["line"] in claimed_lines:
            if stats is not None:
                stats.rejection("entropy", "deduped-line")
        else:
            kept_entropy.append(finding)
    entropy_hits = kept_entropy

    return (
        composite_hits + pattern_hits + assignment_hits + entropy_hits,
        coverage.hashes,
    )


def _scan_decoded_content(decoded):
    """Scan a decoded blob; mostly-binary blobs contribute only printable runs.

    A whole-blob printable-ratio filter would drop an intact ASCII key padded
    with a few NUL bytes, so binary data is split into printable runs instead.

    Entropy-only hits are deliberately dropped here: decoded content is
    opaque by nature and the entropy heuristic on it is a false-positive
    surface (e.g. a base64 JSON id field), while pattern and assignment hits
    keep the strong signals.

    No stats collector is passed to the inner layers on purpose: all work
    performed while rescanning decoded content belongs to the `decoding`
    detector, so inner detectors are never credited with candidates whose
    findings are booked to decoding.
    """
    if _printable_ratio(decoded) >= _DECODE_PRINTABLE_RATIO:
        contents = [decoded]
    else:
        # Scan each printable run on its own: joining runs would fabricate
        # adjacency across the binary bytes between them.
        contents = [run for run in _PRINTABLE_RUN_RE.findall(decoded) if run.strip()]
    found = []
    for content in contents:
        layer_findings, _covered = _scan_layers(content)
        found.extend(f for f in layer_findings if f["layer"] != "entropy")
    return found


def scan_decoded(text, direct_findings, covered_hashes=(), stats=None):
    """Rescan base64/hex/percent-decoded content, bounded (TW-I1).

    Breadth-first so the shallowest encoding wins, deduped by secret identity
    against direct findings and against itself. `covered_hashes` are the single
    findings already folded into a composite, so a decoded lone half of a
    reported pair does not reappear. The attempt budget is charged only for
    unique content, in document order, and an oversized decode is truncated
    to the remaining budget (never dropped whole).

    Stats: every candidate ends in exactly one outcome. A decode that yields
    findings counts one candidate per finding; one that yields none counts one
    candidate plus a rejection (truncated, duplicate-finding or no-finding).
    """
    direct_hashes = {f["match_sha256"] for f in direct_findings}
    direct_hashes.update(covered_hashes)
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
            if stats is not None:
                stats.candidate("decoding")
                stats.rejection("decoding", "depth-limit")
            continue
        for name, offset, decoded in _decoded_candidates(content, stats=stats):
            if decoded in seen_content:
                if stats is not None:
                    stats.candidate("decoding")
                    stats.rejection("decoding", "duplicate-content")
                continue  # duplicates cost nothing
            seen_content.add(decoded)
            attempts += 1
            if attempts > _DECODE_MAX_CANDIDATES:
                if stats is not None:
                    stats.candidate("decoding")
                    stats.rejection("decoding", "attempt-budget")
                return findings
            remaining = _DECODE_MAX_TOTAL - total_decoded
            if remaining < _DECODE_MIN_LEN:
                if stats is not None:
                    stats.candidate("decoding")
                    stats.rejection("decoding", "byte-budget")
                return findings
            truncated = len(decoded) > remaining
            if truncated:
                decoded = decoded[:remaining]
            total_decoded += len(decoded)
            new_chain = chain + (name,)
            line = outer_line
            if line is None:
                line = text.count("\n", 0, offset) + 1
            new_findings = 0
            duplicates = 0
            for f in _scan_decoded_content(decoded):
                if f["match_sha256"] in direct_hashes or f["match_sha256"] in emitted:
                    duplicates += 1
                    continue
                inner = dict(f)
                inner["label"] = f"{f['label']} [decoded: {'->'.join(new_chain)}]"
                inner["line"] = line
                emitted.add(f["match_sha256"])
                findings.append(inner)
                new_findings += 1
                if len(findings) >= _DECODE_MAX_FINDINGS:
                    break
            if stats is not None:
                if new_findings:
                    # Each emitted finding is one candidate's outcome; a
                    # truncated or capped decode adds no extra rejection.
                    stats.candidate("decoding", new_findings)
                else:
                    stats.candidate("decoding")
                    stats.rejection(
                        "decoding",
                        "truncated" if truncated
                        else ("duplicate-finding" if duplicates else "no-finding"),
                    )
            if len(findings) >= _DECODE_MAX_FINDINGS:
                return findings
            if truncated:
                return findings
            frontier.append((decoded, new_chain, depth + 1, line))
    return findings


def scan_text(text, stats=None):
    """Run all layers on a text blob, dedupe overlapping hits per line."""
    require_ruleset()
    direct, covered_hashes = _scan_layers(text, stats=stats)
    findings = direct + scan_decoded(text, direct, covered_hashes, stats=stats)
    if stats is not None:
        # Reported is counted from what survives this scan. Callers that
        # dedupe afterwards can end up with fewer findings than reported:
        # the history walker reports a repeated secret once, while each
        # unique blob was scanned (and counted) separately.
        for finding in findings:
            stats.report(finding)
    return findings

"""
ruleset.py — declarative, validated detection rules for tokenwatch

Rules are data, not code: tokenwatch/rules/core.json holds the original
pattern table and tokenwatch/rules/curated.json holds rules adapted from a
maintained public catalog. Provenance and licensing live in
tokenwatch/rules/PROVENANCE.md.

Every rule carries:
    id        stable lowercase identifier, unique across the ruleset
    label     human-readable name, unique (stats buckets are label-based)
    regex     the pattern, compiled here
    severity  high | medium | low (a formatting hint, not a gate)
    keywords  optional context words: a match only counts when one appears
              within KEYWORD_WINDOW characters of it
    allowlist optional reviewed exceptions: exact values or anchored regexes,
              each with a mandatory reason. A matching match is dropped.
    source    where the rule came from ("tokenwatch", "gitleaks", ...)

The whole ruleset is validated and compiled when this module is imported.
Invalid data is recorded in RULESET_ERROR rather than raised from the import
itself: the CLI must be able to *report* a broken ruleset (the `rules`
command), while every scan entry point calls require_ruleset() and raises the
error, so the scanner never runs with a partial or empty ruleset (fail
closed).
"""

import json
import re
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent / "rules"
DEFAULT_RULE_FILES = ("core.json", "curated.json")

SCHEMA_VERSION = 1

# Bounds: rule data is configuration, but it is still parsed by a security
# tool, so every field has a hard size limit and the total rule count is
# capped. Values are deliberately generous for real rules and small enough
# that a hostile file cannot exhaust memory.
MAX_RULES = 256
MAX_RULE_FILE_BYTES = 1024 * 1024
MAX_REGEX_LENGTH = 1024
MAX_ID_LENGTH = 64
MAX_LABEL_LENGTH = 120
MAX_SOURCE_LENGTH = 64
MAX_KEYWORDS = 16
MAX_KEYWORD_LENGTH = 64
MAX_ALLOWLIST_ENTRIES = 64
MAX_ALLOWLIST_VALUE_LENGTH = 512
MAX_REASON_LENGTH = 512

SEVERITIES = frozenset({"high", "medium", "low"})

# How far around a match a rule keyword may appear. Bounded so keyword
# gating stays linear per match regardless of input size.
KEYWORD_WINDOW = 64

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

_RULE_KEYS = frozenset(
    {"id", "label", "regex", "severity", "keywords", "allowlist", "source"})
_ALLOWLIST_KEYS = frozenset({"value", "regex", "reason"})
_TOP_LEVEL_KEYS = frozenset({"schema_version", "rules"})

# Distinguishes an absent optional field from an explicit null, so a
# `"keywords": null` is a type error instead of silently meaning "none".
_MISSING = object()


def _optional(raw, key):
    return raw.get(key, _MISSING)


class RuleDataError(ValueError):
    """Rule data is invalid. Callers fail closed instead of scanning partially."""


class AllowlistEntry:
    """One reviewed exception for a rule.

    `value` entries compare the whole matched text exactly; `regex` entries
    must fullmatch the whole matched text (anchored by construction, so a
    broad regex cannot silently suppress more than it was reviewed for).
    """

    __slots__ = ("value", "regex", "reason")

    def __init__(self, value=None, regex=None, reason=""):
        self.value = value
        self.regex = regex
        self.reason = reason

    def matches(self, matched_text):
        if self.value is not None:
            return matched_text == self.value
        return self.regex.fullmatch(matched_text) is not None

    def describe(self):
        return self.value if self.value is not None else f"/{self.regex.pattern}/"


class Rule:
    """One validated, compiled rule. Immutable by convention after loading."""

    __slots__ = ("id", "label", "regex", "severity", "keywords", "allowlist",
                 "source")

    def __init__(self, rule_id, label, regex, severity, keywords, allowlist,
                 source):
        self.id = rule_id
        self.label = label
        self.regex = regex
        self.severity = severity
        self.keywords = keywords
        self.allowlist = allowlist
        self.source = source

    def keyword_context_ok(self, text, start, end):
        """True when the rule has no keywords or one appears near the match.

        The window is capped at KEYWORD_WINDOW characters on each side so the
        check costs O(1) per match, independent of the scanned text size.
        Keywords are lowercased at load time.
        """
        if not self.keywords:
            return True
        window = text[max(0, start - KEYWORD_WINDOW):end + KEYWORD_WINDOW].lower()
        return any(keyword in window for keyword in self.keywords)

    def is_allowlisted(self, matched_text):
        return any(entry.matches(matched_text) for entry in self.allowlist)


class Ruleset:
    """An ordered, validated collection of rules with id lookup."""

    def __init__(self, rules):
        self.rules = tuple(rules)
        self.by_id = {rule.id: rule for rule in self.rules}

    def sources(self):
        counts = {}
        for rule in self.rules:
            counts[rule.source] = counts.get(rule.source, 0) + 1
        return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _fail(where, message):
    raise RuleDataError(f"{where}: {message}")


def _reject_unknown_keys(raw, allowed, where):
    unknown = sorted(set(raw) - allowed)
    if unknown:
        _fail(where, f"unknown field(s): {', '.join(unknown)}")


def _require_str(raw, key, where, max_length, allow_empty=False):
    value = raw.get(key)
    if not isinstance(value, str):
        _fail(where, f"'{key}' must be a string, got {type(value).__name__}")
    if not allow_empty and not value.strip():
        _fail(where, f"'{key}' must not be empty")
    if len(value) > max_length:
        _fail(where, f"'{key}' is {len(value)} characters (max {max_length})")
    return value


def _compile_regex(source, where, what="regex"):
    try:
        return re.compile(source)
    except re.error as exc:
        _fail(where, f"{what} does not compile: {exc}")


def _compile_rule_regex(source, where):
    """Compile a rule regex and reject patterns that can match nothing.

    A zero-width match would be reported at every input position, making a
    scan quadratic (line numbers are counted per match) and unbounded in
    findings, so such a rule is invalid data rather than a slow rule.
    """
    compiled = _compile_regex(source, where)
    for probe in ("", "x0"):
        for match in compiled.finditer(probe):
            if match.start() == match.end():
                _fail(where, "regex can match the empty string (zero-width "
                             "match); scanning it would be quadratic")
    return compiled


def _parse_keywords(raw_keywords, where):
    if raw_keywords is _MISSING:
        return ()
    if not isinstance(raw_keywords, list):
        _fail(where, "'keywords' must be a list of strings")
    if len(raw_keywords) > MAX_KEYWORDS:
        _fail(where, f"'keywords' has {len(raw_keywords)} entries "
                    f"(max {MAX_KEYWORDS})")
    keywords = []
    for index, keyword in enumerate(raw_keywords):
        if not isinstance(keyword, str) or not keyword.strip():
            _fail(where, f"keywords[{index}] must be a non-empty string")
        if len(keyword) > MAX_KEYWORD_LENGTH:
            _fail(where, f"keywords[{index}] is {len(keyword)} characters "
                        f"(max {MAX_KEYWORD_LENGTH})")
        lowered = keyword.lower()
        if lowered not in keywords:
            keywords.append(lowered)
    return tuple(keywords)


def _parse_allowlist(raw_entries, where):
    if raw_entries is _MISSING:
        return ()
    if not isinstance(raw_entries, list):
        _fail(where, "'allowlist' must be a list")
    if len(raw_entries) > MAX_ALLOWLIST_ENTRIES:
        _fail(where, f"'allowlist' has {len(raw_entries)} entries "
                    f"(max {MAX_ALLOWLIST_ENTRIES})")
    entries = []
    for index, raw in enumerate(raw_entries):
        entry_where = f"{where}.allowlist[{index}]"
        if not isinstance(raw, dict):
            _fail(entry_where, "allowlist entry must be an object")
        _reject_unknown_keys(raw, _ALLOWLIST_KEYS, entry_where)
        # Mandatory reason: an allowlist entry without one is unreviewable.
        reason = _require_str(raw, "reason", entry_where, MAX_REASON_LENGTH)
        has_value = "value" in raw
        has_regex = "regex" in raw
        if has_value == has_regex:
            _fail(entry_where, "exactly one of 'value' or 'regex' is required")
        if has_value:
            value = _require_str(
                raw, "value", entry_where, MAX_ALLOWLIST_VALUE_LENGTH)
            entries.append(AllowlistEntry(value=value, reason=reason))
        else:
            source = _require_str(raw, "regex", entry_where, MAX_REGEX_LENGTH)
            entries.append(AllowlistEntry(
                regex=_compile_regex(source, entry_where, "allowlist regex"),
                reason=reason,
            ))
    return tuple(entries)


def _parse_rule(raw, where, seen_ids, seen_labels):
    if not isinstance(raw, dict):
        _fail(where, "rule must be an object")
    _reject_unknown_keys(raw, _RULE_KEYS, where)

    rule_id = _require_str(raw, "id", where, MAX_ID_LENGTH)
    # fullmatch, not match: `$` accepts a trailing newline, so "id\n" would
    # otherwise pass as a valid id.
    if not _ID_RE.fullmatch(rule_id):
        _fail(where, f"id {rule_id!r} must match {_ID_RE.pattern}")
    if rule_id in seen_ids:
        _fail(where, f"duplicate rule id {rule_id!r}")

    label = _require_str(raw, "label", where, MAX_LABEL_LENGTH)
    if label in seen_labels:
        # Stats detector keys are pattern:<label>, so duplicate labels would
        # silently merge two detectors' counters.
        _fail(where, f"duplicate rule label {label!r}")

    severity = _require_str(raw, "severity", where, 16)
    if severity not in SEVERITIES:
        _fail(where, f"severity {severity!r} must be one of "
                    f"{sorted(SEVERITIES)}")

    source = _require_str(raw, "source", where, MAX_SOURCE_LENGTH)

    regex_source = _require_str(raw, "regex", where, MAX_REGEX_LENGTH)
    compiled = _compile_rule_regex(regex_source, where)

    keywords = _parse_keywords(_optional(raw, "keywords"), where)
    allowlist = _parse_allowlist(_optional(raw, "allowlist"), where)

    seen_ids.add(rule_id)
    seen_labels.add(label)
    return Rule(rule_id, label, compiled, severity, keywords, allowlist, source)


def _read_rule_file(path):
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_RULE_FILE_BYTES + 1)
    except OSError as exc:
        raise RuleDataError(f"{path}: cannot read rule file: {exc}") from exc
    if len(data) > MAX_RULE_FILE_BYTES:
        raise RuleDataError(
            f"{path}: rule file exceeds {MAX_RULE_FILE_BYTES} bytes")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuleDataError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise RuleDataError(f"{path}: top level must be an object")
    unknown = sorted(set(document) - _TOP_LEVEL_KEYS)
    if unknown:
        raise RuleDataError(
            f"{path}: unknown top-level field(s): {', '.join(unknown)}")
    # bool is an int subclass; version must be the integer 1, not true.
    if type(document.get("schema_version")) is not int \
            or document["schema_version"] != SCHEMA_VERSION:
        raise RuleDataError(f"{path}: schema_version must be {SCHEMA_VERSION}")
    raw_rules = document.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleDataError(f"{path}: 'rules' must be a list")
    if not raw_rules:
        raise RuleDataError(f"{path}: 'rules' must not be empty")
    return raw_rules


def load_ruleset(paths=None):
    """Load, validate and compile rule files.

    paths defaults to the two shipped files. Raises RuleDataError on the
    first problem (unreadable file, bad JSON, wrong types, duplicate id or
    label, regex that does not compile, oversized field, too many rules).
    """
    if paths is None:
        paths = [RULES_DIR / name for name in DEFAULT_RULE_FILES]
    elif isinstance(paths, (str, Path)):
        paths = [paths]

    rules = []
    seen_ids = set()
    seen_labels = set()
    for path in paths:
        path = Path(path)
        raw_rules = _read_rule_file(path)
        for index, raw in enumerate(raw_rules):
            rules.append(_parse_rule(
                raw, f"{path.name} rules[{index}]", seen_ids, seen_labels))
            if len(rules) > MAX_RULES:
                raise RuleDataError(
                    f"ruleset has more than {MAX_RULES} rules (cap reached)")
    if not rules:
        raise RuleDataError("ruleset contains no rules")
    return Ruleset(rules)


# Loaded once at import. A broken ruleset is recorded, not raised here: the
# `rules` command must be able to report it, and every scan entry point calls
# require_ruleset() so nothing runs with an empty or partial ruleset.
RULESET = None
RULES = ()
RULES_BY_ID = {}
RULESET_ERROR = None
try:
    RULESET = load_ruleset()
except RuleDataError as exc:
    RULESET_ERROR = exc
else:
    RULES = RULESET.rules
    RULES_BY_ID = RULESET.by_id


def require_ruleset():
    """Return the loaded ruleset, or raise the recorded load failure."""
    if RULESET_ERROR is not None:
        raise RuleDataError(str(RULESET_ERROR))
    return RULESET

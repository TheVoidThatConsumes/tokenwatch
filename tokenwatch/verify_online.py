"""
verify_online.py — opt-in online verification of detected credentials (TW-I4)

`tokenwatch verify-online <path> --yes` checks whether credentials that the
offline scanner already detected are still live, by asking the credential's
issuer. It is the only part of tokenwatch that makes network calls, and it
never runs implicitly: the command AND the --yes acknowledgement are required,
because each detected secret is sent to the issuer it belongs to.

Safety properties:
  * Only working-tree candidates are checked. `--history` is not supported:
    verification targets what is in front of you now, and old history blobs
    would multiply the secrets sent over the wire.
  * A secret is only ever sent to the documented issuer endpoint of its
    provider (the fixed table below) over HTTPS. Redirects are refused and
    environment proxies are disabled, so a secret cannot be routed to another
    host.
  * Secrets are never printed or logged. Output reuses scanner_core's
    redaction, issuer-supplied text is allowlisted or scrubbed, and the raw
    value only lives in memory for the duration of a check.
  * Every socket operation has a timeout (DNS resolution is not bounded by
    it). Results are limited to valid / invalid / unknown / error.
  * Exit code 1 when any credential is invalid (like a finding), 0 when none
    is, 2 for a refused or unusable invocation.

Adding a provider is one entry in PROVIDERS (endpoint, labels, token patterns,
check function).

Zero third-party dependencies: the standard library only (urllib).
"""

import json
import math
import sys
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Callable, NamedTuple, Optional

try:
    from tokenwatch.file_walker import read_regular_file, scan_directory
    from tokenwatch.scanner_core import (
        PATTERNS, _redact as redact, decode_bytes, match_sha256,
    )
except ImportError:  # script-dir layout (python tokenwatch/main.py)
    from file_walker import read_regular_file, scan_directory
    from scanner_core import (
        PATTERNS, _redact as redact, decode_bytes, match_sha256,
    )

# ---------------------------------------------------------------------------
# Result vocabulary
# ---------------------------------------------------------------------------

VALID = "valid"        # the issuer accepted the credential
INVALID = "invalid"    # the issuer explicitly rejected it
UNKNOWN = "unknown"    # could not decide (unsupported type, rate limit, ...)
ERROR = "error"        # the check itself failed (timeout, redirect, ...)
STATUSES = (VALID, INVALID, UNKNOWN, ERROR)

DEFAULT_TIMEOUT = 10.0      # seconds per socket operation (DNS is unbounded)
DEFAULT_MAX_CHECKS = 50     # requests per run; dedupe already collapses repeats
MAX_RESPONSE_BYTES = 64 * 1024  # never read an unbounded issuer response


class VerificationNetworkError(Exception):
    """The check could not complete (timeout, DNS, TLS, refused redirect)."""


# ---------------------------------------------------------------------------
# HTTP layer (stdlib urllib, imported lazily so importing this module never
# touches the network stack)
# ---------------------------------------------------------------------------

_OPENER = None


def _build_opener():
    """Return a urllib opener that refuses redirects and ignores proxies.

    A redirect could carry the Authorization header (and therefore the
    secret) to a different host, so the redirect handler is replaced with one
    that returns None: urllib then surfaces the 3xx as an HTTPError instead of
    following it. Environment proxies are disabled for the same reason.
    Cached after first use.
    """
    global _OPENER
    if _OPENER is None:
        import urllib.request

        class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        _OPENER = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _RefuseRedirects(),
        )
    return _OPENER


def _request_secrets(headers, data):
    """Credential-bearing values a request carries, for scrubbing error text.

    Only used to make sure they never appear in output; never printed itself.
    """
    values = []
    for value in (headers or {}).values():
        text = str(value)
        values.append(text)
        values.extend(text.split())
    if data:
        try:
            fields = urllib.parse.parse_qs(data.decode("ascii", "replace"))
        except Exception:
            fields = {}
        for items in fields.values():
            values.extend(items)
    return tuple(value for value in values if value and len(value) >= 8)


def _scrub(text, secrets):
    """Make exception/issuer text safe to print.

    Collapses whitespace (so it cannot forge output lines), replaces any
    request credential (raw or URL-encoded) with its redacted form, and caps
    the length. This is defense in depth: output should never include
    input-derived text at all.
    """
    text = " ".join(str(text).split())
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, redact(secret))
        encoded = urllib.parse.quote(secret, safe="")
        if encoded != secret and encoded in text:
            text = text.replace(encoded, redact(secret))
    return text[:200]


def _http(url, *, method="GET", headers=None, data=None, timeout=DEFAULT_TIMEOUT):
    """Send exactly one request and return (status, body).

    Redirects are never followed: a 3xx is raised as a network error after
    the fact, and the opener above already refuses to re-send the request.
    Raises VerificationNetworkError on any transport failure.
    """
    import urllib.error
    import urllib.request

    # SSRF guard: only the documented issuer endpoints may ever be contacted,
    # even if a future refactor passes a different URL. The message never
    # echoes the URL.
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("refusing to send a request to a non-allowlisted endpoint")

    request = urllib.request.Request(
        url, data=data, headers=headers or {}, method=method,
    )
    try:
        with _build_opener().open(request, timeout=timeout) as response:
            status = getattr(response, "status", None) or response.getcode()
            body = response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            body = exc.read(MAX_RESPONSE_BYTES)
        except Exception:  # a broken error body must not mask the status
            body = b""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = _scrub(
            getattr(exc, "reason", exc), _request_secrets(headers, data),
        )
        raise VerificationNetworkError(f"request failed: {reason}") from exc
    if 300 <= status < 400:
        # Should be unreachable with _RefuseRedirects, kept as a second lock.
        raise VerificationNetworkError(
            f"redirect refused (HTTP {status}); secret not sent to another host"
        )
    return status, body


# ---------------------------------------------------------------------------
# Provider checks
# ---------------------------------------------------------------------------

_SLACK_INVALID_ERRORS = frozenset({
    "invalid_auth", "not_authed", "invalid_token", "token_revoked",
    "token_expired", "account_inactive",
})

# Slack's `error` field is issuer-controlled and could echo the token back.
# Only these known codes are ever printed; everything else is reported with a
# fixed string. Classification still uses the raw value, but display never
# includes anything outside this allowlist.
_SLACK_SAFE_ERRORS = _SLACK_INVALID_ERRORS | frozenset({
    "ratelimited", "missing_scope", "request_timeout", "fatal_error",
    "internal_error", "invalid_arguments", "invalid_array_arg",
    "invalid_charset", "invalid_form_data", "invalid_post_type",
    "method_deprecated", "not_allowed_token_type", "not_in_channel",
    "service_unavailable", "team_disabled", "two_factor_setup_required",
})


def _check_github(token, timeout):
    """GET https://api.github.com/user with the token (read-only)."""
    status, _body = _http(
        "https://api.github.com/user",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "tokenwatch",
        },
        timeout=timeout,
    )
    if status == 200:
        return VALID, "token accepted by api.github.com"
    if status == 401:
        return INVALID, "token rejected by api.github.com (HTTP 401)"
    if status in (403, 429):
        return UNKNOWN, (
            f"api.github.com would not judge the token (HTTP {status}; "
            f"possibly rate limited)"
        )
    return UNKNOWN, f"unexpected response from api.github.com (HTTP {status})"


def _check_slack(token, timeout):
    """POST https://slack.com/api/auth.test with the token."""
    payload = urllib.parse.urlencode({"token": token}).encode("ascii")
    status, body = _http(
        "https://slack.com/api/auth.test",
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=payload,
        timeout=timeout,
    )
    if status != 200:
        return UNKNOWN, f"unexpected response from slack.com (HTTP {status})"
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return UNKNOWN, "slack.com returned an unparseable response"
    if not isinstance(data, dict):
        return UNKNOWN, "slack.com returned an unexpected response shape"
    if data.get("ok") is True:
        return VALID, "token accepted by slack.com auth.test"
    error = data.get("error")
    if not isinstance(error, str) or error not in _SLACK_SAFE_ERRORS:
        return UNKNOWN, "slack.com did not confirm the token (unrecognized error code)"
    if error in _SLACK_INVALID_ERRORS:
        return INVALID, f"token rejected by slack.com ({error})"
    if error == "ratelimited":
        return UNKNOWN, "slack.com rate limited the check; try again later"
    return UNKNOWN, f"slack.com did not confirm the token ({error})"


def _check_stripe(token, timeout):
    """GET https://api.stripe.com/v1/balance with the key (read-only)."""
    status, _body = _http(
        "https://api.stripe.com/v1/balance",
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "tokenwatch",
        },
        timeout=timeout,
    )
    if status == 200:
        return VALID, "key accepted by api.stripe.com"
    if status == 401:
        return INVALID, "key rejected by api.stripe.com (HTTP 401)"
    if status == 429:
        return UNKNOWN, "api.stripe.com rate limited the check; try again later"
    return UNKNOWN, f"unexpected response from api.stripe.com (HTTP {status})"


# ---------------------------------------------------------------------------
# Provider table: adding a provider is one entry here.
# ---------------------------------------------------------------------------

class Provider(NamedTuple):
    name: str          # short label used in output
    endpoint: str      # documented issuer endpoint (never user-supplied)
    labels: tuple      # scanner finding labels that identify this provider
    token_patterns: tuple  # how to recover the raw value from the source line
    check: Callable    # (raw_secret, timeout) -> (status, detail)


_PATTERNS_BY_LABEL = {label: pattern for label, pattern, _severity in PATTERNS}


def _pattern(label):
    return _PATTERNS_BY_LABEL[label]


_GITHUB_TOKEN_LABELS = (
    "GitHub Personal Access Token",
    "GitHub Fine-grained Personal Access Token",
    "GitHub Server-to-Server Token",
    "GitHub OAuth / App Token",
)

PROVIDERS = (
    Provider(
        name="github",
        endpoint="GET https://api.github.com/user",
        labels=_GITHUB_TOKEN_LABELS + ("GitHub Token Pair",),
        token_patterns=tuple(_pattern(label) for label in _GITHUB_TOKEN_LABELS),
        check=_check_github,
    ),
    Provider(
        name="slack",
        endpoint="POST https://slack.com/api/auth.test",
        labels=("Slack Token",),
        token_patterns=(_pattern("Slack Token"),),
        check=_check_slack,
    ),
    Provider(
        name="stripe",
        endpoint="GET https://api.stripe.com/v1/balance",
        labels=("Stripe Live Secret Key",),
        token_patterns=(_pattern("Stripe Live Secret Key"),),
        check=_check_stripe,
    ),
)

# Hosts _http may contact: exactly the issuer hosts in the table above. Adding
# a provider entry extends this automatically; nothing else can ever be sent a
# secret.
ALLOWED_HOSTS = frozenset(
    urllib.parse.urlsplit(provider.endpoint.split(" ", 1)[1]).hostname
    for provider in PROVIDERS
)


def provider_for_label(label):
    """Return the Provider for a scanner finding label, or None."""
    base = label.split(" [decoded: ")[0]
    for provider in PROVIDERS:
        if base in provider.labels:
            return provider
    return None


# ---------------------------------------------------------------------------
# Candidate collection (reuses the offline scanner, working tree only)
# ---------------------------------------------------------------------------

class Candidate(NamedTuple):
    provider: Optional[Provider]  # None: no online check defined for the type
    secret: Optional[str]         # raw secret (never printed) or None
    finding: dict


def _file_lines(root, rel, cache):
    """Decoded lines of a scanned file, cached; None if unreadable."""
    if rel not in cache:
        data, _size = read_regular_file(Path(root) / rel)
        cache[rel] = None if data is None else decode_bytes(data).splitlines()
    return cache[rel]


def _is_suppressed(finding, root, cache):
    """Same '# tokenwatch: ignore' rule as the offline scan."""
    lines = _file_lines(root, finding.get("file"), cache)
    if lines is None:
        return False
    try:
        return "# tokenwatch: ignore" in lines[finding["line"] - 1]
    except IndexError:
        return False


def _recover_secret(provider, line_text, finding):
    """Recover the raw secret a finding points at, or None.

    The scanner only stores a redacted match, so the raw value is recovered
    from the source line with the provider's own scanner patterns, then bound
    to the finding by its stable match hash (or, for composite findings, by
    the redacted display). Ambiguity yields None: a value that cannot be
    identified exactly is never sent.
    """
    raws = []
    for pattern in provider.token_patterns:
        for match in pattern.finditer(line_text):
            raw = match.group(0)
            if raw not in raws:
                raws.append(raw)
    if not raws:
        return None
    identity = finding.get("match_sha256")
    if identity:
        exact = [raw for raw in raws if match_sha256(raw) == identity]
        if len(exact) == 1:
            return exact[0]
    display = finding.get("match") or ""
    redacted = [raw for raw in raws if redact(raw) in display]
    if len(redacted) == 1:
        return redacted[0]
    return None


def collect_candidates(root):
    """Scan root (working tree only) and return (candidates, warnings).

    Every finding becomes a Candidate: known providers carry a recoverable
    raw secret (or None), unsupported credential types carry provider None
    and are never sent anywhere.
    """
    warnings = []

    def on_skip(rel, reason):
        warnings.append(f"{rel.as_posix()}: skipped ({reason})")

    findings = scan_directory(root, on_skip=on_skip)
    lines_cache = {}
    seen = set()
    candidates = []
    for finding in findings:
        if finding.get("layer") == "coverage":
            continue
        if _is_suppressed(finding, root, lines_cache):
            continue
        provider = provider_for_label(finding["label"])
        if provider is None:
            candidates.append(Candidate(None, None, finding))
            continue
        lines = _file_lines(root, finding.get("file"), lines_cache)
        secret = None
        if lines is not None:
            try:
                line_text = lines[finding["line"] - 1]
            except IndexError:
                line_text = ""
            secret = _recover_secret(provider, line_text, finding)
        if secret is not None:
            key = (provider.name, secret)
            if key in seen:
                continue
            seen.add(key)
        candidates.append(Candidate(provider, secret, finding))
    return candidates, warnings


# ---------------------------------------------------------------------------
# Verification run
# ---------------------------------------------------------------------------

class VerificationResult(NamedTuple):
    provider: str
    status: str
    detail: str
    label: str
    file: str
    line: int
    display: str


def _verify_candidate(candidate, timeout, checked, max_checks):
    """Check one candidate. Returns (result, was_sent)."""
    finding = candidate.finding
    provider = candidate.provider
    if provider is None:
        return VerificationResult(
            "unsupported", UNKNOWN,
            "no online check defined for this credential type (not sent)",
            finding["label"], finding.get("file", "?"), finding.get("line", 0),
            finding.get("match") or "",
        ), False
    if candidate.secret is None:
        return VerificationResult(
            provider.name, UNKNOWN,
            "credential value could not be recovered from the source line "
            "(decoded or reformatted); not sent",
            finding["label"], finding.get("file", "?"), finding.get("line", 0),
            finding.get("match") or "",
        ), False
    if checked >= max_checks:
        return VerificationResult(
            provider.name, UNKNOWN,
            f"check limit ({max_checks}) reached; not sent",
            finding["label"], finding.get("file", "?"), finding.get("line", 0),
            finding.get("match") or redact(candidate.secret),
        ), False
    try:
        status, detail = provider.check(candidate.secret, timeout)
    except VerificationNetworkError as exc:
        status, detail = ERROR, str(exc)
    except Exception as exc:  # never leak a traceback (or a secret) per check
        status, detail = ERROR, f"unexpected error: {type(exc).__name__}"
    return VerificationResult(
        provider.name, status, detail,
        finding["label"], finding.get("file", "?"), finding.get("line", 0),
        finding.get("match") or redact(candidate.secret),
    ), True


def run_verification(path, *, acknowledged=False, timeout=DEFAULT_TIMEOUT,
                     max_checks=DEFAULT_MAX_CHECKS, out=None, err=None):
    """Run the opt-in online verification. Returns the process exit code."""
    out = out or sys.stdout
    err = err or sys.stderr

    if not acknowledged:
        print("tokenwatch verify-online: refusing to run without acknowledgement.",
              file=err)
        print("This command sends every detected credential to its issuer over "
              "the network.", file=err)
        print("Re-run with --yes to acknowledge and continue.", file=err)
        return 2

    root = Path(path)
    if not root.exists():
        print(f"tokenwatch verify-online: error: path does not exist: {path}",
              file=err)
        return 2
    if not root.is_dir():
        print(f"tokenwatch verify-online: error: path is not a directory: {path}",
              file=err)
        return 2
    if not math.isfinite(timeout) or timeout <= 0:
        print("tokenwatch verify-online: error: --timeout must be a finite "
              "positive number", file=err)
        return 2
    if max_checks < 0:
        print("tokenwatch verify-online: error: --max-checks must be zero or "
              "positive", file=err)
        return 2

    candidates, warnings = collect_candidates(root)
    for warning in warnings:
        print(f"tokenwatch verify-online: warning: {warning}", file=err)

    print(f"tokenwatch verify-online: checking detected credentials in {root}",
          file=out)
    print("  working tree only (--history is not supported)", file=out)
    print("  WARNING: each detected secret is sent to its issuer over the "
          "network.", file=out)
    print("  Results are valid/invalid/unknown/error; exit 1 only on invalid.",
          file=out)
    print(file=out)

    results = []
    checked = 0
    for candidate in candidates:
        result, sent = _verify_candidate(candidate, timeout, checked, max_checks)
        if sent:
            checked += 1
        results.append(result)
        print(
            f"  [{result.status.upper()}] {result.provider:11} "
            f"{result.file}:{result.line}  {result.display}  {result.detail}",
            file=out,
        )

    counts = Counter(result.status for result in results)
    print(file=out)
    print(
        f"tokenwatch verify-online: {counts[VALID]} valid, "
        f"{counts[INVALID]} invalid, {counts[UNKNOWN]} unknown, "
        f"{counts[ERROR]} error",
        file=out,
    )
    return 1 if counts[INVALID] else 0

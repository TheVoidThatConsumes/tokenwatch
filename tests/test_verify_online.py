"""Online verification command tests (TW-I4).

HTTP is always mocked: no test opens a socket. Dummy credentials come from
conftest (assembled from fragments) so this repository's self-scan never
flags its own fixtures.
"""

import io
import json
import subprocess
import sys
import urllib.error
import urllib.parse

import pytest

from conftest import AWS_KEY, GITHUB_PAT, REPO_ROOT, STRIPE_LIVE, run_cli

from tokenwatch import verify_online

# Fragments, deliberately not contiguous in source.
SLACK_TOKEN = "xox" + "b-" + "1234567890" + "-abcdefghij"


# ---------------------------------------------------------------------------
# Mocked HTTP plumbing
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status, body=b""):
        self.status = status
        self._body = body
        self.read_limits = []

    def read(self, limit=None):
        self.read_limits.append(limit)
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class RecordingBody:
    """File-like error body that records how much was requested."""

    def __init__(self, body=b""):
        self._body = body
        self.read_limits = []

    def read(self, limit=None):
        self.read_limits.append(limit)
        return self._body

    def close(self):
        pass


class FakeOpener:
    """Stands in for the urllib opener: records requests, never touches a socket."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        self.served = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        response = FakeResponse(*item)
        self.served.append(response)
        return response


def _use_opener(monkeypatch, *responses):
    opener = FakeOpener(responses)
    monkeypatch.setattr(verify_online, "_build_opener", lambda: opener)
    return opener


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _run(path, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    code = verify_online.run_verification(
        path, acknowledged=True, out=out, err=err, **kwargs,
    )
    return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# Provider results
# ---------------------------------------------------------------------------

def test_github_valid(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch, (200, b'{"login": "someone"}'))

    code, out, err = _run(tmp_path)

    assert code == 0
    assert "[VALID]" in out
    assert "github" in out
    assert len(opener.requests) == 1
    request, timeout = opener.requests[0]
    assert request.full_url == "https://api.github.com/user"
    assert request.get_method() == "GET"
    assert request.get_header("Authorization") == f"Bearer {GITHUB_PAT}"
    assert timeout == verify_online.DEFAULT_TIMEOUT
    assert GITHUB_PAT not in out + err


def test_github_invalid_exits_1(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, (401, b'{"message": "Bad credentials"}'))

    code, out, _err = _run(tmp_path)

    assert code == 1
    assert "[INVALID]" in out


def test_github_rate_limited_is_unknown_not_invalid(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, (403, b'{"message": "API rate limit exceeded"}'))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[UNKNOWN]" in out
    assert "[INVALID]" not in out


def test_slack_valid_posts_token_to_slack_only(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'slack = "{SLACK_TOKEN}"\n')
    opener = _use_opener(monkeypatch, (200, b'{"ok": true}'))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[VALID]" in out
    request, _timeout = opener.requests[0]
    assert request.full_url == "https://slack.com/api/auth.test"
    assert request.get_method() == "POST"
    assert urllib.parse.parse_qs(request.data.decode("ascii")) == {
        "token": [SLACK_TOKEN],
    }


def test_slack_invalid_exits_1(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'slack = "{SLACK_TOKEN}"\n')
    _use_opener(monkeypatch, (200, b'{"ok": false, "error": "invalid_auth"}'))

    code, out, _err = _run(tmp_path)

    assert code == 1
    assert "[INVALID]" in out
    assert "invalid_auth" in out


def test_slack_error_body_cannot_echo_the_token(tmp_path, monkeypatch):
    # Issuer-controlled text must never reach stdout: an error field carrying
    # the token is replaced by a fixed message.
    _write(tmp_path, "leak.py", f'slack = "{SLACK_TOKEN}"\n')
    body = json.dumps({"ok": False, "error": SLACK_TOKEN}).encode()
    _use_opener(monkeypatch, (200, body))

    code, out, err = _run(tmp_path)

    assert code == 0
    assert SLACK_TOKEN not in out + err
    assert "unrecognized error code" in out


def test_network_error_reason_cannot_echo_the_token(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(
        monkeypatch,
        urllib.error.URLError(OSError(f"connect failed for {GITHUB_PAT}")),
    )

    code, out, err = _run(tmp_path)

    assert code == 0
    assert GITHUB_PAT not in out + err
    assert "[ERROR]" in out
    assert "connect failed" in out


def test_stripe_valid(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'stripe = "{STRIPE_LIVE}"\n')
    opener = _use_opener(monkeypatch, (200, b'{"available": []}'))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[VALID]" in out
    request, _timeout = opener.requests[0]
    assert request.full_url == "https://api.stripe.com/v1/balance"
    assert request.get_header("Authorization") == f"Bearer {STRIPE_LIVE}"


def test_stripe_invalid_exits_1(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'stripe = "{STRIPE_LIVE}"\n')
    _use_opener(monkeypatch, (401, b'{"error": {}}'))

    code, out, _err = _run(tmp_path)

    assert code == 1
    assert "[INVALID]" in out


def test_unexpected_status_is_unknown(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, (500, b"oops"))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[UNKNOWN]" in out


def test_unsupported_provider_is_never_sent(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'aws = "{AWS_KEY}"\n')
    opener = _use_opener(monkeypatch)  # any request would pop from an empty list

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[UNKNOWN]" in out
    assert "no online check" in out
    assert opener.requests == []


def test_duplicate_secret_is_checked_once(tmp_path, monkeypatch):
    _write(tmp_path, "a.py", f'token = "{GITHUB_PAT}"\n')
    _write(tmp_path, "b.py", f'other = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch, (200, b"{}"))

    _run(tmp_path)

    assert len(opener.requests) == 1


def test_response_body_is_read_with_the_cap(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch, (200, b"{}"))

    _run(tmp_path)

    assert opener.served[0].read_limits == [verify_online.MAX_RESPONSE_BYTES]


def test_http_error_body_is_read_with_the_cap(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    body = RecordingBody()
    error = urllib.error.HTTPError(
        "https://api.github.com/user", 401, "Unauthorized", {}, body,
    )
    _use_opener(monkeypatch, error)

    code, out, _err = _run(tmp_path)

    assert code == 1
    assert "[INVALID]" in out
    assert body.read_limits == [verify_online.MAX_RESPONSE_BYTES]


# ---------------------------------------------------------------------------
# Suppression (decides whether a user-suppressed secret is sent)
# ---------------------------------------------------------------------------

def test_inline_ignore_is_not_sent(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"  # tokenwatch: ignore\n')
    opener = _use_opener(monkeypatch)

    code, _out, _err = _run(tmp_path)

    assert code == 0
    assert opener.requests == []


def test_tokenwatchignore_file_is_not_sent(tmp_path, monkeypatch):
    _write(tmp_path, ".tokenwatchignore", "leak.py\n")
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch)

    code, _out, _err = _run(tmp_path)

    assert code == 0
    assert opener.requests == []


def test_suppression_matches_offline_scan(tmp_path):
    from tokenwatch.main import is_suppressed

    _write(tmp_path, "ignored.py", f'token = "{GITHUB_PAT}"  # tokenwatch: ignore\n')
    _write(tmp_path, "plain.py", f'token = "{GITHUB_PAT}"\n')
    cache = {}
    for rel, expected in (("ignored.py", True), ("plain.py", False)):
        finding = {
            "file": rel, "line": 1, "label": "GitHub Personal Access Token",
            "severity": "high", "match": "x", "layer": "pattern",
        }
        assert verify_online._is_suppressed(finding, tmp_path, cache) is expected
        assert is_suppressed(finding, tmp_path) is expected


# ---------------------------------------------------------------------------
# Failure modes
# ---------------------------------------------------------------------------

def test_timeout_is_error_and_does_not_gate(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, TimeoutError("timed out"))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[ERROR]" in out
    assert "timed out" in out


def test_network_error_is_error(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, urllib.error.URLError(OSError("name resolution failed")))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[ERROR]" in out
    assert "name resolution failed" in out


def test_redirect_response_is_reported_as_error_without_retry(tmp_path, monkeypatch):
    # What this pins: _http maps a 3xx to an error after exactly one request.
    # The handler that prevents urllib from following the redirect is pinned
    # separately in test_real_opener_refuses_redirects.
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch, (302, b"moved"))

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[ERROR]" in out
    assert "redirect refused" in out
    # The 3xx was never followed: exactly one request left the process.
    assert len(opener.requests) == 1


def test_http_error_redirect_is_reported_as_error(tmp_path, monkeypatch):
    # Real urllib surfaces a refused redirect as HTTPError(302), not as a
    # normal response; both paths must end as "error", never followed.
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    error = urllib.error.HTTPError(
        "https://api.github.com/user", 302, "Found",
        {"Location": "https://evil.example"}, None,
    )
    opener = _use_opener(monkeypatch, error)

    code, out, _err = _run(tmp_path)

    assert code == 0
    assert "[ERROR]" in out
    assert "redirect refused" in out
    assert len(opener.requests) == 1


def test_real_opener_refuses_redirects():
    import urllib.request

    opener = verify_online._build_opener()
    redirectors = [
        h for h in opener.handlers
        if isinstance(h, urllib.request.HTTPRedirectHandler)
    ]
    assert redirectors
    request = urllib.request.Request("https://api.github.com/user")
    for handler in redirectors:
        assert handler.redirect_request(
            request, None, 302, "Found", {}, "https://evil.example",
        ) is None


def test_real_opener_ignores_proxy_environment(monkeypatch):
    import urllib.request

    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(key, "http://proxy.example:8080")
    # _build_opener caches; force a rebuild under the poisoned environment.
    monkeypatch.setattr(verify_online, "_OPENER", None)

    opener = verify_online._build_opener()
    proxies = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    # Without ProxyHandler({}) urllib would pick up the env vars above.
    assert all(not handler.proxies for handler in proxies)


def test_http_refuses_non_allowlisted_endpoints(monkeypatch):
    opener = _use_opener(monkeypatch)

    for url in (
        "http://api.github.com/user",          # plaintext
        "https://evil.example/steal",          # wrong host
        "https://api.github.com.evil.example/user",  # suffix trick
    ):
        with pytest.raises(ValueError):
            verify_online._http(url)

    assert opener.requests == []


def test_provider_endpoints_are_https_and_allowlisted():
    for provider in verify_online.PROVIDERS:
        _method, url = provider.endpoint.split(" ", 1)
        parsed = urllib.parse.urlsplit(url)
        assert parsed.scheme == "https"
        assert parsed.hostname in verify_online.ALLOWED_HOSTS


# ---------------------------------------------------------------------------
# Acknowledgement / invocation
# ---------------------------------------------------------------------------

def test_acknowledgement_missing_refuses_without_scanning(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch)
    out, err = io.StringIO(), io.StringIO()

    code = verify_online.run_verification(
        tmp_path, acknowledged=False, out=out, err=err,
    )

    assert code == 2
    assert "--yes" in err.getvalue()
    assert out.getvalue() == ""
    assert opener.requests == []


def test_cli_refuses_without_yes(tmp_path, capsys):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')

    code, out, err = run_cli(["verify-online", str(tmp_path)], capsys)

    assert code == 2
    assert "--yes" in err
    assert out == ""


def test_history_is_not_supported(tmp_path, capsys):
    code, _out, err = run_cli(
        ["verify-online", str(tmp_path), "--yes", "--history"], capsys,
    )
    assert code == 2
    assert "unrecognized arguments" in err


def test_cli_invalid_exit_code_and_no_secret_in_output(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    _use_opener(monkeypatch, (401, b"{}"))

    code, out, err = run_cli(["verify-online", str(tmp_path), "--yes"], capsys)

    assert code == 1
    assert "[INVALID]" in out
    assert GITHUB_PAT not in out + err
    assert "*" in out  # redacted display only


def test_custom_timeout_is_passed(tmp_path, monkeypatch):
    _write(tmp_path, "leak.py", f'token = "{GITHUB_PAT}"\n')
    opener = _use_opener(monkeypatch, (200, b"{}"))

    _run(tmp_path, timeout=3.5)

    assert opener.requests[0][1] == 3.5


def test_max_checks_limits_requests(tmp_path, monkeypatch):
    second = GITHUB_PAT[:-1] + "z"
    _write(tmp_path, "a.py", f'a = "{GITHUB_PAT}"\n')
    _write(tmp_path, "b.py", f'b = "{second}"\n')
    opener = _use_opener(monkeypatch, (200, b"{}"))

    code, out, _err = _run(tmp_path, max_checks=1)

    assert code == 0
    assert len(opener.requests) == 1
    assert "check limit" in out


def test_invalid_numeric_options_exit_2(tmp_path, monkeypatch):
    opener = _use_opener(monkeypatch)

    assert _run(tmp_path, max_checks=-1)[0] == 2
    assert opener.requests == []


@pytest.mark.parametrize(
    "value",
    [0, -1, float("nan"), float("inf"), float("-inf")],
    ids=["zero", "negative", "nan", "inf", "-inf"],
)
def test_invalid_timeout_exits_2(tmp_path, monkeypatch, value):
    opener = _use_opener(monkeypatch)

    code, _out, err = _run(tmp_path, timeout=value)

    assert code == 2
    assert "--timeout" in err
    assert opener.requests == []


# ---------------------------------------------------------------------------
# The offline path stays offline
# ---------------------------------------------------------------------------

def _python(code):
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT), capture_output=True, text=True,
    )


def test_default_cli_does_not_import_verify_online():
    result = _python(
        "import sys, tokenwatch.main\n"
        "assert 'tokenwatch.verify_online' not in sys.modules, 'verify_online imported'\n"
    )
    assert result.returncode == 0, result.stderr


def test_importing_verify_online_imports_no_network_modules():
    result = _python(
        "import sys\n"
        "import tokenwatch.verify_online\n"
        "assert 'urllib.request' not in sys.modules, 'urllib.request imported'\n"
        "assert 'socket' not in sys.modules, 'socket imported'\n"
    )
    assert result.returncode == 0, result.stderr

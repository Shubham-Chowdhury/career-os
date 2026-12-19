"""Tests for GitHub HTTP transport, security, and rate-limit resilience (MOD-01)."""

import json
import urllib.request
from collections.abc import Mapping
from http.client import HTTPMessage
from typing import Any

import pytest

from careeros.collectors.models import GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import (
    HttpResponse,
    RateLimitedGitHubClient,
    _SameOriginRedirectHandler,
    parse_next_link,
    validate_trusted_github_url,
)
from careeros.errors import (
    ConfigValidationError,
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubCollectorError,
    GitHubNotFoundError,
    GitHubPermissionError,
    GitHubRateLimitError,
    GitHubResponseError,
    TransportSecurityError,
)


class FakeTransport:
    """Deterministic in-memory transport for testing RateLimitedGitHubClient."""

    def __init__(self, responses: list[HttpResponse | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        self.calls.append((method, url, dict(headers)))
        if not self._responses:
            raise AssertionError(f"Unexpected extra transport call: {method} {url}")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _json_resp(status: int, payload: Any, headers: dict[str, str] | None = None) -> HttpResponse:
    return HttpResponse(
        status_code=status,
        headers=headers or {},
        body=json.dumps(payload).encode("utf-8"),
    )


def test_token_redaction_and_newline_rejection() -> None:
    """F-008 / Scenarios 36-37: Tokens never leak and reject header-injection newlines."""
    with pytest.raises(ValueError):
        GitHubTokenCredential("bad\ntoken")

    secret = "ghp_SyntheticSecretToken1234567890"
    cred = GitHubTokenCredential(secret, scheme=TokenScheme.FINE_GRAINED_PAT)
    assert secret not in repr(cred)
    assert secret not in str(cred)
    assert "redacted=True" in repr(cred)

    transport = FakeTransport([_json_resp(401, {"message": "Bad credentials"})])
    client = RateLimitedGitHubClient(transport=transport, credential=cred)
    with pytest.raises(GitHubAuthError) as exc_info:
        client.get_json("https://api.github.com/user/repos")
    assert secret not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.github.com/user/repos",
        "https://evil.example.com/user/repos",
        "https://user:pass@api.github.com/user/repos",
    ],
)
def test_untrusted_urls_and_cross_origin_pagination_rejected(bad_url: str) -> None:
    """Scenarios 38-39: Non-HTTPS, embedded creds, and cross-origin URLs rejected."""
    with pytest.raises(TransportSecurityError):
        validate_trusted_github_url(bad_url)

    with pytest.raises(TransportSecurityError):
        parse_next_link(f'<{bad_url}>; rel="next"', allowed_host="api.github.com")


def test_cross_origin_redirect_rejected_by_urllib_transport() -> None:
    """Scenario 39: Cross-origin HTTP redirect raises TransportSecurityError."""
    redir = _SameOriginRedirectHandler("api.github.com")
    req = urllib.request.Request("https://api.github.com/user/repos")
    with pytest.raises(TransportSecurityError):
        redir.redirect_request(
            req, None, 302, "Found", HTTPMessage(), "https://evil.example.com/steal-token"
        )


def test_http_401_and_403_permission_fail_without_retry() -> None:
    """Scenarios 25-26: 401 and non-rate-limit 403 fail immediately without retries."""
    cred = GitHubTokenCredential("ghp_test_token")
    t401 = FakeTransport([_json_resp(401, {"message": "Unauthorized"})])
    c401 = RateLimitedGitHubClient(transport=t401, credential=cred, max_retries=2)
    with pytest.raises(GitHubAuthError):
        c401.get_json("https://api.github.com/user/repos")
    assert c401.requests_used == 1

    t403 = FakeTransport([_json_resp(403, {"message": "Resource not accessible"})])
    c403 = RateLimitedGitHubClient(transport=t403, credential=cred, max_retries=2)
    with pytest.raises(GitHubPermissionError):
        c403.get_json("https://api.github.com/user/repos")
    assert c403.requests_used == 1


def test_404_vs_409_status_separation() -> None:
    """F-002: 404 raises GitHubNotFoundError on branch head; 409 is rejected on optional file."""
    cred = GitHubTokenCredential("ghp_test_token")
    c404 = RateLimitedGitHubClient(
        transport=FakeTransport([_json_resp(404, {"message": "Not Found"})]),
        credential=cred,
    )
    with pytest.raises(GitHubNotFoundError):
        c404.get_branch_head_json("https://api.github.com/repos/o/r/commits/main")

    c409 = RateLimitedGitHubClient(
        transport=FakeTransport([_json_resp(409, {"message": "Conflict"})]),
        credential=cred,
    )
    with pytest.raises(GitHubResponseError):
        c409.get_optional_file_json("https://api.github.com/repos/o/r/readme")


def test_primary_and_secondary_rate_limits_and_malformed_headers() -> None:
    """F-005 / Scenarios 27-28: Secondary 60s fallback, budget cap, and bad retry headers."""
    cred = GitHubTokenCredential("ghp_test_token")
    sleeps: list[float] = []

    # Primary rate limit (403, remaining=0, reset=+3s) -> succeeds on retry
    t1 = FakeTransport(
        [
            _json_resp(
                403,
                {"message": "API rate limit exceeded"},
                headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1003"},
            ),
            _json_resp(200, []),
        ]
    )
    c1 = RateLimitedGitHubClient(
        transport=t1,
        credential=cred,
        epoch_clock=lambda: 1000.0,
        sleeper=sleeps.append,
        max_backoff_seconds=10.0,
    )
    assert c1.get_json("https://api.github.com/user/repos")[0] == []
    assert sleeps == [3.0]

    # Secondary rate limit without Retry-After uses 60s fallback (succeeds if within cap)
    sec_sleeps: list[float] = []
    c_sec = RateLimitedGitHubClient(
        transport=FakeTransport(
            [
                _json_resp(403, {"message": "You have exceeded a secondary rate limit."}),
                _json_resp(200, {"ok": True}),
            ]
        ),
        credential=cred,
        max_backoff_seconds=60.0,
        max_total_wait_seconds=60.0,
        sleeper=sec_sleeps.append,
    )
    assert c_sec.get_json("https://api.github.com/user/repos")[0] == {"ok": True}
    assert sec_sleeps == [60.0]

    # Secondary rate limit exceeding budget fails without sleeping
    c_over = RateLimitedGitHubClient(
        transport=FakeTransport([_json_resp(429, {"message": "slow down"}, {"retry-after": "90"})]),
        credential=cred,
        max_backoff_seconds=10.0,
        sleeper=lambda _: None,
    )
    with pytest.raises(GitHubRateLimitError):
        c_over.get_json("https://api.github.com/user/repos")

    # Malformed / negative / non-finite retry headers fail closed
    for bad_val in ("abc", "-5", "nan", "inf"):
        c_bad = RateLimitedGitHubClient(
            transport=FakeTransport([_json_resp(429, {}, headers={"retry-after": bad_val})]),
            credential=cred,
            sleeper=lambda _: None,
        )
        with pytest.raises(GitHubRateLimitError):
            c_bad.get_json("https://api.github.com/user/repos")


def test_5xx_retries_exhaustion_timeout_invalid_json_and_transfer_budget() -> None:
    """F-008/F-009 / Scenarios 29-32, 34: Retries, invalid JSON, and aggregate transfer budget."""
    cred = GitHubTokenCredential("ghp_test_token")
    sleeps: list[float] = []

    c_ok = RateLimitedGitHubClient(
        transport=FakeTransport([_json_resp(502, {}), _json_resp(200, {"ok": True})]),
        credential=cred,
        sleeper=sleeps.append,
    )
    assert c_ok.get_json("https://api.github.com/user/repos")[0] == {"ok": True}
    assert sleeps == [1.0]

    c_fail = RateLimitedGitHubClient(
        transport=FakeTransport([_json_resp(503, {}), _json_resp(503, {})]),
        credential=cred,
        max_retries=1,
        sleeper=lambda _: None,
    )
    with pytest.raises(GitHubCollectorError):
        c_fail.get_json("https://api.github.com/user/repos")

    c_bad = RateLimitedGitHubClient(
        transport=FakeTransport([HttpResponse(status_code=200, body=b"{not-json")]),
        credential=cred,
    )
    with pytest.raises(GitHubResponseError):
        c_bad.get_json("https://api.github.com/user/repos")

    # Aggregate bytes_transferred budget enforced across failed + succeeded calls
    big_body = b'{"x":"' + b"a" * 300 + b'"}'
    c_bytes = RateLimitedGitHubClient(
        transport=FakeTransport(
            [
                HttpResponse(status_code=200, body=big_body),
                HttpResponse(status_code=200, body=big_body),
            ]
        ),
        credential=cred,
        max_response_bytes=512,
        max_transferred_bytes=512,
    )
    c_bytes.get_json("https://api.github.com/user/repos")
    with pytest.raises(GitHubBudgetExhaustedError):
        c_bytes.get_json("https://api.github.com/user/repos")


def test_transport_config_validation_link_parsing_and_rate_limit_fallbacks() -> None:
    """Cover config validation, RFC 8288 edge cases, and rate-limit fallbacks."""
    from careeros.collectors.transport import parse_next_link

    assert parse_next_link(None, allowed_host="api.github.com") is None
    assert parse_next_link("malformed-segment", allowed_host="api.github.com") is None
    assert (
        parse_next_link(
            '<https://api.github.com/user/repos>; rel="prev"',
            allowed_host="api.github.com",
        )
        is None
    )

    cred = GitHubTokenCredential("ghp_test", scheme=TokenScheme.FINE_GRAINED_PAT)
    with pytest.raises(ConfigValidationError):
        RateLimitedGitHubClient(
            transport=FakeTransport([]),
            credential=cred,
            timeout_seconds=0.0,
        )
    with pytest.raises(ConfigValidationError):
        RateLimitedGitHubClient(
            transport=FakeTransport([]),
            credential=cred,
            base_backoff_seconds=5.0,
            max_backoff_seconds=1.0,
        )

    # x-ratelimit-remaining=0 without x-ratelimit-reset uses secondary_fallback
    sleeps: list[float] = []
    client_fb = RateLimitedGitHubClient(
        transport=FakeTransport(
            [
                HttpResponse(status_code=403, headers={"x-ratelimit-remaining": "0"}, body=b"{}"),
                HttpResponse(status_code=200, body=b'{"ok": true}'),
            ]
        ),
        credential=cred,
        secondary_rate_limit_fallback_seconds=1.5,
        sleeper=sleeps.append,
    )
    data, _ = client_fb.get_json("https://api.github.com/user/repos")
    assert data == {"ok": True}
    assert sleeps == [1.5]

    # Malformed x-ratelimit-reset rejected
    client_bad = RateLimitedGitHubClient(
        transport=FakeTransport(
            [
                HttpResponse(
                    status_code=403,
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "not-a-number"},
                    body=b"{}",
                )
            ]
        ),
        credential=cred,
    )
    with pytest.raises(GitHubRateLimitError):
        client_bad.get_json("https://api.github.com/user/repos")


def test_transport_retry_exhaustion_wait_budget_and_negative_headers() -> None:
    """Cover retry exhaustion, wait budget cap, negative/NaN headers, and secondary limits."""
    cred = GitHubTokenCredential("ghp_test", scheme=TokenScheme.FINE_GRAINED_PAT)

    # Secondary rate limit body text on 403 triggers fallback wait and fails at max_retries=0
    c_sec = RateLimitedGitHubClient(
        transport=FakeTransport(
            [HttpResponse(status_code=403, body=b'{"message": "secondary rate limit"}')]
        ),
        credential=cred,
        max_retries=0,
    )
    with pytest.raises(GitHubRateLimitError):
        c_sec.get_json("https://api.github.com/user/repos")

    # Wait exceeding max_total_wait_seconds raises GitHubRateLimitError
    c_wait = RateLimitedGitHubClient(
        transport=FakeTransport(
            [HttpResponse(status_code=429, headers={"retry-after": "5"}, body=b"{}")]
        ),
        credential=cred,
        max_backoff_seconds=10.0,
        max_total_wait_seconds=2.0,
    )
    with pytest.raises(GitHubRateLimitError):
        c_wait.get_json("https://api.github.com/user/repos")

    # Negative Retry-After and negative x-ratelimit-reset rejected
    c_neg_ra = RateLimitedGitHubClient(
        transport=FakeTransport(
            [HttpResponse(status_code=429, headers={"retry-after": "-1"}, body=b"{}")]
        ),
        credential=cred,
    )
    with pytest.raises(GitHubRateLimitError):
        c_neg_ra.get_json("https://api.github.com/user/repos")

    c_neg_reset = RateLimitedGitHubClient(
        transport=FakeTransport(
            [
                HttpResponse(
                    status_code=403,
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "-5"},
                    body=b"{}",
                )
            ]
        ),
        credential=cred,
    )
    with pytest.raises(GitHubRateLimitError):
        c_neg_reset.get_json("https://api.github.com/user/repos")

    # Request budget exhaustion raises GitHubBudgetExhaustedError
    c_req = RateLimitedGitHubClient(
        transport=FakeTransport([HttpResponse(status_code=200, body=b"{}")]),
        credential=cred,
        max_requests=1,
    )
    c_req.get_json("https://api.github.com/user/repos")
    with pytest.raises(GitHubBudgetExhaustedError):
        c_req.get_json("https://api.github.com/user/repos")


def test_urllib_transport_mocked_responses_errors_and_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover UrllibGitHubTransport without real network calls."""
    import io
    import urllib.error
    from email.message import Message

    from careeros.collectors.transport import UrllibGitHubTransport

    transport = UrllibGitHubTransport(allowed_host="api.github.com")

    class _FakeHttpResp:
        def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
            self.status = status
            self.headers = headers
            self._body = body

        def read(self, n: int = -1) -> bytes:
            return self._body[:n] if n >= 0 else self._body

        def __enter__(self) -> "_FakeHttpResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    # 200 OK with header normalization
    monkeypatch.setattr(
        transport._opener,
        "open",
        lambda req, timeout: _FakeHttpResp(200, {"X-Test": "ok"}, b'{"a":1}'),
    )
    ok_resp = transport.request(
        "GET",
        "https://api.github.com/user/repos",
        headers={"Accept": "application/json"},
        timeout_seconds=5.0,
        max_response_bytes=256,
    )
    assert ok_resp.status_code == 200
    assert ok_resp.headers == {"x-test": "ok"}
    assert ok_resp.body == b'{"a":1}'

    # Oversized response body rejected
    monkeypatch.setattr(
        transport._opener,
        "open",
        lambda req, timeout: _FakeHttpResp(200, {}, b"x" * 300),
    )
    with pytest.raises(GitHubResponseError, match="max_response_bytes"):
        transport.request(
            "GET",
            "https://api.github.com/user/repos",
            headers={},
            timeout_seconds=5.0,
            max_response_bytes=256,
        )

    # HTTPError bounded read + normalized headers
    err_headers = Message()
    err_headers["X-RateLimit-Remaining"] = "0"
    http_err = urllib.error.HTTPError(
        "https://api.github.com/user/repos",
        403,
        "Forbidden",
        err_headers,
        io.BytesIO(b"rate limit"),
    )

    def _raise_http(req: object, timeout: float) -> object:
        raise http_err

    monkeypatch.setattr(transport._opener, "open", _raise_http)
    err_resp = transport.request(
        "GET",
        "https://api.github.com/user/repos",
        headers={},
        timeout_seconds=5.0,
        max_response_bytes=256,
    )
    assert err_resp.status_code == 403
    assert err_resp.headers["x-ratelimit-remaining"] == "0"
    assert err_resp.body == b"rate limit"

    # URLError and TimeoutError convert to GitHubCollectorError
    for net_exc in (urllib.error.URLError("dns"), TimeoutError("timed out"), OSError("reset")):

        def _raise_net(req: object, timeout: float, exc: BaseException = net_exc) -> object:
            raise exc

        monkeypatch.setattr(transport._opener, "open", _raise_net)
        with pytest.raises(GitHubCollectorError):
            transport.request(
                "GET",
                "https://api.github.com/user/repos",
                headers={},
                timeout_seconds=5.0,
                max_response_bytes=256,
            )

    # Same-origin redirect allowed; cross-origin rejected
    handler = _SameOriginRedirectHandler("api.github.com")
    base_req = urllib.request.Request("https://api.github.com/user/repos")
    redirected = handler.redirect_request(
        base_req,
        io.BytesIO(b""),
        302,
        "Found",
        HTTPMessage(),
        "https://api.github.com/user/repos?page=2",
    )
    assert redirected is not None
    with pytest.raises(TransportSecurityError):
        handler.redirect_request(
            base_req,
            io.BytesIO(b""),
            302,
            "Found",
            HTTPMessage(),
            "https://evil.example.com/steal",
        )

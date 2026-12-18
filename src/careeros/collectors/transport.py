"""Secure HTTPS transport and bounded rate-limit client for GitHub API."""

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from http.client import HTTPMessage
from typing import Any, Protocol

from pydantic import Field, StrictInt

from careeros.collectors.models import GitHubTokenCredential
from careeros.errors import (
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubCollectorError,
    GitHubPermissionError,
    GitHubRateLimitError,
    GitHubResponseError,
    TransportSecurityError,
)
from careeros.models.common import StrictBaseModel

DEFAULT_GITHUB_API_HOST = "api.github.com"


class HttpResponse(StrictBaseModel):
    """Immutable HTTP response returned by an HttpTransport."""

    status_code: StrictInt = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)
    body: bytes = b""


class HttpTransport(Protocol):
    """Injectable HTTP transport protocol for production and mocked CI tests."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        """Execute an HTTP request and return an HttpResponse."""
        ...


def validate_trusted_github_url(url: str, *, allowed_host: str = DEFAULT_GITHUB_API_HOST) -> str:
    """Enforce HTTPS, no embedded credentials, and exact trusted GitHub API host."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise TransportSecurityError("Untrusted URL scheme; only HTTPS is permitted.")
    if parsed.username is not None or parsed.password is not None:
        raise TransportSecurityError("Embedded URL credentials are forbidden.")
    if parsed.netloc.lower() != allowed_host.lower():
        raise TransportSecurityError("Cross-origin or untrusted API host rejected.")
    return url


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any HTTP redirect to an untrusted scheme or different host."""

    def __init__(self, allowed_host: str) -> None:
        self._allowed_host = allowed_host

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_trusted_github_url(newurl, allowed_host=self._allowed_host)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class UrllibGitHubTransport:
    """Production stdlib HTTPS transport with TLS verification and size bounds."""

    def __init__(self, *, allowed_host: str = DEFAULT_GITHUB_API_HOST) -> None:
        self._allowed_host = allowed_host
        self._ssl_context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ssl_context),
            _SameOriginRedirectHandler(allowed_host),
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        validate_trusted_github_url(url, allowed_host=self._allowed_host)
        req = urllib.request.Request(url, method=method.upper(), headers=dict(headers))
        try:
            with self._opener.open(req, timeout=timeout_seconds) as resp:
                raw_body = resp.read(max_response_bytes + 1)
                if len(raw_body) > max_response_bytes:
                    raise GitHubResponseError("GitHub API response exceeded max_response_bytes.")
                norm_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(
                    status_code=int(resp.status),
                    headers=norm_headers,
                    body=raw_body,
                )
        except urllib.error.HTTPError as exc:
            raw_err = exc.read(min(max_response_bytes, 65_536))
            norm_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return HttpResponse(
                status_code=int(exc.code),
                headers=norm_headers,
                body=raw_err,
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubCollectorError("GitHub API network or timeout failure.") from exc


def parse_next_link(link_header: str | None, *, allowed_host: str) -> str | None:
    """Parse RFC 8288 Link header for rel="next" and validate its origin."""
    if not link_header:
        return None
    for part in link_header.split(","):
        segments = [seg.strip() for seg in part.split(";")]
        if len(segments) < 2:
            continue
        url_part = segments[0]
        if not (url_part.startswith("<") and url_part.endswith(">")):
            continue
        if any(seg == 'rel="next"' for seg in segments[1:]):
            candidate = url_part[1:-1]
            return validate_trusted_github_url(candidate, allowed_host=allowed_host)
    return None


class RateLimitedGitHubClient:
    """Bounded, retry-aware GitHub REST client with injectable transport and clocks."""

    def __init__(
        self,
        *,
        transport: HttpTransport,
        credential: GitHubTokenCredential,
        allowed_host: str = DEFAULT_GITHUB_API_HOST,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_048_576,
        max_requests: int = 100,
        max_retries: int = 2,
        base_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 10.0,
        epoch_clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport
        self._credential = credential
        self._allowed_host = allowed_host
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._max_requests = max_requests
        self._max_retries = max_retries
        self._base_backoff = base_backoff_seconds
        self._max_backoff = max_backoff_seconds
        self._epoch_clock = epoch_clock
        self._sleeper = sleeper
        self._requests_used = 0

    @property
    def requests_used(self) -> int:
        """Return total HTTP requests attempted by this client instance."""
        return self._requests_used

    def _base_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": self._credential.authorization_header(),
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CareerOS-Collector/0.1",
        }

    def get_json(self, url: str) -> tuple[Any, dict[str, str]]:
        """Execute a GET request, returning decoded JSON and lowercased response headers."""
        resp = self._request_with_retry("GET", url)
        try:
            decoded = json.loads(resp.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubResponseError("Malformed or non-UTF8 JSON from GitHub API.") from exc
        return decoded, resp.headers

    def get_optional_json(self, url: str) -> tuple[Any, dict[str, str]] | None:
        """Execute a GET request, returning None on HTTP 404 or 409 (empty repository)."""
        try:
            return self.get_json(url)
        except _NotFoundOrEmptyError:
            return None

    def _request_with_retry(self, method: str, url: str) -> HttpResponse:
        validate_trusted_github_url(url, allowed_host=self._allowed_host)
        attempt = 0
        while True:
            if self._requests_used >= self._max_requests:
                raise GitHubBudgetExhaustedError("GitHub API request budget exhausted.")
            self._requests_used += 1
            try:
                resp = self._transport.request(
                    method,
                    url,
                    headers=self._base_headers(),
                    timeout_seconds=self._timeout_seconds,
                    max_response_bytes=self._max_response_bytes,
                )
            except (TransportSecurityError, GitHubResponseError):
                raise
            except GitHubCollectorError:
                if attempt >= self._max_retries:
                    raise
                self._sleeper(min(self._base_backoff * (2**attempt), self._max_backoff))
                attempt += 1
                continue

            status = resp.status_code
            if 200 <= status < 300:
                return resp
            if status == 401:
                raise GitHubAuthError("GitHub authentication failed (HTTP 401).")
            if status in (404, 409):
                raise _NotFoundOrEmptyError(status)

            wait_seconds = self._rate_limit_wait_seconds(resp)
            if wait_seconds is not None:
                if attempt >= self._max_retries or wait_seconds > self._max_backoff:
                    raise GitHubRateLimitError("GitHub API rate limit exceeded.")
                self._sleeper(wait_seconds)
                attempt += 1
                continue

            if status == 403:
                raise GitHubPermissionError("GitHub API permission denied (HTTP 403).")

            if status >= 500:
                if attempt >= self._max_retries:
                    raise GitHubCollectorError(f"GitHub API server error (HTTP {status}).")
                self._sleeper(min(self._base_backoff * (2**attempt), self._max_backoff))
                attempt += 1
                continue

            raise GitHubResponseError(f"Unexpected GitHub API status code: {status}.")

    def _rate_limit_wait_seconds(self, resp: HttpResponse) -> float | None:
        if resp.status_code not in (403, 429):
            return None
        retry_after = resp.headers.get("retry-after")
        if retry_after is not None:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                return self._base_backoff

        remaining = resp.headers.get("x-ratelimit-remaining")
        if remaining == "0":
            reset_raw = resp.headers.get("x-ratelimit-reset")
            if reset_raw is not None:
                try:
                    delta = float(reset_raw) - self._epoch_clock()
                    return max(0.0, delta)
                except ValueError:
                    return self._base_backoff
            return self._base_backoff

        body_lower = resp.body.decode("utf-8", errors="ignore").lower()
        if "rate limit" in body_lower or resp.status_code == 429:
            return self._base_backoff
        return None


class _NotFoundOrEmptyError(Exception):
    def __init__(self, status_code: int) -> None:
        super().__init__(f"HTTP {status_code}")
        self.status_code = status_code

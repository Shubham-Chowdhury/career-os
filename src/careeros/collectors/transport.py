"""Secure HTTPS transport and bounded rate-limit client for GitHub API."""

import json
import math
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from http.client import HTTPMessage
from typing import Any, Protocol

from pydantic import Field, StrictInt

from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential
from careeros.errors import (
    ConfigValidationError,
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubCollectorError,
    GitHubNotFoundError,
    GitHubPermissionError,
    GitHubRateLimitError,
    GitHubResponseError,
    StorageError,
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


class WriteHttpTransport(HttpTransport, Protocol):
    """Extended transport protocol supporting optional request bodies for Git writes."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse:
        """Execute an HTTP request with an optional body and return an HttpResponse."""
        ...


class ReadOnlyGitHubTransport:
    """Fail-closed HTTP transport wrapper forbidding any GitHub mutation request."""

    def __init__(self, inner: HttpTransport) -> None:
        self._inner = inner
        self.read_requests = 0

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse:
        """Execute only HTTP GET requests; reject any mutation method or request body."""
        normalized = method.strip().upper()
        if normalized != "GET" or body is not None:
            raise StorageError(
                f"Read-only qualification transport forbids mutation request: '{normalized}'."
            )
        self.read_requests += 1
        return self._inner.request(
            "GET",
            url,
            headers=headers,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )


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
        body: bytes | None = None,
    ) -> HttpResponse:
        validate_trusted_github_url(url, allowed_host=self._allowed_host)
        req = urllib.request.Request(url, data=body, method=method.upper(), headers=dict(headers))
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
        max_transferred_bytes: int = 10_485_760,
        max_requests: int = 100,
        max_retries: int = 2,
        base_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 10.0,
        secondary_rate_limit_fallback_seconds: float = 60.0,
        max_total_wait_seconds: float = 30.0,
        epoch_clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout_seconds <= 0 or not math.isfinite(timeout_seconds):
            raise ConfigValidationError("timeout_seconds must be a positive finite number.")
        if max_response_bytes < 256 or max_requests < 1 or max_retries < 0:
            raise ConfigValidationError("Invalid transport resource budget configuration.")
        if max_transferred_bytes < max_response_bytes:
            raise ConfigValidationError("max_transferred_bytes must be >= max_response_bytes.")
        if (
            not math.isfinite(base_backoff_seconds)
            or base_backoff_seconds < 0
            or not math.isfinite(max_backoff_seconds)
            or max_backoff_seconds < base_backoff_seconds
            or not math.isfinite(max_total_wait_seconds)
            or max_total_wait_seconds < 0
            or not math.isfinite(secondary_rate_limit_fallback_seconds)
            or secondary_rate_limit_fallback_seconds < 0
        ):
            raise ConfigValidationError("Invalid retry or backoff configuration.")
        self._transport = transport
        self._credential = credential
        self._allowed_host = allowed_host
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._max_transferred_bytes = max_transferred_bytes
        self._max_requests = max_requests
        self._max_retries = max_retries
        self._base_backoff = base_backoff_seconds
        self._max_backoff = max_backoff_seconds
        self._secondary_fallback = secondary_rate_limit_fallback_seconds
        self._max_total_wait = max_total_wait_seconds
        self._epoch_clock = epoch_clock
        self._sleeper = sleeper
        self._requests_used = 0
        self._bytes_transferred = 0
        self._total_wait_seconds = 0.0

    @classmethod
    def from_policy(
        cls,
        *,
        transport: HttpTransport,
        credential: GitHubTokenCredential,
        policy: DiscoveryPolicy,
        allowed_host: str = DEFAULT_GITHUB_API_HOST,
        epoch_clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> "RateLimitedGitHubClient":
        """Construct a RateLimitedGitHubClient whose limits match DiscoveryPolicy."""
        return cls(
            transport=transport,
            credential=credential,
            allowed_host=allowed_host,
            timeout_seconds=policy.timeout_seconds,
            max_response_bytes=policy.max_response_bytes,
            max_transferred_bytes=policy.max_transferred_bytes,
            max_requests=policy.max_requests,
            max_retries=policy.max_retries,
            epoch_clock=epoch_clock,
            sleeper=sleeper,
        )

    @property
    def credential(self) -> GitHubTokenCredential:
        """Return injected credential metadata (token remains redacted)."""
        return self._credential

    @property
    def max_requests(self) -> int:
        """Return authoritative request budget for this client."""
        return self._max_requests

    @property
    def max_transferred_bytes(self) -> int:
        """Return authoritative aggregate transfer budget for this client."""
        return self._max_transferred_bytes

    @property
    def max_response_bytes(self) -> int:
        """Return authoritative per-response byte limit for this client."""
        return self._max_response_bytes

    @property
    def timeout_seconds(self) -> float:
        """Return authoritative per-request timeout in seconds."""
        return self._timeout_seconds

    @property
    def max_retries(self) -> int:
        """Return authoritative retry limit for this client."""
        return self._max_retries

    @property
    def requests_used(self) -> int:
        """Return total HTTP requests attempted by this client instance."""
        return self._requests_used

    @property
    def bytes_transferred(self) -> int:
        """Return total response bytes transferred across all attempts."""
        return self._bytes_transferred

    def _base_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": self._credential.authorization_header(),
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CareerOS-Collector/0.1",
        }

    @staticmethod
    def _decode_json(body: bytes) -> Any:
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubResponseError("Malformed or non-UTF8 JSON from GitHub API.") from exc

    def get_json(self, url: str) -> tuple[Any, dict[str, str]]:
        """Execute a GET request; raises GitHubNotFoundError on 404 and ResponseError on 409."""
        resp = self._request_with_retry("GET", url, allow_404=False, allow_409=False)
        return self._decode_json(resp.body), resp.headers

    def get_optional_file_json(self, url: str) -> tuple[Any, dict[str, str]] | None:
        """Fetch an optional file endpoint where 404 means absent (409/403 still fail)."""
        resp = self._request_with_retry("GET", url, allow_404=True, allow_409=False)
        if resp.status_code == 404:
            return None
        return self._decode_json(resp.body), resp.headers

    def get_branch_head_json(self, url: str) -> tuple[int, Any, dict[str, str]]:
        """Fetch branch head endpoint preserving 200 vs 409 empty-repo semantics; 404 fails."""
        resp = self._request_with_retry("GET", url, allow_404=False, allow_409=True)
        return resp.status_code, self._decode_json(resp.body), resp.headers

    def post_json(self, url: str, payload: Any) -> tuple[Any, dict[str, str]]:
        """Execute a non-retried JSON POST request for GitHub Git Data creation."""
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        resp = self._request_with_retry(
            "POST",
            url,
            allow_404=False,
            allow_409=False,
            body=encoded,
            allow_retries=False,
        )
        return self._decode_json(resp.body), resp.headers

    def patch_json(self, url: str, payload: Any) -> tuple[int, Any, dict[str, str]]:
        """Execute a non-retried JSON PATCH request preserving 409/422 conflict statuses."""
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        resp = self._request_with_retry(
            "PATCH",
            url,
            allow_404=False,
            allow_409=True,
            allow_422=True,
            body=encoded,
            allow_retries=False,
        )
        return resp.status_code, self._decode_json(resp.body), resp.headers

    def _sleep_within_budget(self, wait_seconds: float) -> None:
        if not math.isfinite(wait_seconds) or wait_seconds < 0:
            raise GitHubRateLimitError("Invalid non-finite or negative retry delay.")
        if (
            wait_seconds > self._max_backoff
            or (self._total_wait_seconds + wait_seconds) > self._max_total_wait
        ):
            raise GitHubRateLimitError("Required rate-limit wait exceeds execution budget.")
        self._sleeper(wait_seconds)
        self._total_wait_seconds += wait_seconds

    def _request_with_retry(
        self,
        method: str,
        url: str,
        *,
        allow_404: bool,
        allow_409: bool,
        allow_422: bool = False,
        body: bytes | None = None,
        allow_retries: bool = True,
    ) -> HttpResponse:
        validate_trusted_github_url(url, allowed_host=self._allowed_host)
        attempt = 0
        while True:
            if self._requests_used >= self._max_requests:
                raise GitHubBudgetExhaustedError("GitHub API request budget exhausted.")
            self._requests_used += 1
            headers = self._base_headers()
            if body is not None:
                headers["Content-Type"] = "application/json"
            try:
                if body is None:
                    resp = self._transport.request(
                        method,
                        url,
                        headers=headers,
                        timeout_seconds=self._timeout_seconds,
                        max_response_bytes=self._max_response_bytes,
                    )
                else:
                    write_transport: Any = self._transport
                    resp = write_transport.request(
                        method,
                        url,
                        headers=headers,
                        timeout_seconds=self._timeout_seconds,
                        max_response_bytes=self._max_response_bytes,
                        body=body,
                    )
            except (TransportSecurityError, GitHubResponseError):
                raise
            except GitHubCollectorError:
                if not allow_retries or attempt >= self._max_retries:
                    raise
                self._sleep_within_budget(min(self._base_backoff * (2**attempt), self._max_backoff))
                attempt += 1
                continue

            self._bytes_transferred += len(resp.body)
            if self._bytes_transferred > self._max_transferred_bytes:
                raise GitHubBudgetExhaustedError("GitHub API aggregate transfer budget exceeded.")
            if len(resp.body) > self._max_response_bytes:
                raise GitHubResponseError("GitHub API response exceeded max_response_bytes.")

            status = resp.status_code
            if 200 <= status < 300:
                return resp
            if status == 401:
                raise GitHubAuthError("GitHub authentication failed (HTTP 401).")
            if status == 404:
                if allow_404:
                    return resp
                raise GitHubNotFoundError("GitHub resource not found or inaccessible (HTTP 404).")
            if status == 409:
                if allow_409:
                    return resp
                raise GitHubResponseError("Unexpected GitHub conflict response (HTTP 409).")
            if status == 422 and allow_422:
                return resp

            wait_seconds = self._rate_limit_wait_seconds(resp)
            if wait_seconds is not None:
                if not allow_retries or attempt >= self._max_retries:
                    raise GitHubRateLimitError("GitHub API rate limit exceeded.")
                self._sleep_within_budget(wait_seconds)
                attempt += 1
                continue

            if status == 403:
                raise GitHubPermissionError("GitHub API permission denied (HTTP 403).")

            if status >= 500:
                if not allow_retries or attempt >= self._max_retries:
                    raise GitHubCollectorError(f"GitHub API server error (HTTP {status}).")
                self._sleep_within_budget(min(self._base_backoff * (2**attempt), self._max_backoff))
                attempt += 1
                continue

            raise GitHubResponseError(f"Unexpected GitHub API status code: {status}.")

    def _rate_limit_wait_seconds(self, resp: HttpResponse) -> float | None:
        if resp.status_code not in (403, 429):
            return None
        retry_after = resp.headers.get("retry-after")
        if retry_after is not None:
            try:
                parsed = float(retry_after)
            except ValueError as exc:
                raise GitHubRateLimitError("Malformed Retry-After header.") from exc
            if not math.isfinite(parsed) or parsed < 0:
                raise GitHubRateLimitError("Invalid negative or non-finite Retry-After header.")
            return parsed

        remaining = resp.headers.get("x-ratelimit-remaining")
        if remaining == "0":
            reset_raw = resp.headers.get("x-ratelimit-reset")
            if reset_raw is None:
                return self._secondary_fallback
            try:
                reset_epoch = float(reset_raw)
            except ValueError as exc:
                raise GitHubRateLimitError("Malformed x-ratelimit-reset header.") from exc
            if not math.isfinite(reset_epoch) or reset_epoch < 0:
                raise GitHubRateLimitError("Invalid x-ratelimit-reset header.")
            return max(0.0, reset_epoch - self._epoch_clock())

        body_lower = resp.body.decode("utf-8", errors="ignore").lower()
        if (
            "secondary rate limit" in body_lower
            or "rate limit" in body_lower
            or resp.status_code == 429
        ):
            return self._secondary_fallback
        return None

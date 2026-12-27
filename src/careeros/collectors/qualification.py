"""Read-only live GitHub collector qualification boundary (`MOD-01`, `017-D`)."""

from __future__ import annotations

import os
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any, Literal

from pydantic import Field, StrictFloat, StrictInt

from careeros.change_detection import RepositoryVisibility
from careeros.collectors.github import _is_repo_authorised, _parse_visibility
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpTransport,
    RateLimitedGitHubClient,
    ReadOnlyGitHubTransport,
    UrllibGitHubTransport,
    parse_next_link,
    validate_trusted_github_url,
)
from careeros.errors import (
    ConfigValidationError,
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubPermissionError,
    GitHubRateLimitError,
    GitHubResponseError,
    ReleaseError,
)
from careeros.models.common import StrictBaseModel

_DEFAULT_QUALIFY_MAX_SECONDS: float = 30.0
_DEFAULT_MIN_RATE_LIMIT_REMAINING: int = 10


class CollectorQualificationResult(StrictBaseModel):
    """Sanitized outcome of read-only live GitHub collector qualification."""

    status: Literal["qualified"] = "qualified"
    credential_scheme: TokenScheme
    read_only_enforced: Literal[True] = True
    mutated: Literal[False] = False
    identity_verified: Literal[True] = True
    authorized_public_count: StrictInt = Field(ge=0)
    authorized_private_count: StrictInt = Field(ge=0)
    excluded_private_count: StrictInt = Field(ge=0)
    excluded_other_count: StrictInt = Field(ge=0)
    requests_used: StrictInt = Field(ge=1)
    bytes_transferred: StrictInt = Field(ge=0)
    elapsed_seconds: StrictFloat = Field(ge=0.0)
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False
    live_collection_enabled: Literal[False] = False


def _check_time_budget(
    *,
    started_at: float,
    epoch_clock: Callable[[], float],
    max_duration_seconds: float,
) -> float:
    elapsed = max(0.0, epoch_clock() - started_at)
    if elapsed > max_duration_seconds:
        raise GitHubBudgetExhaustedError(
            "Live GitHub collector qualification exceeded execution-time budget."
        )
    return elapsed


def _check_rate_limit_header(
    headers: Mapping[str, str],
    *,
    min_rate_limit_remaining: int,
) -> None:
    raw_rem = headers.get("x-ratelimit-remaining")
    if raw_rem is None:
        return
    cleaned = raw_rem.strip()
    if not cleaned.isdigit():
        raise GitHubResponseError("Invalid X-RateLimit-Remaining header from GitHub API.")
    if int(cleaned) < min_rate_limit_remaining:
        raise GitHubRateLimitError(
            "GitHub API remaining rate-limit budget is below qualification threshold."
        )


def _verify_pat_owner_identity(
    client: RateLimitedGitHubClient,
    *,
    policy: DiscoveryPolicy,
    api_host: str,
    min_rate_limit_remaining: int,
) -> None:
    user_obj, headers = client.get_json(f"https://{api_host}/user")
    _check_rate_limit_header(headers, min_rate_limit_remaining=min_rate_limit_remaining)
    if not isinstance(user_obj, dict):
        raise GitHubResponseError("GitHub /user response must be a JSON object.")
    login = user_obj.get("login")
    user_id = user_obj.get("id")
    if (
        not isinstance(login, str)
        or not login.strip()
        or isinstance(user_id, bool)
        or not isinstance(user_id, int)
        or user_id < 1
    ):
        raise GitHubAuthError("GitHub credential /user response missing valid identity.")
    if login.lower() != policy.owner.lower() or user_id != policy.owner_provider_id:
        raise GitHubAuthError("GitHub credential identity does not match configured owner.")


def _extract_repo_page(
    payload: Any,
    *,
    scheme: TokenScheme,
) -> tuple[list[Any], int | None]:
    if scheme == TokenScheme.GITHUB_APP:
        if not isinstance(payload, dict) or not isinstance(payload.get("repositories"), list):
            raise GitHubResponseError(
                "Expected object with 'repositories' array from /installation/repositories."
            )
        repos: list[Any] = payload["repositories"]
        total_count = payload.get("total_count")
        if total_count is not None:
            if isinstance(total_count, bool) or not isinstance(total_count, int) or total_count < 0:
                raise GitHubResponseError("Invalid total_count in installation repositories.")
        return repos, total_count
    if not isinstance(payload, list):
        raise GitHubResponseError("Expected JSON array from repository discovery endpoint.")
    return payload, None


def _verify_authorized_repo_read_access(
    client: RateLimitedGitHubClient,
    *,
    full_name: str,
    expected_node_id: str,
    expected_numeric_id: int | None,
    api_host: str,
    min_rate_limit_remaining: int,
) -> None:
    owner_part, repo_part = full_name.split("/", 1)
    owner_q = urllib.parse.quote(owner_part, safe="")
    repo_q = urllib.parse.quote(repo_part, safe="")
    repo_obj, headers = client.get_json(f"https://{api_host}/repos/{owner_q}/{repo_q}")
    _check_rate_limit_header(headers, min_rate_limit_remaining=min_rate_limit_remaining)
    if not isinstance(repo_obj, dict):
        raise GitHubResponseError("GitHub repository endpoint must return a JSON object.")
    if repo_obj.get("node_id") != expected_node_id:
        raise GitHubResponseError("Repository immutable node_id mismatch during read check.")
    raw_id = repo_obj.get("id")
    if expected_numeric_id is not None and (
        isinstance(raw_id, bool) or raw_id != expected_numeric_id
    ):
        raise GitHubResponseError("Repository numeric ID mismatch during read check.")
    default_branch = repo_obj.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch.strip():
        raise GitHubResponseError("Repository metadata missing default_branch during read check.")
    ref_q = urllib.parse.quote(default_branch.strip(), safe="")
    contents_res = client.get_optional_file_json(
        f"https://{api_host}/repos/{owner_q}/{repo_q}/contents?ref={ref_q}"
    )
    if contents_res is None:
        if repo_obj.get("size") != 0:
            raise GitHubPermissionError(
                "Repository contents read check returned 404 for non-empty repository."
            )
        return
    contents_obj, contents_headers = contents_res
    _check_rate_limit_header(contents_headers, min_rate_limit_remaining=min_rate_limit_remaining)
    if not isinstance(contents_obj, list):
        raise GitHubResponseError("Repository contents root check must return a JSON array.")


def qualify_live_github_collector_readonly(
    *,
    transport: HttpTransport,
    credential: GitHubTokenCredential,
    policy: DiscoveryPolicy,
    api_host: str = DEFAULT_GITHUB_API_HOST,
    max_duration_seconds: float = _DEFAULT_QUALIFY_MAX_SECONDS,
    min_rate_limit_remaining: int = _DEFAULT_MIN_RATE_LIMIT_REMAINING,
    fail_on_unexpected_private_scope: bool = True,
    verify_repo_read_access: bool = True,
    epoch_clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], None] = time.sleep,
) -> CollectorQualificationResult:
    """Qualify least-privilege read-only GitHub collector credentials and scope."""
    if policy.owner_provider_id is None:
        raise ConfigValidationError(
            "Live collector qualification requires immutable policy.owner_provider_id."
        )
    if max_duration_seconds <= 0.0:
        raise ConfigValidationError("max_duration_seconds must be positive.")
    if min_rate_limit_remaining < 0:
        raise ConfigValidationError("min_rate_limit_remaining must be >= 0.")

    started_at = epoch_clock()
    ro_transport = ReadOnlyGitHubTransport(transport)
    client = RateLimitedGitHubClient.from_policy(
        transport=ro_transport,
        credential=credential,
        policy=policy,
        allowed_host=api_host,
        epoch_clock=epoch_clock,
        sleeper=sleeper,
    )

    if credential.scheme == TokenScheme.FINE_GRAINED_PAT:
        _verify_pat_owner_identity(
            client,
            policy=policy,
            api_host=api_host,
            min_rate_limit_remaining=min_rate_limit_remaining,
        )
        _check_time_budget(
            started_at=started_at,
            epoch_clock=epoch_clock,
            max_duration_seconds=max_duration_seconds,
        )

    if credential.scheme == TokenScheme.GITHUB_APP:
        next_url: str | None = f"https://{api_host}/installation/repositories?per_page=100"
    else:
        next_url = f"https://{api_host}/user/repos?per_page=100&affiliation=owner&sort=updated"

    seen_urls: set[str] = set()
    seen_node_ids: set[str] = set()
    authorized_node_ids: set[str] = set()
    authorized_numeric_ids: set[int] = set()
    authorized_repos: list[tuple[str, str, int | None, RepositoryVisibility]] = []
    excluded_private_count = 0
    excluded_other_count = 0
    expected_total_count: int | None = None
    total_observed = 0
    pages = 0

    while next_url is not None:
        _check_time_budget(
            started_at=started_at,
            epoch_clock=epoch_clock,
            max_duration_seconds=max_duration_seconds,
        )
        if pages >= policy.max_pages:
            raise GitHubBudgetExhaustedError(
                "Repository discovery exceeded max_pages; refusing partial qualification."
            )
        validate_trusted_github_url(next_url, allowed_host=api_host)
        if next_url in seen_urls:
            raise GitHubResponseError("Repeated pagination URL detected during qualification.")
        seen_urls.add(next_url)
        pages += 1

        payload, headers = client.get_json(next_url)
        _check_rate_limit_header(headers, min_rate_limit_remaining=min_rate_limit_remaining)
        page_items, page_total = _extract_repo_page(payload, scheme=credential.scheme)
        if page_total is not None:
            expected_total_count = page_total

        for item in page_items:
            if not isinstance(item, dict):
                raise GitHubResponseError("Repository entry must be a JSON object.")
            total_observed += 1
            node_id = item.get("node_id")
            full_name = item.get("full_name")
            if (
                not isinstance(node_id, str)
                or not node_id
                or not isinstance(full_name, str)
                or "/" not in full_name
            ):
                raise GitHubResponseError("Repository entry missing valid node_id or full_name.")
            if node_id in seen_node_ids:
                raise GitHubResponseError("Duplicate repository node_id observed.")
            seen_node_ids.add(node_id)

            raw_id = item.get("id")
            numeric_id = (
                raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None
            )
            visibility = _parse_visibility(item)

            if _is_repo_authorised(item, policy):
                authorized_node_ids.add(node_id)
                if numeric_id is not None:
                    authorized_numeric_ids.add(numeric_id)
                authorized_repos.append((full_name, node_id, numeric_id, visibility))
            elif visibility == RepositoryVisibility.PRIVATE:
                excluded_private_count += 1
            else:
                excluded_other_count += 1

        next_url = parse_next_link(headers.get("link"), allowed_host=api_host)

    if expected_total_count is not None and total_observed != expected_total_count:
        raise GitHubResponseError(
            "Incomplete installation repository listing; refusing partial qualification."
        )
    if fail_on_unexpected_private_scope and excluded_private_count > 0:
        raise GitHubPermissionError(
            "Credential exposes unauthorized private repositories outside allowlist."
        )
    missing_nodes = policy.private_allowlist - authorized_node_ids
    missing_ids = policy.private_allowlist_numeric_ids - authorized_numeric_ids
    if missing_nodes or missing_ids:
        raise GitHubPermissionError(
            "Credential is missing authorized read access to one or more allowlisted private "
            "repositories."
        )

    if verify_repo_read_access:
        for full_name, node_id, numeric_id, _vis in authorized_repos:
            _check_time_budget(
                started_at=started_at,
                epoch_clock=epoch_clock,
                max_duration_seconds=max_duration_seconds,
            )
            _verify_authorized_repo_read_access(
                client,
                full_name=full_name,
                expected_node_id=node_id,
                expected_numeric_id=numeric_id,
                api_host=api_host,
                min_rate_limit_remaining=min_rate_limit_remaining,
            )

    elapsed = _check_time_budget(
        started_at=started_at,
        epoch_clock=epoch_clock,
        max_duration_seconds=max_duration_seconds,
    )
    authorized_private = sum(
        1 for _, _, _, vis in authorized_repos if vis == RepositoryVisibility.PRIVATE
    )
    authorized_public = len(authorized_repos) - authorized_private

    return CollectorQualificationResult(
        credential_scheme=credential.scheme,
        authorized_public_count=authorized_public,
        authorized_private_count=authorized_private,
        excluded_private_count=excluded_private_count,
        excluded_other_count=excluded_other_count,
        requests_used=client.requests_used,
        bytes_transferred=client.bytes_transferred,
        elapsed_seconds=round(elapsed, 6),
    )


def _parse_csv_set(raw: str | None) -> frozenset[str]:
    if not raw or not raw.strip():
        return frozenset()
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def _parse_csv_ints(raw: str | None) -> frozenset[int]:
    if not raw or not raw.strip():
        return frozenset()
    parsed: set[int] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        if not cleaned.isdigit() or int(cleaned) < 1:
            raise ReleaseError(
                "Numeric private repository allowlist must contain positive integers.",
                code="INVALID_ALLOWLIST_CONFIG",
            )
        parsed.add(int(cleaned))
    return frozenset(parsed)


def run_collector_qualification_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    transport: HttpTransport | None = None,
    api_host: str = DEFAULT_GITHUB_API_HOST,
    epoch_clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], None] = time.sleep,
) -> CollectorQualificationResult:
    """Entry point for disabled-by-default private collector qualification workflow."""
    env = os.environ if environ is None else environ
    if env.get("COLLECTOR_QUALIFICATION_ENABLED", "false").strip() != "true":
        raise ReleaseError(
            "Live GitHub collector qualification is disabled by default.",
            code="COLLECTOR_QUALIFICATION_DISABLED",
        )
    if env.get("PRODUCTION_PUBLISHING_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Production publishing must remain disabled during collector qualification.",
            code="PRODUCTION_PUBLISHING_MUST_REMAIN_DISABLED",
        )
    if env.get("PRODUCTION_SCHEDULING_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Production scheduling must remain disabled during collector qualification.",
            code="PRODUCTION_SCHEDULING_MUST_REMAIN_DISABLED",
        )
    if env.get("LIVE_COLLECTION_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Live collection writes must remain disabled during qualification.",
            code="LIVE_COLLECTION_MUST_REMAIN_DISABLED",
        )

    owner = env.get("EXPECTED_VAULT_OWNER", "").strip()
    raw_owner_id = env.get("EXPECTED_VAULT_OWNER_ACCOUNT_ID", "").strip()
    if not owner or not raw_owner_id.isdigit() or int(raw_owner_id) < 1:
        raise ReleaseError(
            "Valid EXPECTED_VAULT_OWNER and EXPECTED_VAULT_OWNER_ACCOUNT_ID are required.",
            code="OWNER_ACCOUNT_ID_MISMATCH",
        )
    token = env.get("GH_COLLECTOR_TOKEN", "").strip()
    if not token:
        raise ReleaseError("Missing GH_COLLECTOR_TOKEN.", code="MISSING_GITHUB_TOKEN")

    raw_scheme = env.get("GH_COLLECTOR_TOKEN_SCHEME", TokenScheme.GITHUB_APP.value).strip()
    try:
        scheme = TokenScheme(raw_scheme)
    except ValueError as exc:
        raise ReleaseError(
            "Unsupported GH_COLLECTOR_TOKEN_SCHEME.",
            code="INVALID_TOKEN_SCHEME",
        ) from exc

    policy = DiscoveryPolicy(
        owner=owner,
        owner_provider_id=int(raw_owner_id),
        include_public=env.get("COLLECTOR_INCLUDE_PUBLIC", "false").strip() == "true",
        private_allowlist=_parse_csv_set(env.get("COLLECTOR_PRIVATE_ALLOWLIST_NODE_IDS")),
        private_allowlist_numeric_ids=_parse_csv_ints(
            env.get("COLLECTOR_PRIVATE_ALLOWLIST_NUMERIC_IDS")
        ),
        include_forks=False,
        include_archived=False,
        max_pages=int(env.get("COLLECTOR_MAX_PAGES", "10").strip() or "10"),
        max_requests=int(env.get("COLLECTOR_MAX_REQUESTS", "100").strip() or "100"),
    )
    return qualify_live_github_collector_readonly(
        transport=UrllibGitHubTransport(allowed_host=api_host) if transport is None else transport,
        credential=GitHubTokenCredential(token=token, scheme=scheme),
        policy=policy,
        api_host=api_host,
        fail_on_unexpected_private_scope=(
            env.get("COLLECTOR_FAIL_ON_UNEXPECTED_PRIVATE_SCOPE", "true").strip() == "true"
        ),
        epoch_clock=epoch_clock,
        sleeper=sleeper,
    )

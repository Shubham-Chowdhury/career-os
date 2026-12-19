"""Read-only GitHub REST data collection engine (`MOD-01`, Task `T-303`)."""

import base64
import binascii
import hashlib
import json
import urllib.parse
from datetime import datetime
from typing import Any, Literal

from pydantic import ValidationError

from careeros.change_detection import (
    ReconciliationResult,
    RepositoryObservation,
    RepositoryVisibility,
    SyncState,
    content_digest,
    metadata_digest,
    plan_content_fetch,
    reconcile,
)
from careeros.collectors.models import (
    CONTINUATION_SCHEMA_VERSION,
    CollectedRepositoryEvidence,
    CollectionContinuationState,
    ContributionEvidence,
    DiscoveryPolicy,
    GitHubCollectionResult,
    MutableAnalysisRefresh,
    RepositoryMetadataSnapshot,
    StagedRepositorySummary,
    TokenScheme,
)
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    RateLimitedGitHubClient,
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
    GitHubResponseError,
    InputValidationError,
    TransportSecurityError,
)

ANALYSIS_SCHEMA_VERSION = "1.0.0"

MANIFEST_CANDIDATES: tuple[str, ...] = (
    "pyproject.toml",
    "requirements.txt",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "Dockerfile",
)


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def compute_analysis_policy_digest(policy: DiscoveryPolicy) -> str:
    """Return canonical digest of mutable analysis-policy inputs."""
    return _canonical_sha256(
        {
            "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
            "owner": policy.owner.lower(),
            "owner_provider_id": policy.owner_provider_id,
            "collect_releases": policy.collect_releases,
            "max_commits_sample": policy.max_commits_sample,
        }
    )


def compute_policy_fingerprint(
    policy: DiscoveryPolicy,
    *,
    credential_scheme: TokenScheme,
    api_host: str = DEFAULT_GITHUB_API_HOST,
) -> str:
    """Return non-secret canonical fingerprint binding continuation to authz policy."""
    return _canonical_sha256(
        {
            "continuation_schema_version": CONTINUATION_SCHEMA_VERSION,
            "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
            "api_host": api_host.lower(),
            "credential_scheme": credential_scheme.value,
            "owner": policy.owner.lower(),
            "owner_provider_id": policy.owner_provider_id,
            "include_public": policy.include_public,
            "private_allowlist": sorted(policy.private_allowlist),
            "private_allowlist_numeric_ids": sorted(policy.private_allowlist_numeric_ids),
            "excluded_repos": sorted(item.lower() for item in policy.excluded_repos),
            "include_forks": policy.include_forks,
            "include_archived": policy.include_archived,
            "collect_releases": policy.collect_releases,
            "max_commits_sample": policy.max_commits_sample,
        }
    )


def compute_sync_state_digest(state: SyncState) -> str:
    """Return canonical digest of the starting MOD-02 SyncState."""
    return _canonical_sha256(state.model_dump(mode="json"))


def _parse_github_timestamp(raw: Any, field_name: str) -> datetime | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise GitHubResponseError(f"Invalid timestamp in GitHub field '{field_name}'.")
    normalised = raw.strip()
    if normalised.endswith("Z"):
        normalised = f"{normalised[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise GitHubResponseError(f"Malformed ISO timestamp in '{field_name}'.") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise GitHubResponseError(f"Timezone-naive timestamp in '{field_name}'.")
    return dt


def _parse_visibility(raw_repo: dict[str, Any]) -> RepositoryVisibility:
    vis = raw_repo.get("visibility")
    if isinstance(vis, str):
        try:
            return RepositoryVisibility(vis.lower())
        except ValueError as exc:
            raise GitHubResponseError(f"Unsupported repository visibility: '{vis}'.") from exc
    is_private = raw_repo.get("private")
    if isinstance(is_private, bool):
        return RepositoryVisibility.PRIVATE if is_private else RepositoryVisibility.PUBLIC
    raise GitHubResponseError("Repository metadata missing valid visibility.")


def _validate_owner_repo(full_name: str) -> tuple[str, str]:
    parts = full_name.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise GitHubResponseError(f"Invalid repository full_name: '{full_name}'.")
    return parts[0], parts[1]


def _sanitise_https_url(raw: Any) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        return None
    parsed = urllib.parse.urlsplit(raw.strip())
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return raw.strip()


def _is_repo_authorised(raw_repo: dict[str, Any], policy: DiscoveryPolicy) -> bool:
    node_id = raw_repo.get("node_id")
    full_name = raw_repo.get("full_name")
    if not isinstance(node_id, str) or not isinstance(full_name, str):
        return False
    owner_obj = raw_repo.get("owner")
    owner_login = owner_obj.get("login") if isinstance(owner_obj, dict) else None
    if not isinstance(owner_login, str) or owner_login.lower() != policy.owner.lower():
        return False
    if policy.owner_provider_id is not None:
        owner_id = owner_obj.get("id") if isinstance(owner_obj, dict) else None
        if isinstance(owner_id, bool) or owner_id != policy.owner_provider_id:
            return False

    excluded_lower = {item.lower() for item in policy.excluded_repos}
    if node_id in policy.excluded_repos or full_name.lower() in excluded_lower:
        return False
    if bool(raw_repo.get("fork", False)) and not policy.include_forks:
        return False
    if bool(raw_repo.get("archived", False)) and not policy.include_archived:
        return False

    visibility = _parse_visibility(raw_repo)
    if visibility == RepositoryVisibility.PUBLIC:
        return policy.include_public

    raw_id = raw_repo.get("id")
    numeric_match = (
        isinstance(raw_id, int)
        and not isinstance(raw_id, bool)
        and raw_id in policy.private_allowlist_numeric_ids
    )
    return node_id in policy.private_allowlist or numeric_match


def _decode_content_payload(raw_content: Any, *, max_file_bytes: int) -> bytes | None:
    if not isinstance(raw_content, dict):
        raise GitHubResponseError("Expected JSON object from GitHub contents endpoint.")
    item_type = raw_content.get("type")
    if item_type != "file":
        raise GitHubResponseError(f"Unsupported non-file repository entry type: '{item_type}'.")
    size = raw_content.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size > max_file_bytes:
        raise GitHubResponseError("Repository file exceeds configured max_file_bytes.")
    encoding = raw_content.get("encoding")
    if encoding != "base64":
        raise GitHubResponseError(f"Unsupported GitHub content encoding: '{encoding}'.")
    b64_text = raw_content.get("content")
    if not isinstance(b64_text, str):
        raise GitHubResponseError("Missing base64 content payload.")
    compact = "".join(b64_text.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise GitHubResponseError("Invalid base64 content from GitHub API.") from exc
    if len(decoded) > max_file_bytes:
        raise GitHubResponseError("Decoded file exceeds configured max_file_bytes.")
    if isinstance(size, int) and not isinstance(size, bool) and len(decoded) != size:
        raise GitHubResponseError("Decoded file size does not match advertised GitHub size.")
    return decoded


def _build_metadata_digest(raw_repo: dict[str, Any]) -> str:
    topics_raw = raw_repo.get("topics") or []
    topics = sorted({str(t) for t in topics_raw if isinstance(t, str)})
    payload = {
        "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
        "description": raw_repo.get("description"),
        "homepage": _sanitise_https_url(raw_repo.get("homepage")),
        "topics": topics,
    }
    return metadata_digest(payload)


def _extract_staged_summary(
    raw_repo: dict[str, Any],
    *,
    head_sha: str | None = None,
) -> StagedRepositorySummary:
    full_name = raw_repo.get("full_name")
    if not isinstance(full_name, str) or not full_name:
        raise GitHubResponseError("Repository metadata missing full_name.")
    owner, _ = _validate_owner_repo(full_name)
    default_branch = raw_repo.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        raise GitHubResponseError(f"Repository '{full_name}' missing default_branch.")
    node_id = raw_repo.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        raise GitHubResponseError("Repository metadata missing immutable node_id.")

    raw_id = raw_repo.get("id")
    numeric_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None
    topics_raw = raw_repo.get("topics") or []
    topics = tuple(sorted({str(t) for t in topics_raw if isinstance(t, str)}))

    try:
        return StagedRepositorySummary(
            node_id=node_id,
            numeric_id=numeric_id,
            full_name=full_name,
            owner=owner,
            default_branch=default_branch,
            visibility=_parse_visibility(raw_repo),
            archived=bool(raw_repo.get("archived", False)),
            fork=bool(raw_repo.get("fork", False)),
            pushed_at=_parse_github_timestamp(raw_repo.get("pushed_at"), "pushed_at"),
            created_at=_parse_github_timestamp(raw_repo.get("created_at"), "created_at"),
            updated_at=_parse_github_timestamp(raw_repo.get("updated_at"), "updated_at"),
            description=raw_repo.get("description")
            if isinstance(raw_repo.get("description"), str)
            else None,
            html_url=_sanitise_https_url(raw_repo.get("html_url")),
            homepage=_sanitise_https_url(raw_repo.get("homepage")),
            topics=topics,
            head_sha=head_sha,
            metadata_digest=_build_metadata_digest(raw_repo),
        )
    except ValidationError as exc:
        raise GitHubResponseError("Invalid repository metadata fields.") from exc


def _observation_from_summary(summary: StagedRepositorySummary) -> RepositoryObservation:
    try:
        return RepositoryObservation(
            node_id=summary.node_id,
            full_name=summary.full_name,
            default_branch=summary.default_branch,
            head_sha=summary.head_sha,
            pushed_at=summary.pushed_at,
            visibility=summary.visibility,
            archived=summary.archived,
            fork=summary.fork,
        )
    except ValidationError as exc:
        raise GitHubResponseError("Invalid repository observation metadata.") from exc


def _metadata_snapshot_from_summary(
    summary: StagedRepositorySummary,
    *,
    is_empty: bool,
) -> RepositoryMetadataSnapshot:
    return RepositoryMetadataSnapshot(
        node_id=summary.node_id,
        numeric_id=summary.numeric_id,
        full_name=summary.full_name,
        owner=summary.owner,
        description=summary.description,
        html_url=summary.html_url,
        homepage=summary.homepage,
        topics=summary.topics,
        pushed_at=summary.pushed_at,
        metadata_digest=summary.metadata_digest,
        is_empty=is_empty,
    )


class GitHubCollector:
    """Read-only GitHub REST collector integrated with MOD-02 change detection."""

    def __init__(
        self,
        *,
        client: RateLimitedGitHubClient,
        policy: DiscoveryPolicy,
        api_host: str = DEFAULT_GITHUB_API_HOST,
    ) -> None:
        if (
            client.max_requests != policy.max_requests
            or client.max_transferred_bytes != policy.max_transferred_bytes
            or client.max_response_bytes != policy.max_response_bytes
            or client.timeout_seconds != policy.timeout_seconds
            or client.max_retries != policy.max_retries
        ):
            raise ConfigValidationError(
                "RateLimitedGitHubClient resource limits must match DiscoveryPolicy."
            )
        self._client = client
        self._policy = policy
        self._api_host = api_host

    def _api_url(self, path: str, query: dict[str, str] | None = None) -> str:
        base = f"https://{self._api_host}{path}"
        if query:
            return f"{base}?{urllib.parse.urlencode(query)}"
        return base

    def _initial_discovery_url(self) -> str:
        scheme = self._client.credential.scheme
        if scheme == TokenScheme.GITHUB_APP:
            return self._api_url("/installation/repositories", {"per_page": "100"})
        if scheme == TokenScheme.FINE_GRAINED_PAT:
            if self._policy.private_allowlist or self._policy.private_allowlist_numeric_ids:
                return self._api_url(
                    "/user/repos",
                    {"per_page": "100", "affiliation": "owner", "sort": "updated"},
                )
            owner_q = urllib.parse.quote(self._policy.owner, safe="")
            return self._api_url(
                f"/users/{owner_q}/repos",
                {"per_page": "100", "type": "owner", "sort": "updated"},
            )
        raise GitHubAuthError("Unsupported GitHub credential scheme.")

    def _validate_discovery_url(self, url: str) -> str:
        validate_trusted_github_url(url, allowed_host=self._api_host)
        parsed = urllib.parse.urlsplit(url)
        scheme = self._client.credential.scheme
        expected_path = urllib.parse.urlsplit(self._initial_discovery_url()).path
        if parsed.path != expected_path:
            raise TransportSecurityError(
                f"Unexpected discovery pagination endpoint for {scheme.value}."
            )
        return url

    def _extract_repo_list(self, payload: Any) -> list[Any]:
        if self._client.credential.scheme == TokenScheme.GITHUB_APP:
            if not isinstance(payload, dict) or not isinstance(payload.get("repositories"), list):
                raise GitHubResponseError(
                    "Expected object with 'repositories' array from /installation/repositories."
                )
            repos_list: list[Any] = payload["repositories"]
            total_count = payload.get("total_count")
            if total_count is not None:
                if (
                    isinstance(total_count, bool)
                    or not isinstance(total_count, int)
                    or total_count < 0
                    or (total_count == 0 and len(repos_list) > 0)
                ):
                    raise GitHubResponseError("Invalid total_count in installation repositories.")
            return repos_list
        if not isinstance(payload, list):
            raise GitHubResponseError("Expected JSON array from repository discovery endpoint.")
        return payload

    def _discover_repositories(
        self,
        *,
        start_url: str | None = None,
        existing_summaries: dict[str, StagedRepositorySummary] | None = None,
    ) -> tuple[list[StagedRepositorySummary], bool, str | None, list[str]]:
        next_url: str | None = (
            self._validate_discovery_url(start_url)
            if start_url is not None
            else self._initial_discovery_url()
        )
        seen_urls: set[str] = set()
        seen_node_ids: set[str] = set(existing_summaries or {})
        seen_names: dict[str, str] = {
            s.full_name.lower(): s.node_id for s in (existing_summaries or {}).values()
        }
        discovered: list[StagedRepositorySummary] = []
        failures: list[str] = []
        discovery_complete = True
        pages = 0

        while next_url is not None:
            if pages >= self._policy.max_pages:
                discovery_complete = False
                failures.append("discovery_page_cap_reached")
                break
            if next_url in seen_urls:
                raise GitHubResponseError("Repeated pagination URL detected.")
            seen_urls.add(next_url)
            pages += 1

            try:
                payload, headers = self._client.get_json(next_url)
            except GitHubCollectorError as exc:
                discovery_complete = False
                failures.append(exc.code)
                break

            repo_items = self._extract_repo_list(payload)
            for raw_repo in repo_items:
                if not isinstance(raw_repo, dict):
                    raise GitHubResponseError("Repository entry must be a JSON object.")
                node_id = raw_repo.get("node_id")
                full_name = raw_repo.get("full_name")
                if not isinstance(node_id, str) or not node_id:
                    raise GitHubResponseError("Repository metadata missing immutable node_id.")
                if not isinstance(full_name, str) or not full_name:
                    raise GitHubResponseError("Repository metadata missing full_name.")
                _validate_owner_repo(full_name)
                norm_name = full_name.lower()
                if norm_name in seen_names and seen_names[norm_name] != node_id:
                    raise GitHubResponseError("Conflicting duplicate repository name metadata.")
                seen_names[norm_name] = node_id
                if node_id in seen_node_ids:
                    continue
                seen_node_ids.add(node_id)
                if _is_repo_authorised(raw_repo, self._policy):
                    if len(seen_node_ids) > self._policy.max_staged_repos:
                        raise GitHubBudgetExhaustedError("Configured max_staged_repos exceeded.")
                    discovered.append(_extract_staged_summary(raw_repo))

            raw_next = parse_next_link(headers.get("link"), allowed_host=self._api_host)
            next_url = self._validate_discovery_url(raw_next) if raw_next is not None else None

        return discovered, discovery_complete, next_url, failures

    def _resolve_head_sha(self, owner: str, repo: str, default_branch: str) -> str | None:
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo, safe="")
        branch_q = urllib.parse.quote(default_branch, safe="")
        url = self._api_url(f"/repos/{owner_q}/{repo_q}/commits/{branch_q}")
        status, data, _ = self._client.get_branch_head_json(url)
        if status == 409:
            msg = str(data.get("message", "")).lower() if isinstance(data, dict) else ""
            if "empty" in msg:
                return None
            raise GitHubResponseError("Unexpected HTTP 409 from branch head endpoint.")
        if not isinstance(data, dict):
            raise GitHubResponseError("Branch head endpoint returned non-object payload.")
        sha_val = data.get("sha")
        if not isinstance(sha_val, str):
            raise GitHubResponseError("Branch head endpoint missing commit SHA.")
        return sha_val

    def _fetch_single_repo_metadata(self, summary: StagedRepositorySummary) -> dict[str, Any]:
        owner, repo_name = _validate_owner_repo(summary.full_name)
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo_name, safe="")
        payload, _ = self._client.get_json(self._api_url(f"/repos/{owner_q}/{repo_q}"))
        if not isinstance(payload, dict):
            raise GitHubResponseError("Repository endpoint returned non-object payload.")
        return payload

    def _collect_languages(self, owner_q: str, repo_q: str) -> dict[str, int]:
        lang_resp = self._client.get_optional_file_json(
            self._api_url(f"/repos/{owner_q}/{repo_q}/languages")
        )
        if lang_resp is None or not isinstance(lang_resp[0], dict):
            return {}
        return {
            str(k): int(v)
            for k, v in lang_resp[0].items()
            if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
        }

    def _collect_release_tag(self, owner_q: str, repo_q: str) -> str | None:
        if not self._policy.collect_releases:
            return None
        rel_resp = self._client.get_optional_file_json(
            self._api_url(f"/repos/{owner_q}/{repo_q}/releases/latest")
        )
        if rel_resp is not None and isinstance(rel_resp[0], dict):
            tag = rel_resp[0].get("tag_name")
            if isinstance(tag, str):
                return tag
        return None

    def _collect_repo_evidence(
        self,
        summary: StagedRepositorySummary,
        obs: RepositoryObservation,
        bytes_remaining: int,
        analysis_policy_digest: str,
    ) -> tuple[CollectedRepositoryEvidence, int]:
        assert obs.head_sha is not None
        owner, repo_name = _validate_owner_repo(obs.full_name)
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo_name, safe="")
        sha = obs.head_sha

        fetched_files: dict[str, bytes] = {}
        bytes_used = 0

        def _record_file(path: str, data: bytes) -> None:
            nonlocal bytes_used
            if bytes_used + len(data) > bytes_remaining:
                raise GitHubBudgetExhaustedError("Aggregate collection byte budget exceeded.")
            fetched_files[path] = data
            bytes_used += len(data)

        readme_resp = self._client.get_optional_file_json(
            self._api_url(f"/repos/{owner_q}/{repo_q}/readme", {"ref": sha})
        )
        if readme_resp is not None:
            readme_json, _ = readme_resp
            readme_bytes = _decode_content_payload(
                readme_json, max_file_bytes=self._policy.max_file_bytes
            )
            if readme_bytes is not None and isinstance(readme_json, dict):
                readme_path = str(readme_json.get("path") or "README.md")
                _record_file(readme_path, readme_bytes)

        for manifest_path in MANIFEST_CANDIDATES:
            path_q = urllib.parse.quote(manifest_path, safe="/")
            manifest_resp = self._client.get_optional_file_json(
                self._api_url(f"/repos/{owner_q}/{repo_q}/contents/{path_q}", {"ref": sha})
            )
            if manifest_resp is None:
                continue
            manifest_json, _ = manifest_resp
            manifest_bytes = _decode_content_payload(
                manifest_json, max_file_bytes=self._policy.max_file_bytes
            )
            if manifest_bytes is not None:
                _record_file(manifest_path, manifest_bytes)

        languages = self._collect_languages(owner_q, repo_q)
        contrib = self._collect_contribution_evidence(owner_q, repo_q, sha)
        release_tag = self._collect_release_tag(owner_q, repo_q)

        # Verify branch head did not move mid-collection (stale SHA race check)
        rechecked_sha = self._resolve_head_sha(owner, repo_name, obs.default_branch)
        if rechecked_sha is None or rechecked_sha != sha:
            raise GitHubResponseError(
                f"Repository '{obs.node_id}' head SHA changed during collection."
            )

        digest_inputs = dict(fetched_files)
        digest_inputs["__meta__/contribution.json"] = contrib.model_dump_json().encode("utf-8")
        if languages:
            digest_inputs["__meta__/languages.json"] = str(sorted(languages.items())).encode(
                "utf-8"
            )
        if release_tag is not None:
            digest_inputs["__meta__/release_tag.txt"] = release_tag.encode("utf-8")
        digest = content_digest(digest_inputs)

        try:
            evidence = CollectedRepositoryEvidence(
                node_id=obs.node_id,
                numeric_id=summary.numeric_id,
                full_name=obs.full_name,
                owner=summary.owner,
                description=summary.description,
                html_url=summary.html_url,
                homepage=summary.homepage,
                topics=summary.topics,
                languages=languages,
                created_at=summary.created_at,
                updated_at=summary.updated_at,
                pushed_at=obs.pushed_at,
                commit_sha=sha,
                fetched_files=fetched_files,
                content_digest=digest,
                metadata_digest=summary.metadata_digest,
                analysis_policy_digest=analysis_policy_digest,
                contribution_evidence=contrib,
                release_tag=release_tag,
            )
        except ValidationError as exc:
            raise GitHubResponseError("Invalid collected repository evidence.") from exc
        return evidence, bytes_used

    def _collect_mutable_analysis_inputs(
        self,
        obs: RepositoryObservation,
        analysis_policy_digest: str,
    ) -> MutableAnalysisRefresh:
        assert obs.head_sha is not None
        owner, repo_name = _validate_owner_repo(obs.full_name)
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo_name, safe="")
        languages = self._collect_languages(owner_q, repo_q)
        contrib = self._collect_contribution_evidence(owner_q, repo_q, obs.head_sha)
        release_tag = self._collect_release_tag(owner_q, repo_q)
        return MutableAnalysisRefresh(
            node_id=obs.node_id,
            commit_sha=obs.head_sha,
            languages=languages,
            contribution_evidence=contrib,
            release_tag=release_tag,
            analysis_policy_digest=analysis_policy_digest,
        )

    def _collect_contribution_evidence(
        self, owner_q: str, repo_q: str, sha: str
    ) -> ContributionEvidence:
        commits_resp = self._client.get_optional_file_json(
            self._api_url(
                f"/repos/{owner_q}/{repo_q}/commits",
                {"sha": sha, "per_page": str(self._policy.max_commits_sample)},
            )
        )
        if commits_resp is None:
            return ContributionEvidence(scope="unavailable", is_sample_only=True)
        commits_json, _ = commits_resp
        if not isinstance(commits_json, list):
            raise GitHubResponseError("Expected JSON array from commits endpoint.")

        bounded = commits_json[: self._policy.max_commits_sample]
        matched = 0
        unknown = 0
        id_source: Literal["provider_user_id", "verified_login", "none"] = "none"

        for item in bounded:
            if not isinstance(item, dict):
                unknown += 1
                continue
            author = item.get("author")
            if not isinstance(author, dict):
                unknown += 1
                continue
            author_id = author.get("id")
            author_login = author.get("login")
            if self._policy.owner_provider_id is not None:
                if isinstance(author_id, int) and not isinstance(author_id, bool):
                    if author_id == self._policy.owner_provider_id:
                        matched += 1
                        id_source = "provider_user_id"
                    else:
                        unknown += 1
                else:
                    unknown += 1
            elif (
                isinstance(author_login, str) and author_login.lower() == self._policy.owner.lower()
            ):
                matched += 1
                id_source = "verified_login"
            else:
                unknown += 1

        return ContributionEvidence(
            scope="sampled_commits",
            sampled_commits=len(bounded),
            owner_matched_commits=matched,
            unknown_author_commits=unknown,
            is_sample_only=True,
            owner_identity_source=id_source,
        )

    def collect_and_reconcile(
        self,
        previous_state: SyncState,
        *,
        continuation: CollectionContinuationState | None = None,
    ) -> GitHubCollectionResult:
        """Discover authorised repos, fetch planned content, and reconcile with MOD-02."""
        expected_policy_fp = compute_policy_fingerprint(
            self._policy,
            credential_scheme=self._client.credential.scheme,
            api_host=self._api_host,
        )
        expected_state_digest = compute_sync_state_digest(previous_state)
        analysis_policy_digest = compute_analysis_policy_digest(self._policy)

        summaries_by_node: dict[str, StagedRepositorySummary] = {}
        obs_by_node: dict[str, RepositoryObservation] = {}
        staged_evidence: dict[str, CollectedRepositoryEvidence] = {}
        blocked_or_inaccessible: set[str] = set()
        pending_head: list[str] = []
        pending_revalidation: list[str] = []
        failures: list[str] = []

        if continuation is not None:
            if continuation.policy_fingerprint != expected_policy_fp:
                raise InputValidationError(
                    "Continuation state does not match current authorisation policy."
                )
            if continuation.base_state_digest != expected_state_digest:
                raise InputValidationError("Continuation state does not match starting SyncState.")
            summaries_by_node = dict(continuation.staged_summaries)
            for prev_obs in continuation.discovered_observations:
                obs_by_node[prev_obs.node_id] = prev_obs
            staged_evidence = dict(continuation.staged_evidence)
            blocked_or_inaccessible = set(continuation.blocked_or_inaccessible_node_ids)
            pending_head = list(continuation.pending_head_node_ids)
            if continuation.pending_revalidation_node_ids:
                pending_revalidation = list(continuation.pending_revalidation_node_ids)
            else:
                pending_revalidation = sorted(
                    nid
                    for nid in summaries_by_node
                    if nid not in blocked_or_inaccessible and nid not in pending_head
                )

        if continuation is None or not continuation.discovery_complete:
            start_url = (
                continuation.next_discovery_url
                if continuation is not None and not continuation.discovery_complete
                else None
            )
            new_summaries, discovery_complete, next_disc_url, disc_failures = (
                self._discover_repositories(
                    start_url=start_url,
                    existing_summaries=summaries_by_node,
                )
            )
            failures.extend(disc_failures)
            for summary in new_summaries:
                summaries_by_node[summary.node_id] = summary
                pending_head.append(summary.node_id)
        else:
            discovery_complete = True
            next_disc_url = None

        complete_inventory = discovery_complete and not blocked_or_inaccessible

        # Revalidate staged repositories when resuming after completed discovery (F-011)
        remaining_revalidation: list[str] = []
        revalidation_failed = False
        for idx, node_id in enumerate(pending_revalidation):
            if node_id in blocked_or_inaccessible:
                continue
            summary = summaries_by_node[node_id]
            try:
                fresh_raw = self._fetch_single_repo_metadata(summary)
                if fresh_raw.get("node_id") != node_id or not _is_repo_authorised(
                    fresh_raw, self._policy
                ):
                    blocked_or_inaccessible.add(node_id)
                    obs_by_node.pop(node_id, None)
                    staged_evidence.pop(node_id, None)
                    complete_inventory = False
                    failures.append(f"{node_id}:AUTHORISATION_REVOKED")
                    continue
                fresh_summary = _extract_staged_summary(fresh_raw)
                owner, repo_name = _validate_owner_repo(fresh_summary.full_name)
                fresh_sha = self._resolve_head_sha(owner, repo_name, fresh_summary.default_branch)
                fresh_summary = fresh_summary.model_copy(update={"head_sha": fresh_sha})
                summaries_by_node[node_id] = fresh_summary
                obs_by_node[node_id] = _observation_from_summary(fresh_summary)
                if node_id in pending_head:
                    pending_head.remove(node_id)
                prev_ev = staged_evidence.get(node_id)
                if prev_ev is not None and (fresh_sha is None or prev_ev.commit_sha != fresh_sha):
                    staged_evidence.pop(node_id, None)
            except (GitHubNotFoundError, GitHubPermissionError) as exc:
                blocked_or_inaccessible.add(node_id)
                obs_by_node.pop(node_id, None)
                staged_evidence.pop(node_id, None)
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
            except GitHubCollectorError as exc:
                revalidation_failed = True
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                remaining_revalidation.extend(pending_revalidation[idx:])
                break

        # Resolve head SHA for any newly discovered or previously pending-head repos (F-014)
        remaining_head: list[str] = []
        head_failed = False
        for idx, node_id in enumerate(pending_head):
            if node_id in blocked_or_inaccessible:
                continue
            summary = summaries_by_node[node_id]
            owner, repo_name = _validate_owner_repo(summary.full_name)
            try:
                head_sha = self._resolve_head_sha(owner, repo_name, summary.default_branch)
            except (GitHubNotFoundError, GitHubPermissionError) as exc:
                blocked_or_inaccessible.add(node_id)
                obs_by_node.pop(node_id, None)
                staged_evidence.pop(node_id, None)
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                continue
            except GitHubCollectorError as exc:
                head_failed = True
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                remaining_head.extend(pending_head[idx:])
                break
            updated = summary.model_copy(update={"head_sha": head_sha})
            summaries_by_node[node_id] = updated
            obs_by_node[node_id] = _observation_from_summary(updated)

        obs_tuple = tuple(obs_by_node[k] for k in sorted(obs_by_node))
        planned_ids = plan_content_fetch(previous_state, obs_tuple)

        valid_staged_evidence: dict[str, CollectedRepositoryEvidence] = {}
        for node_id, ev in staged_evidence.items():
            cur_obs = obs_by_node.get(node_id)
            if (
                cur_obs is not None
                and node_id not in blocked_or_inaccessible
                and cur_obs.head_sha == ev.commit_sha
            ):
                valid_staged_evidence[node_id] = ev

        fetched_evidence: dict[str, CollectedRepositoryEvidence] = dict(valid_staged_evidence)
        fetched_digests: dict[str, str] = {
            k: v.content_digest for k, v in valid_staged_evidence.items()
        }
        fetched_meta_digests: dict[str, str] = {}
        fetched_policy_digests: dict[str, str] = {}
        metadata_results: dict[str, RepositoryMetadataSnapshot] = {}

        for node_id, obs in obs_by_node.items():
            summary = summaries_by_node[node_id]
            fetched_meta_digests[node_id] = summary.metadata_digest
            fetched_policy_digests[node_id] = analysis_policy_digest
            metadata_results[node_id] = _metadata_snapshot_from_summary(
                summary,
                is_empty=(obs.head_sha is None),
            )

        total_bytes = sum(
            sum(len(b) for b in ev.fetched_files.values()) for ev in valid_staged_evidence.values()
        )
        pending_evidence: list[str] = []
        fetch_failed = False

        for idx, node_id in enumerate(planned_ids):
            if node_id in valid_staged_evidence:
                continue
            if node_id in remaining_revalidation or node_id in remaining_head:
                continue
            bytes_left = self._policy.max_total_bytes - total_bytes
            try:
                ev, used = self._collect_repo_evidence(
                    summaries_by_node[node_id],
                    obs_by_node[node_id],
                    bytes_left,
                    analysis_policy_digest,
                )
            except (GitHubNotFoundError, GitHubPermissionError) as exc:
                blocked_or_inaccessible.add(node_id)
                obs_by_node.pop(node_id, None)
                fetched_evidence.pop(node_id, None)
                fetched_digests.pop(node_id, None)
                metadata_results.pop(node_id, None)
                fetched_meta_digests.pop(node_id, None)
                fetched_policy_digests.pop(node_id, None)
                failures.append(f"{node_id}:{exc.code}")
                complete_inventory = False
                continue
            except GitHubCollectorError as exc:
                fetch_failed = True
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                if isinstance(exc, GitHubBudgetExhaustedError):
                    pending_evidence.extend(planned_ids[idx:])
                    break
                pending_evidence.append(node_id)
                continue
            fetched_evidence[node_id] = ev
            fetched_digests[node_id] = ev.content_digest
            total_bytes += used

        # Refresh mutable analysis inputs when policy changed but head SHA did not (F-016)
        mutable_refreshes: dict[str, MutableAnalysisRefresh] = {}
        prior_by_node = {e.observation.node_id: e for e in previous_state.entries}
        for node_id in sorted(obs_by_node):
            if node_id in planned_ids or node_id in blocked_or_inaccessible:
                continue
            obs = obs_by_node[node_id]
            if obs.head_sha is None:
                continue
            prior = prior_by_node.get(node_id)
            if (
                prior is not None
                and prior.analysis_policy_digest is not None
                and prior.analysis_policy_digest != analysis_policy_digest
            ):
                try:
                    mutable_refreshes[node_id] = self._collect_mutable_analysis_inputs(
                        obs, analysis_policy_digest
                    )
                except (GitHubNotFoundError, GitHubPermissionError) as exc:
                    blocked_or_inaccessible.add(node_id)
                    obs_by_node.pop(node_id, None)
                    fetched_evidence.pop(node_id, None)
                    fetched_digests.pop(node_id, None)
                    metadata_results.pop(node_id, None)
                    fetched_meta_digests.pop(node_id, None)
                    fetched_policy_digests.pop(node_id, None)
                    complete_inventory = False
                    failures.append(f"{node_id}:{exc.code}")
                except GitHubCollectorError as exc:
                    fetch_failed = True
                    complete_inventory = False
                    failures.append(f"{node_id}:{exc.code}")

        obs_tuple = tuple(obs_by_node[k] for k in sorted(obs_by_node))
        has_pending = bool(remaining_head or remaining_revalidation or pending_evidence)
        reconciliation: ReconciliationResult | None = None
        next_continuation: CollectionContinuationState | None = None

        if (
            not fetch_failed
            and not head_failed
            and not revalidation_failed
            and discovery_complete
            and not has_pending
        ):
            try:
                reconciliation = reconcile(
                    previous_state,
                    obs_tuple,
                    fetched_digests,
                    complete_inventory=complete_inventory,
                    fetched_metadata_digests=fetched_meta_digests,
                    fetched_analysis_policy_digests=fetched_policy_digests,
                )
            except InputValidationError:
                reconciliation = None
        else:
            if len(summaries_by_node) > self._policy.max_staged_repos:
                raise GitHubBudgetExhaustedError("Continuation exceeds max_staged_repos.")
            next_continuation = CollectionContinuationState(
                policy_fingerprint=expected_policy_fp,
                base_state_digest=expected_state_digest,
                discovery_complete=discovery_complete,
                next_discovery_url=next_disc_url if not discovery_complete else None,
                staged_summaries=summaries_by_node,
                discovered_observations=obs_tuple,
                staged_evidence=fetched_evidence,
                staged_metadata_digests=fetched_meta_digests,
                pending_head_node_ids=tuple(remaining_head),
                pending_revalidation_node_ids=tuple(remaining_revalidation),
                pending_evidence_node_ids=tuple(pending_evidence),
                blocked_or_inaccessible_node_ids=frozenset(blocked_or_inaccessible),
            )
            cont_bytes = len(next_continuation.model_dump_json().encode("utf-8"))
            if cont_bytes > self._policy.max_continuation_bytes:
                raise GitHubBudgetExhaustedError(
                    "Continuation state exceeds max_continuation_bytes."
                )

        return GitHubCollectionResult(
            observations=obs_tuple,
            metadata_results=metadata_results,
            fetched_evidence=fetched_evidence,
            mutable_refreshes=mutable_refreshes,
            reconciliation=reconciliation,
            continuation=next_continuation,
            complete_inventory=complete_inventory and not has_pending,
            discovery_complete=discovery_complete,
            requests_used=self._client.requests_used,
            total_bytes_fetched=total_bytes,
            bytes_transferred=self._client.bytes_transferred,
            partial_failures=tuple(failures),
            prior_node_ids=frozenset(e.observation.node_id for e in previous_state.entries),
            inaccessible_node_ids=frozenset(blocked_or_inaccessible),
        )

"""Read-only GitHub REST data collection engine (`MOD-01`, Task `T-303`)."""

import base64
import binascii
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
    plan_content_fetch,
    reconcile,
)
from careeros.collectors.models import (
    CollectedRepositoryEvidence,
    ContributionEvidence,
    DiscoveryPolicy,
    GitHubCollectionResult,
)
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    RateLimitedGitHubClient,
    parse_next_link,
)
from careeros.errors import (
    GitHubBudgetExhaustedError,
    GitHubCollectorError,
    GitHubResponseError,
    InputValidationError,
)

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


def _is_repo_authorised(raw_repo: dict[str, Any], policy: DiscoveryPolicy) -> bool:
    node_id = raw_repo.get("node_id")
    full_name = raw_repo.get("full_name")
    if not isinstance(node_id, str) or not isinstance(full_name, str):
        return False
    owner_obj = raw_repo.get("owner")
    owner_login = owner_obj.get("login") if isinstance(owner_obj, dict) else None
    if owner_login != policy.owner:
        return False
    if node_id in policy.excluded_repos or full_name in policy.excluded_repos:
        return False
    if bool(raw_repo.get("fork", False)) and not policy.include_forks:
        return False
    if bool(raw_repo.get("archived", False)) and not policy.include_archived:
        return False

    visibility = _parse_visibility(raw_repo)
    if visibility == RepositoryVisibility.PUBLIC:
        return policy.include_public
    return node_id in policy.private_allowlist or full_name in policy.private_allowlist


def _decode_content_payload(raw_content: Any, *, max_file_bytes: int) -> bytes | None:
    if not isinstance(raw_content, dict):
        raise GitHubResponseError("Expected JSON object from GitHub contents endpoint.")
    if raw_content.get("type") != "file":
        return None
    size = raw_content.get("size")
    if isinstance(size, int) and size > max_file_bytes:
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
    return decoded


class GitHubCollector:
    """Read-only GitHub REST collector integrated with MOD-02 change detection."""

    def __init__(
        self,
        *,
        client: RateLimitedGitHubClient,
        policy: DiscoveryPolicy,
        api_host: str = DEFAULT_GITHUB_API_HOST,
    ) -> None:
        self._client = client
        self._policy = policy
        self._api_host = api_host

    def _api_url(self, path: str, query: dict[str, str] | None = None) -> str:
        base = f"https://{self._api_host}{path}"
        if query:
            return f"{base}?{urllib.parse.urlencode(query)}"
        return base

    def _discover_repositories(self) -> tuple[list[dict[str, Any]], bool, list[str]]:
        use_auth_endpoint = bool(self._policy.private_allowlist)
        if use_auth_endpoint:
            next_url: str | None = self._api_url(
                "/user/repos",
                {"per_page": "100", "affiliation": "owner", "sort": "updated"},
            )
        else:
            owner_q = urllib.parse.quote(self._policy.owner, safe="")
            next_url = self._api_url(
                f"/users/{owner_q}/repos",
                {"per_page": "100", "type": "owner", "sort": "updated"},
            )

        seen_urls: set[str] = set()
        seen_node_ids: set[str] = set()
        discovered: list[dict[str, Any]] = []
        failures: list[str] = []
        complete_inventory = True
        pages = 0

        while next_url is not None:
            if pages >= self._policy.max_pages:
                complete_inventory = False
                failures.append("discovery_page_cap_reached")
                break
            if next_url in seen_urls:
                raise GitHubResponseError("Repeated pagination URL detected.")
            seen_urls.add(next_url)
            pages += 1

            try:
                payload, headers = self._client.get_json(next_url)
            except GitHubCollectorError as exc:
                complete_inventory = False
                failures.append(exc.code)
                break

            if not isinstance(payload, list):
                raise GitHubResponseError("Expected JSON array from repository discovery endpoint.")

            for raw_repo in payload:
                if not isinstance(raw_repo, dict):
                    raise GitHubResponseError("Repository entry must be a JSON object.")
                node_id = raw_repo.get("node_id")
                if not isinstance(node_id, str) or not node_id:
                    raise GitHubResponseError("Repository metadata missing immutable node_id.")
                if node_id in seen_node_ids:
                    continue
                seen_node_ids.add(node_id)
                if _is_repo_authorised(raw_repo, self._policy):
                    discovered.append(raw_repo)

            next_url = parse_next_link(headers.get("link"), allowed_host=self._api_host)

        return discovered, complete_inventory, failures

    def _resolve_head_sha(self, owner: str, repo: str, default_branch: str) -> str | None:
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo, safe="")
        branch_q = urllib.parse.quote(default_branch, safe="")
        url = self._api_url(f"/repos/{owner_q}/{repo_q}/commits/{branch_q}")
        resp = self._client.get_optional_json(url)
        if resp is None:
            return None
        data, _ = resp
        if not isinstance(data, dict):
            raise GitHubResponseError("Branch head endpoint returned non-object payload.")
        sha_val = data.get("sha")
        if not isinstance(sha_val, str):
            raise GitHubResponseError("Branch head endpoint missing commit SHA.")
        return sha_val

    def _collect_repo_evidence(
        self,
        raw_repo: dict[str, Any],
        obs: RepositoryObservation,
        bytes_remaining: int,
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

        readme_resp = self._client.get_optional_json(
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
            manifest_resp = self._client.get_optional_json(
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

        lang_resp = self._client.get_optional_json(
            self._api_url(f"/repos/{owner_q}/{repo_q}/languages")
        )
        languages: dict[str, int] = {}
        if lang_resp is not None and isinstance(lang_resp[0], dict):
            languages = {
                str(k): int(v)
                for k, v in lang_resp[0].items()
                if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
            }

        contrib = self._collect_contribution_evidence(owner_q, repo_q, sha)

        release_tag: str | None = None
        if self._policy.collect_releases:
            rel_resp = self._client.get_optional_json(
                self._api_url(f"/repos/{owner_q}/{repo_q}/releases/latest")
            )
            if rel_resp is not None and isinstance(rel_resp[0], dict):
                tag = rel_resp[0].get("tag_name")
                if isinstance(tag, str):
                    release_tag = tag

        # Verify branch head did not move mid-collection (stale SHA race check)
        rechecked_sha = self._resolve_head_sha(owner, repo_name, obs.default_branch)
        if rechecked_sha is None or rechecked_sha != sha:
            raise GitHubResponseError(
                f"Repository '{obs.node_id}' head SHA changed during collection."
            )

        # Include canonical contribution metadata alongside file bytes in content_digest
        digest_inputs = dict(fetched_files)
        digest_inputs["__meta__/contribution.json"] = contrib.model_dump_json().encode("utf-8")
        digest = content_digest(digest_inputs)

        topics_raw = raw_repo.get("topics") or []
        topics = tuple(str(t) for t in topics_raw if isinstance(t, str))
        raw_id = raw_repo.get("id")
        numeric_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None

        try:
            evidence = CollectedRepositoryEvidence(
                node_id=obs.node_id,
                numeric_id=numeric_id,
                full_name=obs.full_name,
                owner=owner,
                description=raw_repo.get("description"),
                html_url=raw_repo.get("html_url"),
                homepage=raw_repo.get("homepage") or None,
                topics=topics,
                languages=languages,
                created_at=_parse_github_timestamp(raw_repo.get("created_at"), "created_at"),
                updated_at=_parse_github_timestamp(raw_repo.get("updated_at"), "updated_at"),
                pushed_at=obs.pushed_at,
                commit_sha=sha,
                fetched_files=fetched_files,
                content_digest=digest,
                contribution_evidence=contrib,
                release_tag=release_tag,
            )
        except ValidationError as exc:
            raise GitHubResponseError("Invalid collected repository evidence.") from exc
        return evidence, bytes_used

    def _collect_contribution_evidence(
        self, owner_q: str, repo_q: str, sha: str
    ) -> ContributionEvidence:
        commits_resp = self._client.get_optional_json(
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

        matched = 0
        unknown = 0
        id_source: Literal["provider_user_id", "verified_login", "none"] = "none"
        for item in commits_json:
            if not isinstance(item, dict):
                continue
            author = item.get("author")
            if not isinstance(author, dict):
                unknown += 1
                continue
            author_id = author.get("id")
            author_login = author.get("login")
            if (
                self._policy.owner_provider_id is not None
                and isinstance(author_id, int)
                and author_id == self._policy.owner_provider_id
            ):
                matched += 1
                id_source = "provider_user_id"
            elif isinstance(author_login, str) and author_login == self._policy.owner:
                matched += 1
                if id_source == "none":
                    id_source = "verified_login"

        return ContributionEvidence(
            scope="sampled_commits",
            sampled_commits=len(commits_json),
            owner_matched_commits=matched,
            unknown_author_commits=unknown,
            is_sample_only=True,
            owner_identity_source=id_source,
        )

    def collect_and_reconcile(self, previous_state: SyncState) -> GitHubCollectionResult:
        """Discover authorised repos, fetch planned content, and reconcile with MOD-02."""
        raw_repos, complete_inventory, failures = self._discover_repositories()
        observations: list[RepositoryObservation] = []

        for raw_repo in raw_repos:
            full_name = str(raw_repo["full_name"])
            owner, repo_name = _validate_owner_repo(full_name)
            default_branch = raw_repo.get("default_branch")
            if not isinstance(default_branch, str) or not default_branch:
                raise GitHubResponseError(f"Repository '{full_name}' missing default_branch.")

            try:
                head_sha = self._resolve_head_sha(owner, repo_name, default_branch)
            except GitHubCollectorError as exc:
                complete_inventory = False
                failures.append(f"{raw_repo['node_id']}:{exc.code}")
                continue

            try:
                obs = RepositoryObservation(
                    node_id=str(raw_repo["node_id"]),
                    full_name=full_name,
                    default_branch=default_branch,
                    head_sha=head_sha,
                    pushed_at=_parse_github_timestamp(raw_repo.get("pushed_at"), "pushed_at"),
                    visibility=_parse_visibility(raw_repo),
                    archived=bool(raw_repo.get("archived", False)),
                    fork=bool(raw_repo.get("fork", False)),
                )
            except ValidationError as exc:
                raise GitHubResponseError("Invalid repository observation metadata.") from exc
            observations.append(obs)

        obs_tuple = tuple(observations)
        planned_ids = plan_content_fetch(previous_state, obs_tuple)
        raw_by_node = {str(r["node_id"]): r for r in raw_repos}
        obs_by_node = {o.node_id: o for o in obs_tuple}

        fetched_evidence: dict[str, CollectedRepositoryEvidence] = {}
        fetched_digests: dict[str, str] = {}
        total_bytes = 0
        fetch_failed = False

        for node_id in planned_ids:
            bytes_left = self._policy.max_total_bytes - total_bytes
            try:
                ev, used = self._collect_repo_evidence(
                    raw_by_node[node_id], obs_by_node[node_id], bytes_left
                )
            except GitHubCollectorError as exc:
                fetch_failed = True
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                continue
            fetched_evidence[node_id] = ev
            fetched_digests[node_id] = ev.content_digest
            total_bytes += used

        reconciliation: ReconciliationResult | None = None
        if not fetch_failed:
            try:
                reconciliation = reconcile(
                    previous_state,
                    obs_tuple,
                    fetched_digests,
                    complete_inventory=complete_inventory,
                )
            except InputValidationError:
                reconciliation = None

        return GitHubCollectionResult(
            observations=obs_tuple,
            fetched_evidence=fetched_evidence,
            reconciliation=reconciliation,
            complete_inventory=complete_inventory,
            requests_used=self._client.requests_used,
            total_bytes_fetched=total_bytes,
            partial_failures=tuple(failures),
            prior_node_ids=frozenset(e.observation.node_id for e in previous_state.entries),
        )

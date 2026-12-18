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
    metadata_digest,
    plan_content_fetch,
    reconcile,
)
from careeros.collectors.models import (
    CollectedRepositoryEvidence,
    CollectionContinuationState,
    ContributionEvidence,
    DiscoveryPolicy,
    GitHubCollectionResult,
    TokenScheme,
)
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    RateLimitedGitHubClient,
    parse_next_link,
)
from careeros.errors import (
    ConfigValidationError,
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubCollectorError,
    GitHubResponseError,
    InputValidationError,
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


def _build_metadata_digest(
    raw_repo: dict[str, Any],
    *,
    max_commits_sample: int,
) -> str:
    topics_raw = raw_repo.get("topics") or []
    topics = sorted({str(t) for t in topics_raw if isinstance(t, str)})
    payload = {
        "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
        "description": raw_repo.get("description"),
        "homepage": raw_repo.get("homepage") or None,
        "topics": topics,
        "max_commits_sample": max_commits_sample,
    }
    return metadata_digest(payload)


class GitHubCollector:
    """Read-only GitHub REST collector integrated with MOD-02 change detection."""

    def __init__(
        self,
        *,
        client: RateLimitedGitHubClient,
        policy: DiscoveryPolicy,
        api_host: str = DEFAULT_GITHUB_API_HOST,
    ) -> None:
        if client.max_requests != policy.max_requests:
            raise ConfigValidationError(
                "RateLimitedGitHubClient.max_requests must match DiscoveryPolicy.max_requests."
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

    def _extract_repo_list(self, payload: Any) -> list[Any]:
        if self._client.credential.scheme == TokenScheme.GITHUB_APP:
            if not isinstance(payload, dict) or not isinstance(payload.get("repositories"), list):
                raise GitHubResponseError(
                    "Expected object with 'repositories' array from /installation/repositories."
                )
            total_count = payload.get("total_count")
            if total_count is not None and (
                isinstance(total_count, bool) or not isinstance(total_count, int)
            ):
                raise GitHubResponseError("Invalid total_count in installation repositories.")
            repos_list: list[Any] = payload["repositories"]
            return repos_list
        if not isinstance(payload, list):
            raise GitHubResponseError("Expected JSON array from repository discovery endpoint.")
        return payload

    def _discover_repositories(
        self, start_url: str | None = None
    ) -> tuple[list[dict[str, Any]], bool, str | None, list[str]]:
        next_url: str | None = start_url or self._initial_discovery_url()
        seen_urls: set[str] = set()
        seen_node_ids: set[str] = set()
        seen_names: dict[str, str] = {}
        discovered: list[dict[str, Any]] = []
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
                norm_name = full_name.lower()
                if norm_name in seen_names and seen_names[norm_name] != node_id:
                    raise GitHubResponseError("Conflicting duplicate repository name metadata.")
                seen_names[norm_name] = node_id
                if node_id in seen_node_ids:
                    continue
                seen_node_ids.add(node_id)
                if _is_repo_authorised(raw_repo, self._policy):
                    discovered.append(raw_repo)

            next_url = parse_next_link(headers.get("link"), allowed_host=self._api_host)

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

        lang_resp = self._client.get_optional_file_json(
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
            rel_resp = self._client.get_optional_file_json(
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

        digest_inputs = dict(fetched_files)
        digest_inputs["__meta__/contribution.json"] = contrib.model_dump_json().encode("utf-8")
        if languages:
            digest_inputs["__meta__/languages.json"] = str(sorted(languages.items())).encode(
                "utf-8"
            )
        if release_tag is not None:
            digest_inputs["__meta__/release_tag.txt"] = release_tag.encode("utf-8")
        digest = content_digest(digest_inputs)
        meta_digest = _build_metadata_digest(
            raw_repo,
            max_commits_sample=self._policy.max_commits_sample,
        )

        topics_raw = raw_repo.get("topics") or []
        topics = tuple(sorted({str(t) for t in topics_raw if isinstance(t, str)}))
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
                metadata_digest=meta_digest,
                contribution_evidence=contrib,
                release_tag=release_tag,
            )
        except ValidationError as exc:
            raise GitHubResponseError("Invalid collected repository evidence.") from exc
        return evidence, bytes_used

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
                isinstance(author_login, str)
                and author_login.lower() == self._policy.owner.lower()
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
        if continuation is not None and continuation.discovery_complete:
            raw_repos: list[dict[str, Any]] = []
            discovery_complete = True
            next_disc_url: str | None = None
            failures: list[str] = []
        else:
            start_url = (
                continuation.next_discovery_url
                if continuation is not None and not continuation.discovery_complete
                else None
            )
            raw_repos, discovery_complete, next_disc_url, failures = self._discover_repositories(
                start_url=start_url
            )
        complete_inventory = discovery_complete

        obs_by_node: dict[str, RepositoryObservation] = {}
        raw_by_node: dict[str, dict[str, Any]] = {}
        if continuation is not None:
            for prev_obs in continuation.discovered_observations:
                obs_by_node[prev_obs.node_id] = prev_obs
            for k_raw, v_raw in continuation.staged_raw_repos.items():
                raw_by_node[k_raw] = dict(v_raw)
        for raw_repo in raw_repos:
            full_name = str(raw_repo["full_name"])
            owner, repo_name = _validate_owner_repo(full_name)
            default_branch = raw_repo.get("default_branch")
            if not isinstance(default_branch, str) or not default_branch:
                raise GitHubResponseError(f"Repository '{full_name}' missing default_branch.")
            node_id = str(raw_repo["node_id"])
            raw_by_node[node_id] = raw_repo
            try:
                head_sha = self._resolve_head_sha(owner, repo_name, default_branch)
            except GitHubCollectorError as exc:
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                continue
            try:
                obs_by_node[node_id] = RepositoryObservation(
                    node_id=node_id,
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

        obs_tuple = tuple(obs_by_node[k] for k in sorted(obs_by_node))
        planned_ids = plan_content_fetch(previous_state, obs_tuple)

        staged_evidence: dict[str, CollectedRepositoryEvidence] = {}
        staged_meta_digests: dict[str, str] = {}
        if continuation is not None:
            for node_id, ev in continuation.staged_evidence.items():
                cur_obs = obs_by_node.get(node_id)
                if cur_obs is not None and cur_obs.head_sha == ev.commit_sha:
                    staged_evidence[node_id] = ev
                    staged_meta_digests[node_id] = ev.metadata_digest

        fetched_evidence: dict[str, CollectedRepositoryEvidence] = dict(staged_evidence)
        fetched_digests: dict[str, str] = {k: v.content_digest for k, v in staged_evidence.items()}
        fetched_meta_digests: dict[str, str] = dict(staged_meta_digests)

        # Compute metadata digest for already-observed repos without re-downloading READMEs
        prior_by_node = {e.observation.node_id: e for e in previous_state.entries}
        for node_id, raw_repo in raw_by_node.items():
            if node_id not in planned_ids and node_id not in fetched_meta_digests:
                prior = prior_by_node.get(node_id)
                if prior is not None and prior.metadata_digest is not None:
                    fetched_meta_digests[node_id] = _build_metadata_digest(
                        raw_repo,
                        max_commits_sample=self._policy.max_commits_sample,
                    )

        total_bytes = sum(
            sum(len(b) for b in ev.fetched_files.values()) for ev in staged_evidence.values()
        )
        pending: list[str] = []
        fetch_failed = False

        for idx, node_id in enumerate(planned_ids):
            if node_id in staged_evidence:
                continue
            if node_id not in raw_by_node:
                fetch_failed = True
                complete_inventory = False
                pending.extend(planned_ids[idx:])
                break
            bytes_left = self._policy.max_total_bytes - total_bytes
            try:
                ev, used = self._collect_repo_evidence(
                    raw_by_node[node_id], obs_by_node[node_id], bytes_left
                )
            except GitHubCollectorError as exc:
                fetch_failed = True
                complete_inventory = False
                failures.append(f"{node_id}:{exc.code}")
                if isinstance(exc, GitHubBudgetExhaustedError):
                    pending.extend(planned_ids[idx:])
                    break
                continue
            fetched_evidence[node_id] = ev
            fetched_digests[node_id] = ev.content_digest
            fetched_meta_digests[node_id] = ev.metadata_digest
            total_bytes += used

        reconciliation: ReconciliationResult | None = None
        next_continuation: CollectionContinuationState | None = None
        if not fetch_failed and discovery_complete:
            try:
                reconciliation = reconcile(
                    previous_state,
                    obs_tuple,
                    fetched_digests,
                    complete_inventory=complete_inventory,
                    fetched_metadata_digests=fetched_meta_digests,
                )
            except InputValidationError:
                reconciliation = None
        else:
            next_continuation = CollectionContinuationState(
                discovery_complete=discovery_complete,
                next_discovery_url=next_disc_url if not discovery_complete else None,
                discovered_observations=obs_tuple,
                staged_raw_repos=raw_by_node,
                staged_evidence=fetched_evidence,
                staged_metadata_digests=fetched_meta_digests,
                pending_node_ids=tuple(pending),
            )

        return GitHubCollectionResult(
            observations=obs_tuple,
            fetched_evidence=fetched_evidence,
            reconciliation=reconciliation,
            continuation=next_continuation,
            complete_inventory=complete_inventory,
            discovery_complete=discovery_complete,
            requests_used=self._client.requests_used,
            total_bytes_fetched=total_bytes,
            bytes_transferred=self._client.bytes_transferred,
            partial_failures=tuple(failures),
            prior_node_ids=frozenset(e.observation.node_id for e in previous_state.entries),
        )

"""Typed models, credentials, discovery policies, and continuation contracts (`MOD-01`)."""

from enum import StrEnum
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, field_validator

from careeros.change_detection import (
    CommitSha,
    NonEmpty,
    ReconciliationResult,
    RepositoryObservation,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime


class TokenScheme(StrEnum):
    """Supported read-only GitHub credential types."""

    GITHUB_APP = "github_app"
    FINE_GRAINED_PAT = "fine_grained_pat"


class GitHubTokenCredential:
    """Injected read-only GitHub credential that never exposes its secret in repr/str."""

    __slots__ = ("_scheme", "_token")

    def __init__(self, token: str, *, scheme: TokenScheme = TokenScheme.GITHUB_APP) -> None:
        if not isinstance(scheme, TokenScheme):
            raise ValueError("Invalid GitHub token scheme.")
        cleaned = token.strip()
        if not cleaned or "\r" in cleaned or "\n" in cleaned:
            raise ValueError("GitHub token must be a non-empty single-line string.")
        self._token = cleaned
        self._scheme = scheme

    @property
    def scheme(self) -> TokenScheme:
        """Return credential scheme without exposing secret."""
        return self._scheme

    def authorization_header(self) -> str:
        """Return HTTP Authorization header value for trusted GitHub API requests only."""
        return f"Bearer {self._token}"

    def __repr__(self) -> str:
        return f"GitHubTokenCredential(scheme={self._scheme.value!r}, redacted=True)"

    def __str__(self) -> str:
        return self.__repr__()


class DiscoveryPolicy(StrictBaseModel):
    """Explicit, restrictive-by-default GitHub discovery and budget policy."""

    owner: NonEmpty
    owner_provider_id: StrictInt | None = Field(default=None, ge=1)
    include_public: StrictBool = False
    private_allowlist: frozenset[NonEmpty] = Field(default_factory=frozenset)
    private_allowlist_numeric_ids: frozenset[StrictInt] = Field(default_factory=frozenset)
    excluded_repos: frozenset[NonEmpty] = Field(default_factory=frozenset)
    include_forks: StrictBool = False
    include_archived: StrictBool = False
    collect_releases: StrictBool = False
    max_pages: StrictInt = Field(default=10, ge=1, le=100)
    max_requests: StrictInt = Field(default=100, ge=1, le=1000)
    max_file_bytes: StrictInt = Field(default=262_144, ge=256, le=5_242_880)
    max_total_bytes: StrictInt = Field(default=2_097_152, ge=1024, le=20_971_520)
    max_transferred_bytes: StrictInt = Field(default=10_485_760, ge=1024, le=52_428_800)
    max_commits_sample: StrictInt = Field(default=20, ge=1, le=100)

    @field_validator("private_allowlist")
    @classmethod
    def _reject_mutable_names_in_private_allowlist(cls, value: frozenset[str]) -> frozenset[str]:
        for entry in value:
            if "/" in entry or " " in entry:
                raise ValueError(
                    "private_allowlist requires immutable node_ids, not mutable owner/repo names."
                )
        return value


class ContributionEvidence(StrictBaseModel):
    """Bounded commit-sample evidence separating repo features from owner contribution."""

    scope: Literal["sampled_commits", "empty_repository", "unavailable"]
    sampled_commits: StrictInt = Field(default=0, ge=0)
    owner_matched_commits: StrictInt = Field(default=0, ge=0)
    unknown_author_commits: StrictInt = Field(default=0, ge=0)
    is_sample_only: StrictBool = True
    owner_identity_source: Literal["provider_user_id", "verified_login", "none"] = "none"


class CollectedRepositoryEvidence(StrictBaseModel):
    """Validated metadata and selective raw bytes collected at an immutable commit SHA."""

    node_id: NonEmpty
    numeric_id: StrictInt | None = Field(default=None, ge=1)
    full_name: NonEmpty
    owner: NonEmpty
    description: StrictStr | None = None
    html_url: StrictStr | None = None
    homepage: StrictStr | None = None
    topics: tuple[StrictStr, ...] = ()
    languages: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    created_at: UtcDatetime | None = None
    updated_at: UtcDatetime | None = None
    pushed_at: UtcDatetime | None = None
    commit_sha: CommitSha
    fetched_files: dict[StrictStr, bytes] = Field(default_factory=dict)
    content_digest: Sha256Digest
    metadata_digest: Sha256Digest
    contribution_evidence: ContributionEvidence
    release_tag: StrictStr | None = None


class CollectionContinuationState(StrictBaseModel):
    """Bounded in-memory staging contract for resuming budget-exhausted collections."""

    discovery_complete: StrictBool = False
    next_discovery_url: StrictStr | None = None
    discovered_observations: tuple[RepositoryObservation, ...] = ()
    staged_raw_repos: dict[StrictStr, dict[StrictStr, object]] = Field(default_factory=dict)
    staged_evidence: dict[StrictStr, CollectedRepositoryEvidence] = Field(default_factory=dict)
    staged_metadata_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    pending_node_ids: tuple[StrictStr, ...] = ()


class GitHubCollectionResult(StrictBaseModel):
    """Output of a bounded, read-only GitHub collection & MOD-02 reconciliation pass."""

    observations: tuple[RepositoryObservation, ...] = ()
    fetched_evidence: dict[StrictStr, CollectedRepositoryEvidence] = Field(default_factory=dict)
    reconciliation: ReconciliationResult | None = None
    continuation: CollectionContinuationState | None = None
    complete_inventory: StrictBool
    discovery_complete: StrictBool = True
    requests_used: StrictInt = Field(ge=0)
    total_bytes_fetched: StrictInt = Field(ge=0)
    bytes_transferred: StrictInt = Field(default=0, ge=0)
    partial_failures: tuple[StrictStr, ...] = ()
    prior_node_ids: frozenset[StrictStr] = Field(default_factory=frozenset)

    @property
    def blocked_node_ids(self) -> frozenset[str]:
        """Return blocked node IDs from reconciliation, or all known IDs if incomplete."""
        if self.reconciliation is not None:
            return self.reconciliation.blocked_node_ids
        return self.prior_node_ids | frozenset(obs.node_id for obs in self.observations)

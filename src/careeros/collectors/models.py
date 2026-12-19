"""Typed models, credentials, discovery policies, and continuation contracts (`MOD-01`)."""

import base64
import binascii
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BeforeValidator,
    Field,
    PlainSerializer,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from careeros.change_detection import (
    CommitSha,
    NonEmpty,
    ReconciliationResult,
    RepositoryObservation,
    RepositoryVisibility,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime

CONTINUATION_SCHEMA_VERSION = "1.0.0"


def _decode_b64_or_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return base64.b64decode(value.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64-encoded binary payload.") from exc
    raise ValueError("Expected bytes or base64 string.")


def _encode_b64_bytes(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


LosslessBase64Bytes = Annotated[
    bytes,
    BeforeValidator(_decode_b64_or_bytes),
    PlainSerializer(_encode_b64_bytes, return_type=str, when_used="json"),
]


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
    max_response_bytes: StrictInt = Field(default=1_048_576, ge=256, le=5_242_880)
    max_transferred_bytes: StrictInt = Field(default=10_485_760, ge=1024, le=52_428_800)
    timeout_seconds: StrictFloat = Field(default=10.0, gt=0.0, le=60.0)
    max_retries: StrictInt = Field(default=2, ge=0, le=5)
    max_commits_sample: StrictInt = Field(default=20, ge=1, le=100)
    max_staged_repos: StrictInt = Field(default=250, ge=1, le=2000)
    max_continuation_bytes: StrictInt = Field(default=4_194_304, ge=1024, le=10_485_760)

    @field_validator("private_allowlist")
    @classmethod
    def _reject_mutable_names_in_private_allowlist(cls, value: frozenset[str]) -> frozenset[str]:
        for entry in value:
            if "/" in entry or " " in entry:
                raise ValueError(
                    "private_allowlist requires immutable node_ids, not mutable owner/repo names."
                )
        return value

    @model_validator(mode="after")
    def _validate_budget_hierarchy(self) -> "DiscoveryPolicy":
        if self.max_transferred_bytes < self.max_response_bytes:
            raise ValueError("max_transferred_bytes must be >= max_response_bytes.")
        if self.max_total_bytes < self.max_file_bytes:
            raise ValueError("max_total_bytes must be >= max_file_bytes.")
        return self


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
    fetched_files: dict[StrictStr, LosslessBase64Bytes] = Field(default_factory=dict)
    content_digest: Sha256Digest
    metadata_digest: Sha256Digest
    analysis_policy_digest: Sha256Digest | None = None
    contribution_evidence: ContributionEvidence
    release_tag: StrictStr | None = None


class StagedRepositorySummary(StrictBaseModel):
    """Strict, allowlisted repository staging record (never retains raw provider payloads)."""

    node_id: NonEmpty
    numeric_id: StrictInt | None = Field(default=None, ge=1)
    full_name: NonEmpty
    owner: NonEmpty
    default_branch: NonEmpty
    visibility: RepositoryVisibility
    archived: StrictBool = False
    fork: StrictBool = False
    pushed_at: UtcDatetime | None = None
    created_at: UtcDatetime | None = None
    updated_at: UtcDatetime | None = None
    description: StrictStr | None = None
    html_url: StrictStr | None = None
    homepage: StrictStr | None = None
    topics: tuple[StrictStr, ...] = ()
    head_sha: CommitSha | None = None
    metadata_digest: Sha256Digest


class RepositoryMetadataSnapshot(StrictBaseModel):
    """Validated metadata delivered downstream for every observed repository."""

    node_id: NonEmpty
    numeric_id: StrictInt | None = Field(default=None, ge=1)
    full_name: NonEmpty
    owner: NonEmpty
    description: StrictStr | None = None
    html_url: StrictStr | None = None
    homepage: StrictStr | None = None
    topics: tuple[StrictStr, ...] = ()
    pushed_at: UtcDatetime | None = None
    metadata_digest: Sha256Digest
    is_empty: StrictBool = False


class MutableAnalysisRefresh(StrictBaseModel):
    """Refreshed mutable analysis inputs collected without re-downloading READMEs."""

    node_id: NonEmpty
    commit_sha: CommitSha
    languages: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    contribution_evidence: ContributionEvidence
    release_tag: StrictStr | None = None
    analysis_policy_digest: Sha256Digest


class CollectionContinuationState(StrictBaseModel):
    """Versioned, policy-bound, allowlisted staging contract for resuming collections."""

    schema_version: NonEmpty = CONTINUATION_SCHEMA_VERSION
    policy_fingerprint: Sha256Digest
    base_state_digest: Sha256Digest
    discovery_complete: StrictBool = False
    next_discovery_url: StrictStr | None = None
    staged_summaries: dict[StrictStr, StagedRepositorySummary] = Field(default_factory=dict)
    discovered_observations: tuple[RepositoryObservation, ...] = ()
    staged_evidence: dict[StrictStr, CollectedRepositoryEvidence] = Field(default_factory=dict)
    staged_metadata_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    pending_head_node_ids: tuple[StrictStr, ...] = ()
    pending_revalidation_node_ids: tuple[StrictStr, ...] = ()
    pending_evidence_node_ids: tuple[StrictStr, ...] = ()
    blocked_or_inaccessible_node_ids: frozenset[StrictStr] = Field(default_factory=frozenset)

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value != CONTINUATION_SCHEMA_VERSION:
            raise ValueError(f"Unsupported continuation schema_version: '{value}'.")
        return value

    @model_validator(mode="after")
    def _validate_internal_references(self) -> "CollectionContinuationState":
        if self.discovery_complete and self.next_discovery_url is not None:
            raise ValueError("next_discovery_url must be None when discovery_complete is True.")
        summary_ids = set(self.staged_summaries)
        for ev_id in self.staged_evidence:
            if ev_id not in summary_ids:
                raise ValueError(f"staged_evidence references unknown node_id '{ev_id}'.")
        for obs in self.discovered_observations:
            if obs.node_id not in summary_ids:
                raise ValueError(
                    f"discovered_observations references unknown node_id '{obs.node_id}'."
                )
        for pending_id in (
            *self.pending_head_node_ids,
            *self.pending_revalidation_node_ids,
            *self.pending_evidence_node_ids,
        ):
            if pending_id not in summary_ids:
                raise ValueError(f"Pending list references unknown node_id '{pending_id}'.")
            if pending_id in self.blocked_or_inaccessible_node_ids:
                raise ValueError(
                    f"node_id '{pending_id}' cannot be both pending and blocked/inaccessible."
                )
        for blocked_id in self.blocked_or_inaccessible_node_ids:
            if blocked_id in self.staged_evidence:
                raise ValueError(f"Blocked node_id '{blocked_id}' cannot retain staged_evidence.")
        return self


class GitHubCollectionResult(StrictBaseModel):
    """Output of a bounded, read-only GitHub collection & MOD-02 reconciliation pass."""

    observations: tuple[RepositoryObservation, ...] = ()
    metadata_results: dict[StrictStr, RepositoryMetadataSnapshot] = Field(default_factory=dict)
    fetched_evidence: dict[StrictStr, CollectedRepositoryEvidence] = Field(default_factory=dict)
    mutable_refreshes: dict[StrictStr, MutableAnalysisRefresh] = Field(default_factory=dict)
    reconciliation: ReconciliationResult | None = None
    continuation: CollectionContinuationState | None = None
    complete_inventory: StrictBool
    discovery_complete: StrictBool = True
    requests_used: StrictInt = Field(ge=0)
    total_bytes_fetched: StrictInt = Field(ge=0)
    bytes_transferred: StrictInt = Field(default=0, ge=0)
    partial_failures: tuple[StrictStr, ...] = ()
    prior_node_ids: frozenset[StrictStr] = Field(default_factory=frozenset)
    inaccessible_node_ids: frozenset[StrictStr] = Field(default_factory=frozenset)

    @property
    def blocked_node_ids(self) -> frozenset[str]:
        """Return blocked node IDs, or all known IDs if incomplete."""
        if self.reconciliation is not None:
            return self.reconciliation.blocked_node_ids | self.inaccessible_node_ids
        staged_ids = (
            frozenset(self.continuation.staged_summaries)
            if self.continuation is not None
            else frozenset()
        )
        return (
            self.prior_node_ids
            | frozenset(obs.node_id for obs in self.observations)
            | self.inaccessible_node_ids
            | staged_ids
        )

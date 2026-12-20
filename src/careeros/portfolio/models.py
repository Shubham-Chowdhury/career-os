"""Strict versioned contracts for Portfolio Content Automation (`MOD-06B`, `T-602`)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, field_validator

from careeros.knowledge.entities import Sha256Digest, StableId
from careeros.models.common import StrictBaseModel

PORTFOLIO_SCHEMA_VERSION: Final[Literal["1.0.0"]] = "1.0.0"
DEFAULT_CONTENT_PATH: Final[str] = "src/data/portfolio-content.json"
DEFAULT_PUBLIC_CV_PATH: Final[str] = "public/cv/resume.pdf"


class OwnershipPolicy(StrEnum):
    """Authoritative five-tier portfolio field ownership policies (`docs/PORTFOLIO_INTEGRATION`)."""

    OWNER_MANAGED = "OWNER_MANAGED"
    CAREEROS_MANAGED = "CAREEROS_MANAGED"
    SHARED_REVIEW = "SHARED_REVIEW"
    IMMUTABLE = "IMMUTABLE"
    PRIVATE_ONLY = "PRIVATE_ONLY"


class AdapterStatus(StrEnum):
    """Discovery status for a target portfolio repository."""

    READY = "ready"
    UNSUPPORTED_HARDCODED_TSX = "unsupported_hardcoded_tsx"
    UNSUPPORTED_FRAMEWORK = "unsupported_framework"
    MISSING_CONTENT_FILE = "missing_content_file"
    MOVED_CONTENT_FILE = "moved_content_file"
    INVALID_CONTENT = "invalid_content"
    CONTRACT_CHANGED = "contract_changed"


class ConflictReason(StrEnum):
    """Machine-readable conflict and safety reasons covering all 13 reconciliation scenarios."""

    THREE_WAY_CONFLICT = "three_way_conflict"
    MANUAL_DELETION = "manual_deletion"
    MANUAL_REORDER = "manual_reorder"
    FRAMEWORK_CHANGED = "framework_changed"
    CONTENT_FILE_MOVED = "content_file_moved"
    PRESENTATION_REDESIGNED = "presentation_redesigned"
    MANUAL_IMAGE_REPLACEMENT = "manual_image_replacement"
    MANUAL_CV_REPLACEMENT = "manual_cv_replacement"
    UNAUTHORIZED_OR_UNKNOWN_DATA = "unauthorized_or_unknown_data"
    SHARED_REVIEW_REQUIRED = "shared_review_required"
    IMMUTABLE_FIELD_BLOCKED = "immutable_field_blocked"
    PRIVATE_ONLY_FIELD_BLOCKED = "private_only_field_blocked"


class PortfolioProject(StrictBaseModel):
    """Public-safe structured project entry for the portfolio content contract."""

    id: StableId
    title: StrictStr = Field(min_length=1, max_length=160)
    category: StrictStr = Field(default="Engineering", min_length=1, max_length=64)
    summary: StrictStr = Field(min_length=1, max_length=600)
    highlights: list[StrictStr] = Field(default_factory=list, max_length=8)
    technologies: list[StrictStr] = Field(default_factory=list, max_length=24)
    github_url: StrictStr | None = Field(default=None, max_length=300)
    demo_url: StrictStr | None = Field(default=None, max_length=300)
    image_ref: StrictStr | None = Field(default=None, max_length=300)
    featured: StrictBool = False
    display_order: StrictInt = Field(default=100, ge=0, le=10_000)
    public_evidence_refs: list[StrictStr] = Field(default_factory=list, max_length=12)


class PortfolioCertification(StrictBaseModel):
    """Public-safe structured certification entry (no raw scans or private IDs)."""

    id: StableId
    title: StrictStr = Field(min_length=1, max_length=180)
    issuer: StrictStr = Field(min_length=1, max_length=140)
    issue_date: StrictStr | None = Field(default=None, max_length=32)
    verification_url: StrictStr | None = Field(default=None, max_length=300)
    status: Literal["active", "expiring_soon", "expired"] = "active"
    category: StrictStr = Field(default="Certification", min_length=1, max_length=64)
    display_order: StrictInt = Field(default=100, ge=0, le=10_000)


class PortfolioSkill(StrictBaseModel):
    """Evidence-backed public skill entry (no fabricated numeric percentages)."""

    id: StableId
    name: StrictStr = Field(min_length=1, max_length=80)
    category: StrictStr = Field(default="General", min_length=1, max_length=64)
    proficiency_label: Literal["foundational", "working", "strong", "unspecified"] = "unspecified"
    project_ids: list[StableId] = Field(default_factory=list, max_length=24)


class PortfolioAchievement(StrictBaseModel):
    """Authorized public achievement entry preserving owner narrative."""

    id: StableId
    title: StrictStr = Field(min_length=1, max_length=180)
    issuer_or_context: StrictStr | None = Field(default=None, max_length=140)
    year: StrictInt | None = Field(default=None, ge=1990, le=2100)
    summary: StrictStr | None = Field(default=None, max_length=400)


class PortfolioEducation(StrictBaseModel):
    """Authorized public education entry."""

    id: StableId
    institution: StrictStr = Field(min_length=1, max_length=180)
    program: StrictStr = Field(min_length=1, max_length=180)
    date_range: StrictStr | None = Field(default=None, max_length=64)


class PortfolioPublicCV(StrictBaseModel):
    """Public downloadable CV artifact metadata (never private CV variants)."""

    artifact_id: Annotated[StrictStr, Field(pattern=r"^cvpub_[a-zA-Z0-9_-]{3,48}$")]
    format: Literal["pdf"] = "pdf"
    download_path: StrictStr = Field(default=DEFAULT_PUBLIC_CV_PATH, min_length=1, max_length=200)
    sha256: Sha256Digest
    version: StrictStr = Field(default="1.0.0", min_length=1, max_length=32)


class PortfolioContent(StrictBaseModel):
    """Canonical versioned public portfolio content contract (`PORTFOLIO_SCHEMA_VERSION`)."""

    schema_version: Literal["1.0.0"] = PORTFOLIO_SCHEMA_VERSION
    projects: list[PortfolioProject] = Field(default_factory=list)
    certifications: list[PortfolioCertification] = Field(default_factory=list)
    skills: list[PortfolioSkill] = Field(default_factory=list)
    achievements: list[PortfolioAchievement] = Field(default_factory=list)
    educations: list[PortfolioEducation] = Field(default_factory=list)
    public_cv: PortfolioPublicCV | None = None
    custom_sections: dict[StrictStr, StrictStr] = Field(default_factory=dict)

    @field_validator("projects", "certifications", "skills", "achievements", "educations")
    @classmethod
    def _reject_duplicate_ids(cls, items: list[StrictBaseModel]) -> list[StrictBaseModel]:
        seen: set[str] = set()
        for item in items:
            raw_id = getattr(item, "id", None)
            if isinstance(raw_id, str):
                if raw_id in seen:
                    raise ValueError(f"Duplicate stable ID in portfolio content: '{raw_id}'.")
                seen.add(raw_id)
        return items

    def canonical_json(self) -> str:
        """Return deterministic canonical JSON representation."""
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def compute_digest(self) -> Sha256Digest:
        """Compute canonical SHA-256 digest of portfolio content."""
        return f"sha256:{hashlib.sha256(self.canonical_json().encode('utf-8')).hexdigest()}"


class AdapterConfig(StrictBaseModel):
    """Allowlisted configuration defining managed content paths for a portfolio repo."""

    adapter_id: Annotated[StrictStr, Field(pattern=r"^adp_[a-zA-Z0-9_-]{3,48}$")] = (
        "adp_json_content_v1"
    )
    framework: Literal["react_vite_json", "generic_json"] = "react_vite_json"
    content_path: StrictStr = DEFAULT_CONTENT_PATH
    public_cv_path: StrictStr = DEFAULT_PUBLIC_CV_PATH
    build_command: StrictStr = "npm run build"
    presentation_paths: list[StrictStr] = Field(default_factory=list)
    max_content_bytes: StrictInt = Field(default=524_288, ge=1024, le=2_097_152)


class AdapterManifest(StrictBaseModel):
    """Discovery outcome describing detected framework, paths, and readiness."""

    adapter_id: StrictStr
    status: AdapterStatus
    framework_detected: StrictStr | None = None
    content_path: StrictStr | None = None
    public_cv_path: StrictStr | None = None
    build_command: StrictStr | None = None
    presentation_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    issues: list[StrictStr] = Field(default_factory=list)


class BaselineSnapshot(StrictBaseModel):
    """Last verified published portfolio baseline (`A` in three-way reconciliation)."""

    schema_version: Literal["1.0.0"] = PORTFOLIO_SCHEMA_VERSION
    adapter_id: StrictStr
    source_revision: StrictStr = Field(min_length=1, max_length=64)
    content: PortfolioContent
    content_digest: Sha256Digest
    file_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    presentation_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    ownership_policy_digest: Sha256Digest
    recorded_at: datetime


class FieldChange(StrictBaseModel):
    """Deterministic field-level change entry produced by three-way merge."""

    entity_kind: StrictStr
    entity_id: StrictStr
    field_path: StrictStr
    ownership: OwnershipPolicy
    action: Literal["apply", "keep_owner", "no_op", "conflict", "blocked", "preserve_deletion"]
    reason: StrictStr
    baseline_present: StrictBool = False
    current_present: StrictBool = False
    proposal_present: StrictBool = False


class ConflictRecord(StrictBaseModel):
    """Structured conflict or safety halt requiring owner review."""

    entity_kind: StrictStr
    entity_id: StrictStr
    field_path: StrictStr
    reason: ConflictReason
    ownership: OwnershipPolicy
    detail: StrictStr


class ChangePlan(StrictBaseModel):
    """Validated three-way reconciliation result (does NOT advance published baseline)."""

    schema_version: Literal["1.0.0"] = PORTFOLIO_SCHEMA_VERSION
    status: Literal["no_op", "ready_to_apply", "awaiting_approval", "blocked"]
    baseline_digest: Sha256Digest
    current_digest: Sha256Digest
    proposal_digest: Sha256Digest
    merged_content: PortfolioContent
    merged_digest: Sha256Digest
    converge_baseline_recommended: StrictBool = False
    changes: list[FieldChange] = Field(default_factory=list)
    conflicts: list[ConflictRecord] = Field(default_factory=list)
    blockers: list[StrictStr] = Field(default_factory=list)
    plan_digest: Sha256Digest

    @classmethod
    def compute_plan_digest(
        cls,
        *,
        baseline_digest: Sha256Digest,
        current_digest: Sha256Digest,
        proposal_digest: Sha256Digest,
        merged_digest: Sha256Digest,
        status: str,
    ) -> Sha256Digest:
        """Compute canonical SHA-256 digest of a change plan."""
        raw = json.dumps(
            {
                "baseline_digest": baseline_digest,
                "current_digest": current_digest,
                "proposal_digest": proposal_digest,
                "merged_digest": merged_digest,
                "status": status,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class PatchFileOperation(StrictBaseModel):
    """Single allowlisted content-only file write operation."""

    relative_path: StrictStr
    operation: Literal["write_json"] = "write_json"
    expected_current_digest: Sha256Digest | None = None
    new_sha256: Sha256Digest
    content_bytes_len: StrictInt = Field(ge=1)


class CandidatePatchPlan(StrictBaseModel):
    """Bound, fail-closed content-only candidate patch plan."""

    status: Literal["no_op", "ready", "blocked"]
    adapter_id: StrictStr
    source_revision: StrictStr
    baseline_digest: Sha256Digest
    ownership_policy_digest: Sha256Digest
    plan_digest: Sha256Digest
    candidate_id: StrictStr
    operations: list[PatchFileOperation] = Field(default_factory=list)
    blockers: list[StrictStr] = Field(default_factory=list)


class PortfolioCompositionResult(StrictBaseModel):
    """Result of composing public-safe portfolio content from canonical CareerOS state."""

    status: Literal["ready", "blocked"]
    content: PortfolioContent | None = None
    content_digest: Sha256Digest | None = None
    excluded_reasons: list[StrictStr] = Field(default_factory=list)
    blockers: list[StrictStr] = Field(default_factory=list)

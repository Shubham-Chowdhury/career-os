"""Typed contracts and validated policy models for Project Ranking & Selection (`MOD-05`)."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import Field, StrictInt, StrictStr, field_validator, model_validator

from careeros.knowledge.entities import Sha256Digest, StableId, UserPreference
from careeros.knowledge.enums import PublicationDestination
from careeros.models.common import StrictBaseModel


class ScoringDimension(StrEnum):
    """Nine authoritative project scoring dimensions (`docs/AI_ML_STRATEGY.md`)."""

    TECHNICAL_COMPLEXITY = "technical_complexity"
    CAREER_RELEVANCE = "career_relevance"
    ENGINEERING_QUALITY = "engineering_quality"
    USEFULNESS = "usefulness"
    ORIGINALITY = "originality"
    MATURITY = "maturity"
    INDIVIDUAL_CONTRIBUTION = "individual_contribution"
    TESTING_AND_DEPLOYMENT = "testing_and_deployment"
    DOCUMENTATION = "documentation"


DEFAULT_SCORING_WEIGHTS: dict[ScoringDimension, int] = {
    ScoringDimension.TECHNICAL_COMPLEXITY: 18,
    ScoringDimension.CAREER_RELEVANCE: 18,
    ScoringDimension.ENGINEERING_QUALITY: 15,
    ScoringDimension.USEFULNESS: 12,
    ScoringDimension.ORIGINALITY: 10,
    ScoringDimension.MATURITY: 10,
    ScoringDimension.INDIVIDUAL_CONTRIBUTION: 7,
    ScoringDimension.TESTING_AND_DEPLOYMENT: 5,
    ScoringDimension.DOCUMENTATION: 5,
}


class EvidenceConfidence(StrEnum):
    """Distinguishes verified, partial, and missing evidence observations."""

    VERIFIED = "verified"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class RankingReasonCode(StrEnum):
    """Sanitised, deterministic audit reason codes for ranking and selection."""

    SELECTED_TOP_RANK = "SELECTED_TOP_RANK"
    RETAINED_REPLACEMENT_THRESHOLD = "RETAINED_REPLACEMENT_THRESHOLD"
    REPLACED_HIGHER_SCORE = "REPLACED_HIGHER_SCORE"
    PINNED_BY_OWNER = "PINNED_BY_OWNER"
    EXCLUDED_BY_OWNER = "EXCLUDED_BY_OWNER"
    BLOCKED_PRIVACY = "BLOCKED_PRIVACY"
    STALE_APPROVAL = "STALE_APPROVAL"
    DUPLICATE_SUPPRESSED = "DUPLICATE_SUPPRESSED"
    DIVERSITY_LIMIT = "DIVERSITY_LIMIT"
    CAPACITY_LIMIT = "CAPACITY_LIMIT"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    INELIGIBLE_INCUMBENT_REMOVED = "INELIGIBLE_INCUMBENT_REMOVED"
    VACANT_SLOT_FILLED = "VACANT_SLOT_FILLED"
    ARCHIVED_PROJECT = "ARCHIVED_PROJECT"
    MISSING_OR_BLOCKED_REPO = "MISSING_OR_BLOCKED_REPO"
    CONFLICTING_PREFERENCE = "CONFLICTING_PREFERENCE"


class ScoringWeights(StrictBaseModel):
    """Validated nine-dimensional integer weights summing strictly to 100."""

    weights: dict[ScoringDimension, StrictInt] = Field(
        default_factory=lambda: dict(DEFAULT_SCORING_WEIGHTS)
    )

    @field_validator("weights", mode="before")
    @classmethod
    def _reject_booleans_and_bad_keys(cls, raw: Any) -> dict[ScoringDimension, int]:
        if not isinstance(raw, dict):
            raise ValueError("weights must be a mapping.")
        expected = {dim.value for dim in ScoringDimension}
        parsed: dict[ScoringDimension, int] = {}
        for k, v in raw.items():
            key_str = k.value if isinstance(k, ScoringDimension) else str(k)
            if key_str not in expected:
                raise ValueError(f"Unsupported scoring dimension: '{key_str}'.")
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"Weight for '{key_str}' must be an integer, not {type(v)}.")
            if v < 0 or v > 100:
                raise ValueError(f"Weight for '{key_str}' must be in [0, 100].")
            dim = ScoringDimension(key_str)
            if dim in parsed:
                raise ValueError(f"Duplicate scoring dimension: '{key_str}'.")
            parsed[dim] = v
        if set(parsed.keys()) != set(ScoringDimension):
            missing = sorted(d.value for d in set(ScoringDimension) - set(parsed.keys()))
            raise ValueError(f"Missing required scoring dimensions: {missing}.")
        if sum(parsed.values()) != 100:
            raise ValueError("Scoring weights must sum to exactly 100.")
        return parsed

    def as_int_map(self) -> dict[ScoringDimension, int]:
        """Return a shallow copy of validated weights."""
        return dict(self.weights)

    @classmethod
    def from_user_preference(cls, pref: UserPreference) -> ScoringWeights:
        """Fail-closed conversion from UserPreference.scoring_weights."""
        return cls.model_validate({"weights": dict(pref.scoring_weights)})


class RankingPolicy(StrictBaseModel):
    """Configurable, bounded ranking and selection policy."""

    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    featured_limit: StrictInt = Field(default=4, ge=1, le=20)
    replacement_threshold_pp: Decimal = Field(
        default=Decimal("5.00"),
        ge=Decimal("0"),
        le=Decimal("100"),
    )
    diversity_max_per_stack: StrictInt = Field(default=2, ge=1, le=20)
    duplicate_similarity_threshold: float = Field(default=0.85, gt=0.0, le=1.0)
    max_evidence_per_project: StrictInt = Field(default=64, ge=1, le=500)
    max_similarity_comparisons: StrictInt = Field(default=2_000, ge=1, le=50_000)
    policy_version: Annotated[StrictStr, Field(min_length=1, max_length=32)] = "2026.12.20"

    @field_validator("replacement_threshold_pp", mode="before")
    @classmethod
    def _validate_threshold(cls, raw: Any) -> Decimal:
        if isinstance(raw, bool):
            raise ValueError("replacement_threshold_pp cannot be a boolean.")
        if isinstance(raw, float) and not math.isfinite(raw):
            raise ValueError("replacement_threshold_pp must be finite.")
        try:
            dec = Decimal(str(raw))
        except Exception as exc:
            raise ValueError("Invalid replacement_threshold_pp value.") from exc
        if not dec.is_finite() or dec < Decimal("0") or dec > Decimal("100"):
            raise ValueError("replacement_threshold_pp must be finite and in [0, 100].")
        return dec.quantize(Decimal("0.01"))

    @field_validator("duplicate_similarity_threshold")
    @classmethod
    def _validate_similarity_finite(cls, val: float) -> float:
        if not math.isfinite(val):
            raise ValueError("duplicate_similarity_threshold must be finite.")
        return val

    @property
    def replacement_threshold_bp(self) -> int:
        """Exact basis points (100 bp = 1.00 pp) for floating-point-free comparison."""
        return int((self.replacement_threshold_pp * 100).to_integral_exact())

    def policy_digest(self) -> Sha256Digest:
        """Compute deterministic SHA-256 digest of the active ranking policy."""
        payload = {
            "weights": {k.value: v for k, v in self.weights.weights.items()},
            "featured_limit": self.featured_limit,
            "replacement_threshold_pp": str(self.replacement_threshold_pp),
            "diversity_max_per_stack": self.diversity_max_per_stack,
            "duplicate_similarity_threshold": self.duplicate_similarity_threshold,
            "max_evidence_per_project": self.max_evidence_per_project,
            "policy_version": self.policy_version,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class DimensionAssessment(StrictBaseModel):
    """Explainable assessment for one scoring dimension."""

    dimension: ScoringDimension
    normalised_score: StrictInt = Field(ge=0, le=100)
    weight: StrictInt = Field(ge=0, le=100)
    weighted_contribution_bp: StrictInt = Field(ge=0, le=10_000)
    weighted_contribution: float = Field(ge=0.0, le=100.0)
    supporting_evidence_ids: list[StableId] = Field(default_factory=list)
    confidence: EvidenceConfidence
    reason_code: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    missing_signals: list[StrictStr] = Field(default_factory=list)
    applied_caps: list[StrictStr] = Field(default_factory=list)


class ProjectFeatureVector(StrictBaseModel):
    """Sanitised, evidence-backed feature vector extracted for an eligible project."""

    project_id: StableId
    updated_at: datetime
    group_id: StrictStr | None = None
    primary_stack: StrictStr | None = None
    skills: list[StrictStr] = Field(default_factory=list)
    career_goals: list[StrictStr] = Field(default_factory=list)
    evidence_ids: list[StableId] = Field(default_factory=list)
    readme_tokens: list[StrictStr] = Field(default_factory=list)
    has_readme: bool = False
    readme_sections: list[StrictStr] = Field(default_factory=list)
    has_tests: bool = False
    has_ci: bool = False
    is_fork: bool = False
    original_diff_pct: int | None = Field(default=None, ge=0, le=100)
    commit_span_days: int | None = Field(default=None, ge=0)
    has_releases: bool = False
    maintained: bool = False
    verified_feature_count: int = Field(default=0, ge=0)
    structural_signals: list[StrictStr] = Field(default_factory=list)
    quality_config_signals: list[StrictStr] = Field(default_factory=list)
    quality_checks_verified: bool = False
    usefulness_signals: list[StrictStr] = Field(default_factory=list)
    has_demo_url: bool = False
    individual_commit_share_pct: int | None = Field(default=None, ge=0, le=100)
    has_individual_attribution: bool = False
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    missing_signals: list[StrictStr] = Field(default_factory=list)


class ProjectScore(StrictBaseModel):
    """Complete nine-dimensional score breakdown for an eligible project."""

    project_id: StableId
    total_score_bp: StrictInt = Field(ge=0, le=10_000)
    total_score: float = Field(ge=0.0, le=100.0)
    career_relevance_score: StrictInt = Field(ge=0, le=100)
    dimensions: list[DimensionAssessment] = Field(min_length=9, max_length=9)
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    applied_caps: list[StrictStr] = Field(default_factory=list)
    reason_codes: list[RankingReasonCode] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_dimensions_and_total(self) -> ProjectScore:
        if len({d.dimension for d in self.dimensions}) != 9:
            raise ValueError("ProjectScore must include all 9 dimensions exactly once.")
        if sum(d.weighted_contribution_bp for d in self.dimensions) != self.total_score_bp:
            raise ValueError("total_score_bp must equal sum of dimension contributions.")
        return self


class EligibilityDecision(StrictBaseModel):
    """Privacy-safe eligibility outcome (never exposes private titles/URLs/evidence)."""

    project_id: StableId
    eligible: bool
    reason_codes: list[RankingReasonCode] = Field(default_factory=list)
    public_title: StrictStr | None = None


class SimilarityAssessment(StrictBaseModel):
    """Pairwise duplicate/similarity assessment between two eligible projects."""

    project_a_id: StableId
    project_b_id: StableId
    similarity: float = Field(ge=0.0, le=1.0)
    basis: Literal["group_id", "readme_tokens"]
    is_duplicate: bool
    suppressed_project_id: StableId | None = None


class SelectionDecision(StrictBaseModel):
    """Explainable selection/retention/replacement decision for one project."""

    project_id: StableId
    selected: bool
    role: Literal[
        "featured",
        "retained_incumbent",
        "replacement_added",
        "replaced_out",
        "ineligible",
        "archived_non_featured",
    ]
    reason_codes: list[RankingReasonCode] = Field(default_factory=list)
    score: float | None = Field(default=None, ge=0.0, le=100.0)


class RankingResult(StrictBaseModel):
    """Internal-only deterministic, advisory ranking and selection audit result.

    SECURITY: Never serialize directly into a public portfolio or CV output.
    Use `build_public_ranking_projection()` for allowlisted public outputs.
    """

    internal_only: Literal[True] = True
    snapshot_digest: Sha256Digest
    policy_digest: Sha256Digest
    destination: PublicationDestination
    evaluated_at: datetime
    eligible_ranked_ids: list[StableId] = Field(default_factory=list)
    selected_featured_ids: list[StableId] = Field(default_factory=list)
    retained_incumbent_ids: list[StableId] = Field(default_factory=list)
    added_project_ids: list[StableId] = Field(default_factory=list)
    removed_project_ids: list[StableId] = Field(default_factory=list)
    scores: dict[StableId, ProjectScore] = Field(default_factory=dict)
    eligibility_decisions: list[EligibilityDecision] = Field(default_factory=list)
    similarity_assessments: list[SimilarityAssessment] = Field(default_factory=list)
    selection_decisions: list[SelectionDecision] = Field(default_factory=list)
    conflict_errors: list[StrictStr] = Field(default_factory=list)
    conflict_blocked: bool = False
    incomplete: bool = False
    advisory_only: Literal[True] = True


class PublicFeaturedProject(StrictBaseModel):
    """Allowlisted public projection of a single approved featured project."""

    project_id: StableId
    public_title: StrictStr
    total_score: float = Field(ge=0.0, le=100.0)
    reason_codes: list[RankingReasonCode] = Field(default_factory=list)


class PublicRankingProjection(StrictBaseModel):
    """Strict allowlisted public projection built from approved projects only."""

    destination: PublicationDestination
    evaluated_at: datetime
    policy_version: Annotated[StrictStr, Field(min_length=1, max_length=32)]
    status: Literal["ready", "blocked_conflict", "blocked_incomplete"]
    featured_projects: list[PublicFeaturedProject] = Field(default_factory=list)
    advisory_only: Literal[True] = True

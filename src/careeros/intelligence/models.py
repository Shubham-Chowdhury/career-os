"""Strict provider-independent contracts for CareerOS AI intelligence (`MOD-04`)."""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Literal, Protocol

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    model_validator,
)

from careeros.knowledge.entities import Sha256Digest, StableId
from careeros.knowledge.enums import ContributionScope, PublicationDestination

OUTPUT_SCHEMA_VERSION = "1.1.0"
PROMPT_VERSION = "2026.12.20-v2"


class IntelligenceTaskType(StrEnum):
    """Supported inference task types."""

    PROJECT_ANALYSIS = "project_analysis"
    CAREER_BULLET_GENERATION = "career_bullet_generation"
    CERTIFICATION_SUMMARY = "certification_summary"


class ProviderKind(StrEnum):
    """Supported intelligence provider implementations."""

    DETERMINISTIC = "deterministic"
    GEMINI_FREE = "gemini_free"


class InferenceBudget(BaseModel):
    """Bounded resource, timeout, and retry limits for inference requests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_requests: StrictInt = Field(default=3, ge=1, le=10)
    max_input_chars: StrictInt = Field(default=12_000, ge=256, le=50_000)
    max_output_chars: StrictInt = Field(default=8_000, ge=256, le=32_000)
    max_output_tokens: StrictInt = Field(default=1024, ge=64, le=4096)
    request_timeout_seconds: StrictFloat = Field(default=15.0, gt=0.0, le=60.0)
    overall_deadline_seconds: StrictFloat = Field(default=30.0, gt=0.0, le=120.0)
    max_retries: StrictInt = Field(default=2, ge=0, le=3)
    max_total_retry_wait_seconds: StrictFloat = Field(default=10.0, ge=0.0, le=30.0)
    base_backoff_seconds: StrictFloat = Field(default=1.0, gt=0.0, le=10.0)

    @model_validator(mode="after")
    def _validate_deadlines(self) -> InferenceBudget:
        if self.overall_deadline_seconds < self.request_timeout_seconds:
            raise ValueError("overall_deadline_seconds must be >= request_timeout_seconds.")
        return self


class ApprovedEvidenceFact(BaseModel):
    """Allowlisted, sanitised evidence summary safe for bounded inference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StableId
    source_type: StrictStr = Field(min_length=1, max_length=64)
    stable_source_id: StrictStr = Field(min_length=1, max_length=128)
    source_digest: Sha256Digest
    contribution_scope: ContributionScope = ContributionScope.UNSPECIFIED
    sanitised_facts: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    technologies: list[StrictStr] = Field(default_factory=list)


class ApprovedProjectContext(BaseModel):
    """Allowlisted public project context explicitly approved for AI disclosure."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    project_id: StableId
    title: StrictStr = Field(min_length=1, max_length=160)
    summary: StrictStr | None = Field(default=None, max_length=400)
    contribution_scope: ContributionScope = ContributionScope.UNSPECIFIED
    technologies: list[StrictStr] = Field(default_factory=list)
    public_repo_urls: list[StrictStr] = Field(default_factory=list)
    evidence_ids: list[StableId] = Field(default_factory=list)


class ApprovedCertificationContext(BaseModel):
    """Allowlisted public certification context explicitly approved for AI disclosure."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cert_id: StableId
    title: StrictStr = Field(min_length=1, max_length=160)
    issuer: StrictStr = Field(min_length=1, max_length=160)
    issue_date: date
    expiry_date: date | None = None
    evidence_ids: list[StableId] = Field(default_factory=list)


class PermittedCareerPreferences(BaseModel):
    """Non-sensitive career preferences permitted for tailoring."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_roles: list[StrictStr] = Field(default_factory=list)
    bullet_style: StrictStr = Field(default="concise_technical", min_length=1, max_length=64)
    preference_version: StrictStr = Field(default="v1", min_length=1, max_length=32)


class InferenceRequest(BaseModel):
    """Canonical provider-independent inference request built from allowlisted data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_type: IntelligenceTaskType
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO
    approved_evidence: list[ApprovedEvidenceFact] = Field(default_factory=list)
    approved_projects: list[ApprovedProjectContext] = Field(default_factory=list)
    approved_certifications: list[ApprovedCertificationContext] = Field(default_factory=list)
    preferences: PermittedCareerPreferences = Field(default_factory=PermittedCareerPreferences)
    prompt_version: StrictStr = Field(default=PROMPT_VERSION, min_length=1, max_length=64)
    output_schema_version: StrictStr = Field(
        default=OUTPUT_SCHEMA_VERSION,
        min_length=1,
        max_length=32,
    )
    budget: InferenceBudget = Field(default_factory=InferenceBudget)


class CandidateAssertion(BaseModel):
    """Single structured candidate claim, summary, or bullet returned by a provider."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assertion_id: StrictStr = Field(min_length=1, max_length=64)
    kind: Literal["claim", "project_summary", "career_bullet", "certification_summary"]
    subject_id: StableId | None = None
    fact_type: Literal[
        "project_summary",
        "technology_usage",
        "personal_contribution",
        "certification_summary",
        "general_claim",
    ] = "general_claim"
    factual_value: StrictStr | None = Field(default=None, max_length=200)
    contribution_scope: ContributionScope = ContributionScope.UNSPECIFIED
    text: StrictStr = Field(min_length=1, max_length=500)
    evidence_ids: list[StableId] = Field(default_factory=list)
    technologies: list[StrictStr] = Field(default_factory=list)
    target_project_id: StableId | None = None


class ValidatedCandidateAssertion(BaseModel):
    """Grounding validation outcome for a single candidate assertion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assertion: CandidateAssertion
    validation_status: Literal["validated", "rejected_unsupported"]
    rejection_reasons: list[StrictStr] = Field(default_factory=list)


class InferenceProviderMetadata(BaseModel):
    """Sanitised execution metadata (never implies owner approval)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderKind
    model: StrictStr = Field(min_length=1, max_length=64)
    prompt_version: StrictStr = Field(min_length=1, max_length=64)
    output_schema_version: StrictStr = Field(min_length=1, max_length=32)
    requests_used: StrictInt = Field(default=0, ge=0)
    used_fallback: bool = False
    cache_hit: bool = False
    sanitised_warnings: list[StrictStr] = Field(default_factory=list)


class InferenceResponse(BaseModel):
    """Structured provider output before evidence-grounding validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidates: list[CandidateAssertion] = Field(default_factory=list)
    missing_information: list[StrictStr] = Field(default_factory=list)
    warnings: list[StrictStr] = Field(default_factory=list)
    metadata: InferenceProviderMetadata


class GroundedInferenceResult(BaseModel):
    """Final grounded intelligence result separating validated vs rejected candidates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    validated_claims: list[CandidateAssertion] = Field(default_factory=list)
    rejected_claims: list[ValidatedCandidateAssertion] = Field(default_factory=list)
    missing_information: list[StrictStr] = Field(default_factory=list)
    warnings: list[StrictStr] = Field(default_factory=list)
    metadata: InferenceProviderMetadata
    fingerprint: Sha256Digest
    provider_candidates_only: Literal[True] = True


class RenderedPrompt(BaseModel):
    """Separated system instructions and untrusted JSON data envelope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    system_instruction: StrictStr = Field(min_length=1, max_length=2000)
    data_payload_json: StrictStr = Field(min_length=2, max_length=50_000)
    prompt_version: StrictStr = Field(min_length=1, max_length=64)
    output_schema_version: StrictStr = Field(min_length=1, max_length=32)


class IntelligenceProvider(Protocol):
    """Protocol implemented by Gemini free-tier adapter and deterministic fallback."""

    def generate(
        self,
        request: InferenceRequest,
        *,
        rendered_prompt: RenderedPrompt,
        deadline_monotonic: float,
    ) -> InferenceResponse:
        """Generate candidate assertions within the given monotonic deadline."""

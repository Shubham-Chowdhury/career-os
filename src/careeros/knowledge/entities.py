"""All 21 typed Career Knowledge Base entity contracts (`docs/DATA_MODEL.md`)."""

from datetime import date
from typing import Annotated, Any

from pydantic import Field, StrictBool, StrictFloat, StrictInt, StrictStr, model_validator

from careeros.knowledge.education_dates import EducationDate
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.models.common import (
    SCHEMA_VERSION,
    FiniteNonNegativeFloat,
    StrictBaseModel,
    SupportedSchemaVersion,
    UtcDatetime,
)

StableId = Annotated[str, Field(pattern=r"^[a-z]+_[a-zA-Z0-9_-]{3,64}$")]
Sha256Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
NonEmptyStr = Annotated[StrictStr, Field(min_length=1, max_length=500)]


class CareerEntityBase(StrictBaseModel):
    """Shared metadata, privacy classification, provenance, and revision fields."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    record_revision: StrictInt = Field(default=1, ge=1)
    privacy_tier: PrivacyClassification = PrivacyClassification.UNKNOWN
    ai_disclosure_allowed: StrictBool = False
    provenance: ProvenanceSource
    archived: StrictBool = False
    created_at: UtcDatetime
    updated_at: UtcDatetime


class PersonalProfile(CareerEntityBase):
    """1. Canonical owner profile."""

    id: Annotated[str, Field(pattern=r"^prof_[a-zA-Z0-9_-]{3,64}$")]
    full_name: NonEmptyStr
    headline: NonEmptyStr
    career_goals: list[NonEmptyStr] = Field(default_factory=list)
    emails: list[NonEmptyStr] = Field(default_factory=list)
    phone: StrictStr | None = None
    links: dict[StrictStr, StrictStr] = Field(default_factory=dict)


class RepositoryRecord(CareerEntityBase):
    """2. Monitored GitHub repository keyed by immutable provider node ID."""

    id: Annotated[str, Field(pattern=r"^repo_[a-zA-Z0-9_-]{3,64}$")]
    github_node_id: NonEmptyStr
    name: NonEmptyStr
    visibility: Annotated[StrictStr, Field(pattern=r"^(public|private|internal)$")]
    default_branch: NonEmptyStr
    last_commit_sha: Annotated[StrictStr, Field(pattern=r"^[0-9a-fA-F]{7,64}$")] | None = None
    url: StrictStr | None = None
    fork: StrictBool = False
    languages: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    availability_status: Annotated[
        StrictStr,
        Field(pattern=r"^(observed|unconfirmed|inaccessible|missing|archived)$"),
    ] = "observed"


class ProjectRecord(CareerEntityBase):
    """3. Software project aggregating one or more repositories."""

    id: Annotated[str, Field(pattern=r"^proj_[a-zA-Z0-9_-]{3,64}$")]
    title: NonEmptyStr
    repo_ids: list[StableId] = Field(default_factory=list)
    status: Annotated[StrictStr, Field(pattern=r"^(active|mature|archived)$")] = "active"
    pinned: StrictBool = False
    excluded: StrictBool = False
    display_order: StrictInt | None = Field(default=None, ge=0)
    summary: StrictStr | None = None
    demo_url: StrictStr | None = None
    group_id: StrictStr | None = None
    skill_ids: list[StableId] = Field(default_factory=list)


class ProjectFeature(CareerEntityBase):
    """4. Specific verified feature implemented by a project."""

    id: Annotated[str, Field(pattern=r"^feat_[a-zA-Z0-9_-]{3,64}$")]
    project_id: StableId
    name: NonEmptyStr
    evidence_ids: list[StableId] = Field(min_length=1)
    complexity_signal: StrictStr | None = None
    verified: StrictBool = False


class SkillRecord(CareerEntityBase):
    """5. Normalised technical skill backed by evidence."""

    id: Annotated[str, Field(pattern=r"^skill_[a-zA-Z0-9_-]{3,64}$")]
    name: NonEmptyStr
    category: Annotated[StrictStr, Field(pattern=r"^(language|framework|tool|cloud|domain)$")]
    evidence_ids: list[StableId] = Field(default_factory=list)
    proficiency: StrictInt | None = Field(default=None, ge=1, le=5)


class CertificationRecord(CareerEntityBase):
    """6. Professional certification or credential."""

    id: Annotated[str, Field(pattern=r"^cert_[a-zA-Z0-9_-]{3,64}$")]
    title: NonEmptyStr
    issuer: NonEmptyStr
    issue_date: date
    expiry_date: date | None = None
    credential_id: StrictStr | None = None
    verification_url: StrictStr | None = None
    verification_state: VerificationState = VerificationState.EXTRACTED
    confidence: Annotated[StrictFloat, Field(ge=0.0, le=1.0, allow_inf_nan=False)] | None = None
    evidence_ids: list[StableId] = Field(default_factory=list)
    superseded_by: StableId | None = None


class EducationRecord(CareerEntityBase):
    """7. Academic education record."""

    id: Annotated[str, Field(pattern=r"^edu_[a-zA-Z0-9_-]{3,64}$")]
    institution: NonEmptyStr
    degree: NonEmptyStr
    start_date: EducationDate
    end_date: EducationDate | None = None
    academic_id: StrictStr | None = None
    gpa: StrictStr | None = None
    coursework: list[NonEmptyStr] = Field(default_factory=list)


class ExperienceRecord(CareerEntityBase):
    """8. Employment or internship record."""

    id: Annotated[str, Field(pattern=r"^exp_[a-zA-Z0-9_-]{3,64}$")]
    organization: NonEmptyStr
    role: NonEmptyStr
    start_date: date
    end_date: date | None = None
    employment_type: Annotated[
        StrictStr, Field(pattern=r"^(internship|full_time|part_time|contract)$")
    ]
    bullets: list[NonEmptyStr] = Field(default_factory=list)
    locked: StrictBool = False


class AchievementRecord(CareerEntityBase):
    """9. Notable academic or professional achievement."""

    id: Annotated[str, Field(pattern=r"^ach_[a-zA-Z0-9_-]{3,64}$")]
    title: NonEmptyStr
    achieved_date: date
    issuer: NonEmptyStr
    description: StrictStr | None = None
    evidence_ids: list[StableId] = Field(default_factory=list)


class CompetitionRecord(CareerEntityBase):
    """10. Hackathon or competition participation record."""

    id: Annotated[str, Field(pattern=r"^comp_[a-zA-Z0-9_-]{3,64}$")]
    event_name: NonEmptyStr
    event_date: date
    placement: NonEmptyStr
    team_size: StrictInt | None = Field(default=None, ge=1)
    project_id: StableId | None = None
    evidence_ids: list[StableId] = Field(default_factory=list)


class ResearchPublication(CareerEntityBase):
    """11. Research paper or technical publication."""

    id: Annotated[str, Field(pattern=r"^pub_[a-zA-Z0-9_-]{3,64}$")]
    title: NonEmptyStr
    venue: NonEmptyStr
    year: StrictInt = Field(ge=1950, le=2100)
    authors: list[NonEmptyStr] = Field(min_length=1)
    doi_or_url: StrictStr | None = None
    status: Annotated[StrictStr, Field(pattern=r"^(published|preprint|submitted)$")]


class EvidenceRecord(CareerEntityBase):
    """12. Provenance-tracked evidence separating implementation from contribution."""

    id: Annotated[str, Field(pattern=r"^ev_[a-zA-Z0-9_-]{3,64}$")]
    source_type: EvidenceSourceType
    stable_source_id: NonEmptyStr
    source_digest: Sha256Digest
    observed_at: UtcDatetime
    extraction_method: NonEmptyStr
    verification_state: VerificationState = VerificationState.EXTRACTED
    contribution_scope: ContributionScope = ContributionScope.UNSPECIFIED
    excerpt: Annotated[StrictStr, Field(max_length=500)] | None = None
    source_commit_sha: Annotated[StrictStr, Field(pattern=r"^[0-9a-fA-F]{7,64}$")] | None = None
    source_file_digest: Sha256Digest | None = None
    source_path: StrictStr | None = None
    analysis_policy_digest: Sha256Digest | None = None
    release_tag: StrictStr | None = None
    manifest_facts: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    retrieval_required: StrictBool = False
    is_current: StrictBool = True
    superseded_by: StableId | None = None


class VerifiedClaim(CareerEntityBase):
    """13. Professional claim grounded in evidence or explicit owner confirmation."""

    id: Annotated[str, Field(pattern=r"^claim_[a-zA-Z0-9_-]{3,64}$")]
    entity_id: StableId
    text: NonEmptyStr
    evidence_ids: list[StableId] = Field(default_factory=list)
    verification_state: VerificationState
    owner_confirmed: StrictBool = False
    locked: StrictBool = False

    @model_validator(mode="after")
    def _require_evidence_or_owner_confirmation(self) -> "VerifiedClaim":
        if not self.evidence_ids and not self.owner_confirmed:
            raise ValueError(
                "VerifiedClaim requires at least one evidence_id or explicit owner_confirmed=True."
            )
        return self


class UserPreference(CareerEntityBase):
    """14. Configurable scoring weights, threshold, and publication preferences."""

    id: Annotated[str, Field(pattern=r"^pref_[a-zA-Z0-9_-]{3,64}$")]
    scoring_weights: dict[StrictStr, StrictInt]
    replacement_threshold_pp: FiniteNonNegativeFloat = 5.0
    pinned_ids: list[StableId] = Field(default_factory=list)
    excluded_ids: list[StableId] = Field(default_factory=list)
    cv_page_budget: StrictInt = Field(default=1, ge=1, le=5)
    auto_publish_enabled: StrictBool = False

    @model_validator(mode="after")
    def _validate_scoring_weights_sum(self) -> "UserPreference":
        if sum(self.scoring_weights.values()) != 100:
            raise ValueError("scoring_weights must sum to exactly 100.")
        return self


class FeedbackEvent(CareerEntityBase):
    """15. Append-only owner feedback event for preference learning."""

    id: Annotated[str, Field(pattern=r"^fb_[a-zA-Z0-9_-]{3,64}$")]
    proposal_id: StableId | None = None
    target_id: StableId
    action: Annotated[StrictStr, Field(pattern=r"^(approved|rejected|edited|pinned|excluded)$")]
    occurred_at: UtcDatetime
    reason: StrictStr | None = None


class AIProposal(CareerEntityBase):
    """16. Non-authoritative AI or deterministic proposal awaiting validation."""

    id: Annotated[str, Field(pattern=r"^prop_[a-zA-Z0-9_-]{3,64}$")]
    target_id: StableId
    claim_ids: list[StableId] = Field(default_factory=list)
    evidence_ids: list[StableId] = Field(default_factory=list)
    provider: Annotated[StrictStr, Field(pattern=r"^(gemini_free|deterministic)$")]
    payload_digest: Sha256Digest
    proposed_fields: dict[StrictStr, Any] = Field(default_factory=dict)
    raw_prompt: StrictStr | None = None


class ApprovalRecord(CareerEntityBase):
    """17. Scoped publication approval bound to destination and target content digest."""

    id: Annotated[str, Field(pattern=r"^appr_[a-zA-Z0-9_-]{3,64}$")]
    destination: PublicationDestination
    target_id: StableId
    target_digest: Sha256Digest
    decision: Annotated[StrictStr, Field(pattern=r"^(approved|rejected)$")]
    approved_at: UtcDatetime
    approver: NonEmptyStr


class SynchronisationRun(CareerEntityBase):
    """18. Metadata record for a knowledge-base synchronisation run."""

    id: Annotated[str, Field(pattern=r"^run_[a-zA-Z0-9_-]{3,64}$")]
    trigger: Annotated[StrictStr, Field(pattern=r"^(schedule|manual_preview|workflow_dispatch)$")]
    started_at: UtcDatetime
    finished_at: UtcDatetime | None = None
    status: Annotated[StrictStr, Field(pattern=r"^(running|completed|failed|no_op)$")]
    deltas_count: StrictInt = Field(default=0, ge=0)


class ModelVersion(CareerEntityBase):
    """19. Statistical ML model version metadata."""

    id: Annotated[str, Field(pattern=r"^mlv_[a-zA-Z0-9_.-]{3,64}$")]
    algorithm: NonEmptyStr
    trained_at: UtcDatetime
    dataset_digest: Sha256Digest
    status: Annotated[StrictStr, Field(pattern=r"^(candidate|promoted|rolled_back)$")]
    eval_metrics: dict[StrictStr, FiniteNonNegativeFloat] = Field(default_factory=dict)


class ReleaseManifest(CareerEntityBase):
    """20. Immutable release manifest linking approved content, inputs, and CV digest."""

    id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    previous_release_id: StableId | None = None
    input_snapshot_digest: Sha256Digest
    approved_content_digest: Sha256Digest
    approval_id: StableId | None = None
    cv_pdf_digest: Sha256Digest | None = None
    state: NonEmptyStr


class RecoveryRecord(CareerEntityBase):
    """21. Incident recovery or rollback audit record."""

    id: Annotated[str, Field(pattern=r"^rec_[a-zA-Z0-9_-]{3,64}$")]
    release_id: StableId
    failure_scenario: NonEmptyStr
    action_taken: NonEmptyStr
    restored_release_id: StableId | None = None
    outcome: Annotated[StrictStr, Field(pattern=r"^(restored|recovery_required)$")]

"""Strict versioned domain contracts for CareerOS CV Content Generation (`MOD-06A`)."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool, StrictFloat, StrictInt, StrictStr, field_validator

from careeros.knowledge.entities import Sha256Digest, StableId
from careeros.knowledge.enums import PublicationDestination
from careeros.models.common import StrictBaseModel

CV_SCHEMA_VERSION: Final[Literal["1.0.0"]] = "1.0.0"

DEFAULT_SECTION_ORDER: list[str] = [
    "summary",
    "education",
    "skills",
    "projects",
    "experience",
    "certifications",
    "achievements",
    "competitions",
    "publications",
]


class CVAudience(StrEnum):
    """Target audience controlling privacy disclosure and destination approval."""

    PUBLIC = "public"
    PRIVATE = "private"
    TAILORED_PRIVATE = "tailored_private"


class CVSectionKind(StrEnum):
    """Supported structured CV sections."""

    SUMMARY = "summary"
    EDUCATION = "education"
    SKILLS = "skills"
    PROJECTS = "projects"
    EXPERIENCE = "experience"
    CERTIFICATIONS = "certifications"
    ACHIEVEMENTS = "achievements"
    COMPETITIONS = "competitions"
    PUBLICATIONS = "publications"


class CVTemplateConfig(StrictBaseModel):
    """Versioned visual/ATS template configuration (separate from content)."""

    template_id: Annotated[StrictStr, Field(pattern=r"^tmpl_[a-zA-Z0-9_-]{3,48}$")] = (
        "tmpl_ats_neutral_v1"
    )
    template_version: StrictStr = Field(default="1.0.0", min_length=1, max_length=16)
    paper_size: Literal["A4", "LETTER"] = "A4"
    layout: Literal["single_column"] = "single_column"
    margin_mm: StrictInt = Field(default=16, ge=10, le=30)
    font_family: StrictStr = Field(default="Inter", min_length=2, max_length=48)
    font_size_pt: StrictFloat = Field(default=10.5, ge=9.0, le=12.0)
    line_spacing: StrictFloat = Field(default=1.15, ge=1.0, le=1.5)
    bullet_marker: Literal["-", "*"] = "-"
    heading_style: Literal["uppercase", "title_case"] = "title_case"
    section_order: list[CVSectionKind] = Field(
        default_factory=lambda: [CVSectionKind(s) for s in DEFAULT_SECTION_ORDER]
    )
    hidden_sections: list[CVSectionKind] = Field(default_factory=list)
    max_pages: StrictInt = Field(default=1, ge=1, le=2)

    @field_validator("font_size_pt", "line_spacing")
    @classmethod
    def _validate_finite_floats(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Template numeric value must be finite.")
        return float(v)

    def template_digest(self) -> Sha256Digest:
        """Compute canonical SHA-256 digest of template formatting parameters."""
        encoded = json.dumps(
            self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class ContactDisclosurePolicy(StrictBaseModel):
    """Explicit field-level contact disclosure authorization."""

    include_full_name: StrictBool = True
    include_headline: StrictBool = True
    include_public_emails: list[StrictStr] = Field(default_factory=list)
    include_phone: StrictBool = False
    allowed_link_keys: list[StrictStr] = Field(default_factory=list)


class TargetRoleProfile(StrictBaseModel):
    """Target role specification; job_description_text is untrusted data only."""

    role_id: Annotated[StrictStr, Field(pattern=r"^role_[a-zA-Z0-9_-]{3,48}$")]
    role_title: StrictStr = Field(min_length=2, max_length=120)
    required_skills: list[StrictStr] = Field(default_factory=list, max_length=40)
    preferred_skills: list[StrictStr] = Field(default_factory=list, max_length=40)
    section_priority: list[CVSectionKind] = Field(default_factory=list)
    job_description_text: StrictStr | None = Field(default=None, max_length=8000)


class ContentBudgetPolicy(StrictBaseModel):
    """Deterministic content-budget limits (distinct from Typst PDF pagination)."""

    mandatory_sections: list[CVSectionKind] = Field(
        default_factory=lambda: [CVSectionKind.EDUCATION, CVSectionKind.SKILLS]
    )
    optional_sections: list[CVSectionKind] = Field(
        default_factory=lambda: [
            CVSectionKind.SUMMARY,
            CVSectionKind.ACHIEVEMENTS,
            CVSectionKind.COMPETITIONS,
            CVSectionKind.PUBLICATIONS,
        ]
    )
    max_projects: StrictInt = Field(default=4, ge=1, le=8)
    max_bullets_per_entry: StrictInt = Field(default=3, ge=1, le=6)
    max_total_entries: StrictInt = Field(default=14, ge=4, le=30)
    max_total_bullets: StrictInt = Field(default=18, ge=4, le=40)
    max_estimated_lines: StrictInt = Field(default=52, ge=20, le=120)


class CVBullet(StrictBaseModel):
    """Evidence-backed CV bullet with internal provenance and lock digest."""

    bullet_id: Annotated[StrictStr, Field(pattern=r"^bul_[a-zA-Z0-9_.-]{3,64}$")]
    text: StrictStr = Field(min_length=3, max_length=320)
    locked: StrictBool = False
    locked_digest: Sha256Digest | None = None
    mandatory: StrictBool = False
    priority: StrictInt = Field(default=50, ge=0, le=100)
    source_entity_id: StableId
    claim_ids: list[StableId] = Field(default_factory=list)
    evidence_ids: list[StableId] = Field(default_factory=list)
    technologies: list[StrictStr] = Field(default_factory=list)
    has_measured_impact: StrictBool = False
    selection_reason: StrictStr = Field(min_length=1, max_length=120)

    def compute_locked_digest(self) -> Sha256Digest:
        """Compute canonical SHA-256 digest of verbatim bullet text."""
        encoded = json.dumps({"text": self.text}, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class CVEntry(StrictBaseModel):
    """Structured CV entry with provenance, lock state, and optional bullets."""

    entry_id: Annotated[StrictStr, Field(pattern=r"^ent_[a-zA-Z0-9_.-]{3,64}$")]
    section: CVSectionKind
    title: StrictStr = Field(min_length=1, max_length=180)
    subtitle: StrictStr | None = Field(default=None, max_length=180)
    date_range: StrictStr | None = Field(default=None, max_length=64)
    description: StrictStr | None = Field(default=None, max_length=400)
    url: StrictStr | None = Field(default=None, max_length=300)
    extra_urls: list[StrictStr] = Field(default_factory=list)
    tags: list[StrictStr] = Field(default_factory=list)
    bullets: list[CVBullet] = Field(default_factory=list)
    locked: StrictBool = False
    mandatory: StrictBool = False
    priority: StrictInt = Field(default=50, ge=0, le=100)
    source_entity_id: StableId
    evidence_ids: list[StableId] = Field(default_factory=list)
    claim_ids: list[StableId] = Field(default_factory=list)
    approval_id: StableId | None = None
    status_badge: StrictStr | None = Field(default=None, max_length=32)
    selection_reason: StrictStr = Field(min_length=1, max_length=120)


class CVSection(StrictBaseModel):
    """Ordered CV section containing one or more entries."""

    section: CVSectionKind
    heading: StrictStr = Field(min_length=1, max_length=80)
    mandatory: StrictBool = False
    priority: StrictInt = Field(default=50, ge=0, le=100)
    locked: StrictBool = False
    entries: list[CVEntry] = Field(default_factory=list)


class ContactHeader(StrictBaseModel):
    """Disclosable contact header built strictly from authorized profile fields."""

    full_name: StrictStr = Field(min_length=1, max_length=120)
    headline: StrictStr | None = Field(default=None, max_length=180)
    emails: list[StrictStr] = Field(default_factory=list)
    phone: StrictStr | None = None
    links: dict[StrictStr, StrictStr] = Field(default_factory=dict)


class CVBulletView(StrictBaseModel):
    """Renderer-safe bullet view containing zero internal IDs or audit fields."""

    text: StrictStr
    locked: StrictBool = False


class CVEntryView(StrictBaseModel):
    """Renderer-safe entry view containing zero internal IDs or audit metadata."""

    title: StrictStr
    subtitle: StrictStr | None = None
    date_range: StrictStr | None = None
    description: StrictStr | None = None
    url: StrictStr | None = None
    extra_urls: list[StrictStr] = Field(default_factory=list)
    tags: list[StrictStr] = Field(default_factory=list)
    status_badge: StrictStr | None = None
    bullets: list[CVBulletView] = Field(default_factory=list)


class CVSectionView(StrictBaseModel):
    """Renderer-safe section view."""

    section: CVSectionKind
    heading: StrictStr
    entries: list[CVEntryView] = Field(default_factory=list)


class RendererSafeCVDocument(StrictBaseModel):
    """Renderer-safe projection stripped of internal IDs, raw paths, and audit data."""

    schema_version: Literal["1.0.0"] = CV_SCHEMA_VERSION
    audience: CVAudience
    template_id: StrictStr
    template_version: StrictStr
    paper_size: Literal["A4", "LETTER"]
    contact: ContactHeader
    sections: list[CVSectionView] = Field(default_factory=list)
    content_digest: Sha256Digest

    def compute_projection_digest(self) -> Sha256Digest:
        """Compute canonical SHA-256 digest of the complete renderer-safe payload."""
        payload = self.model_dump(mode="json")
        payload.pop("content_digest", None)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class TrimmedItemRecord(StrictBaseModel):
    """Audit record of an optional item trimmed by the deterministic budget engine."""

    item_id: StrictStr
    item_kind: Literal["bullet", "entry", "section"]
    section: CVSectionKind
    reason: StrictStr


class CVContentDocument(StrictBaseModel):
    """Internal provenance-rich validated CV document with timestamp-free semantic digest."""

    schema_version: Literal["1.0.0"] = CV_SCHEMA_VERSION
    audience: CVAudience
    destination: PublicationDestination
    snapshot_digest: Sha256Digest
    ranking_policy_digest: Sha256Digest | None = None
    template: CVTemplateConfig
    contact: ContactHeader
    sections: list[CVSection] = Field(default_factory=list)
    missing_skill_gaps: list[StrictStr] = Field(default_factory=list)
    keyword_coverage_heuristic: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    trimmed_items: list[TrimmedItemRecord] = Field(default_factory=list)
    quarantined_or_excluded_reasons: list[StrictStr] = Field(default_factory=list)
    semantic_digest: Sha256Digest
    generated_at: datetime

    def compute_semantic_digest(self) -> Sha256Digest:
        """Compute deterministic SHA-256 digest excluding volatile runtime timestamps."""
        payload = self.model_dump(mode="json")
        payload.pop("semantic_digest", None)
        payload.pop("generated_at", None)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"

    def verify_semantic_digest(self) -> bool:
        """Verify semantic content digest."""
        return self.semantic_digest == self.compute_semantic_digest()


class CVGenerationRequest(StrictBaseModel):
    """Validated request for generating one CV document candidate."""

    audience: CVAudience
    template: CVTemplateConfig = Field(default_factory=CVTemplateConfig)
    contact_policy: ContactDisclosurePolicy = Field(default_factory=ContactDisclosurePolicy)
    target_role: TargetRoleProfile | None = None
    budget: ContentBudgetPolicy = Field(default_factory=ContentBudgetPolicy)
    allow_expired_certifications: StrictBool = False
    allow_low_confidence_owner_confirmed_certs: StrictBool = True
    locked_bullet_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    generated_at: datetime


class CVValidationReport(StrictBaseModel):
    """Sanitized validation outcome for a candidate CV document."""

    valid: StrictBool
    errors: list[StrictStr] = Field(default_factory=list)
    warnings: list[StrictStr] = Field(default_factory=list)


class CVGenerationResult(StrictBaseModel):
    """Result of CV composition, tailoring, budgeting, and validation."""

    status: Literal["ready", "blocked"]
    audience: CVAudience
    destination: PublicationDestination
    document: CVContentDocument | None = None
    renderer_safe_document: RendererSafeCVDocument | None = None
    validation: CVValidationReport
    blockers: list[StrictStr] = Field(default_factory=list)
    semantic_digest: Sha256Digest | None = None


class CVChangeItem(StrictBaseModel):
    """Single semantic difference between two CVContentDocument revisions."""

    category: Literal[
        "project_added",
        "project_removed",
        "project_reordered",
        "bullet_changed",
        "skill_added",
        "skill_removed",
        "certificate_added",
        "certificate_removed",
        "certificate_validity_changed",
        "education_changed",
        "experience_changed",
        "authorization_changed",
        "locked_conflict",
        "template_changed",
    ]
    entity_id: StrictStr
    detail: StrictStr


class CVComparisonReport(StrictBaseModel):
    """Deterministic semantic comparison between previous and candidate CV documents."""

    meaningful_change: StrictBool
    regeneration_required: StrictBool
    approval_invalidated: StrictBool
    changes: list[CVChangeItem] = Field(default_factory=list)
    public_summary: list[StrictStr] = Field(default_factory=list)

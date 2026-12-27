"""Strict versioned domain contracts for CareerOS CV rendering (`MOD-06A`, `T-601` Part 2)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Final, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.cv.models import CVAudience, CVContentDocument, CVSectionKind
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.enums import PublicationDestination
from careeros.models.common import StrictBaseModel

CV_RENDER_SCHEMA_VERSION: Final[Literal["1.0.0"]] = "1.0.0"
DEFAULT_TYPST_VERSION: Final[str] = "0.14.2"
DEFAULT_TEMPLATE_RESOURCE: Final[str] = "default_ats_v1.typ"
OWNER_TEMPLATE_RESOURCE: Final[str] = "owner_ats_v1.typ"
SUPPORTED_TEMPLATE_RESOURCES: Final[frozenset[str]] = frozenset(
    {DEFAULT_TEMPLATE_RESOURCE, OWNER_TEMPLATE_RESOURCE}
)

APPROVED_FONT_FAMILIES: Final[tuple[str, ...]] = (
    "Inter",
    "Liberation Sans",
    "DejaVu Sans",
)
FALLBACK_FONT_FAMILY: Final[str] = "Liberation Sans"


class RenderFormat(StrEnum):
    """Supported physical CV output formats."""

    PDF = "pdf"
    DOCX = "docx"


class RenderLimits(StrictBaseModel):
    """Bounded resource limits for safe CV document rendering and inspection."""

    max_input_json_bytes: StrictInt = Field(default=524_288, ge=4096, le=2_097_152)
    max_pdf_bytes: StrictInt = Field(default=5_242_880, ge=16_384, le=20_971_520)
    max_docx_bytes: StrictInt = Field(default=5_242_880, ge=16_384, le=20_971_520)
    render_timeout_seconds: StrictInt = Field(default=30, ge=2, le=120)
    max_pagination_attempts: StrictInt = Field(default=12, ge=1, le=30)
    max_wall_clock_seconds: StrictInt = Field(default=90, ge=5, le=240)
    max_docx_zip_entries: StrictInt = Field(default=200, ge=10, le=1000)
    max_docx_uncompressed_bytes: StrictInt = Field(default=20_971_520, ge=65_536, le=52_428_800)


class CVRenderTrimDecision(StrictBaseModel):
    """Audit record of one optional item removed during physical pagination trimming."""

    attempt: StrictInt = Field(ge=1)
    item_id: StrictStr
    item_kind: Literal["bullet", "entry"]
    section: CVSectionKind
    reason: StrictStr


class RenderArtifactReport(StrictBaseModel):
    """Integrity and toolchain provenance metadata for one rendered artifact."""

    format: RenderFormat
    filename: StrictStr
    sha256: Sha256Digest
    byte_size: StrictInt = Field(ge=1)
    page_count: StrictInt | None = Field(default=None, ge=1)
    page_count_method: Literal["pypdf", "libreoffice_pdf", "unverified"] = "unverified"
    page_count_verified: StrictBool = False
    tool_name: StrictStr
    tool_version: StrictStr
    font_family_used: StrictStr
    warnings: list[StrictStr] = Field(default_factory=list)


class CVDocumentValidationResult(StrictBaseModel):
    """Independent validation outcome for a reopened PDF or DOCX artifact."""

    valid: StrictBool
    format: RenderFormat
    page_count: StrictInt | None = Field(default=None, ge=1)
    paper_size_ok: StrictBool = True
    extracted_text_chars: StrictInt = Field(default=0, ge=0)
    approved_links: list[StrictStr] = Field(default_factory=list)
    errors: list[StrictStr] = Field(default_factory=list)
    warnings: list[StrictStr] = Field(default_factory=list)


class CVRenderResult(StrictBaseModel):
    """Structured result of validated CV rendering, pagination, and parity checks."""

    schema_version: Literal["1.0.0"] = CV_RENDER_SCHEMA_VERSION
    status: Literal["rendered", "blocked"]
    audience: CVAudience
    destination: PublicationDestination
    template_id: StrictStr
    template_version: StrictStr
    template_digest: Sha256Digest
    template_config_digest: Sha256Digest | None = None
    source_semantic_digest: Sha256Digest | None = None
    final_semantic_digest: Sha256Digest | None = None
    final_content_digest: Sha256Digest | None = None
    final_projection_digest: Sha256Digest | None = None
    final_document: CVContentDocument | None = Field(default=None, exclude=True)
    pagination_attempts: StrictInt = Field(default=0, ge=0)
    trimmed_items: list[CVRenderTrimDecision] = Field(default_factory=list)
    artifacts: list[RenderArtifactReport] = Field(default_factory=list)
    validation_reports: list[CVDocumentValidationResult] = Field(default_factory=list)
    parity_ok: StrictBool = False
    warnings: list[StrictStr] = Field(default_factory=list)
    blockers: list[StrictStr] = Field(default_factory=list)
    rendered_at: datetime

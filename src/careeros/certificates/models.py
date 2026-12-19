"""Strict data models and processing policy for CareerOS certificate intelligence."""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    model_validator,
)

from careeros.knowledge.entities import (
    CertificationRecord,
    EvidenceRecord,
    Sha256Digest,
    StableId,
)


class CertificateDocumentFormat(StrEnum):
    """Supported certificate document formats."""

    PDF = "pdf"
    PNG = "png"
    JPEG = "jpeg"


class CertificateProcessingStatus(StrEnum):
    """Outcome status for a single certificate document."""

    PROCESSED = "processed"
    NEEDS_REVIEW = "needs_review"
    QUARANTINED = "quarantined"
    DUPLICATE_EXACT = "duplicate_exact"
    DUPLICATE_SEMANTIC = "duplicate_semantic"


class CertificateLifecycleStatus(StrEnum):
    """Expiry lifecycle classification for a certification."""

    VALID = "valid"
    EXPIRING_SOON = "expiring_soon"
    EXPIRED = "expired"
    NO_EXPIRY = "no_expiry"


class PageExtractionMethod(StrEnum):
    """Extraction technique used for a single document page."""

    DIGITAL_PDF_TEXT = "digital_pdf_text"
    OCR_IMAGE = "ocr_image"
    OCR_RENDERED_PDF = "ocr_rendered_pdf"
    SKIPPED = "skipped"


class CertificateProcessingPolicy(BaseModel):
    """Bounded resource, safety, and confidence thresholds for certificate processing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_document_bytes: StrictInt = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    max_pages_per_pdf: StrictInt = Field(default=10, ge=1, le=50)
    max_image_pixels: StrictInt = Field(default=20_000_000, ge=100_000, le=100_000_000)
    max_rendered_width: StrictInt = Field(default=4096, ge=256, le=8192)
    max_rendered_height: StrictInt = Field(default=4096, ge=256, le=8192)
    ocr_timeout_per_page_seconds: StrictFloat = Field(default=30.0, gt=0.0, le=120.0)
    ocr_timeout_per_document_seconds: StrictFloat = Field(default=120.0, gt=0.0, le=300.0)
    max_extracted_chars_per_document: StrictInt = Field(default=50_000, ge=500, le=500_000)
    max_documents_per_batch: StrictInt = Field(default=20, ge=1, le=100)
    max_batch_seconds: StrictFloat = Field(default=180.0, gt=0.0, le=600.0)
    min_confidence_threshold: StrictFloat = Field(default=0.85, ge=0.0, le=1.0)
    sparse_page_min_chars: StrictInt = Field(default=40, ge=0, le=2000)
    expiring_soon_days: StrictInt = Field(default=30, ge=1, le=365)
    render_dpi: StrictInt = Field(default=200, ge=72, le=300)

    @model_validator(mode="after")
    def _validate_timeout_ordering(self) -> CertificateProcessingPolicy:
        if self.ocr_timeout_per_document_seconds < self.ocr_timeout_per_page_seconds:
            raise ValueError(
                "ocr_timeout_per_document_seconds must be >= ocr_timeout_per_page_seconds."
            )
        return self


class ValidatedCertificateInput(BaseModel):
    """Metadata produced after validating a raw certificate file safely."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relative_path: StrictStr = Field(min_length=1, max_length=512)
    detected_format: CertificateDocumentFormat
    size_bytes: StrictInt = Field(ge=1)
    sha256_digest: Sha256Digest
    page_count: StrictInt = Field(ge=1)
    image_width: StrictInt | None = Field(default=None, ge=1)
    image_height: StrictInt | None = Field(default=None, ge=1)


class PageExtractionResult(BaseModel):
    """Bounded text extraction result for a single page."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    page_number: StrictInt = Field(ge=1)
    method: PageExtractionMethod
    raw_text: StrictStr = Field(default="", max_length=50_000)
    char_count: StrictInt = Field(ge=0)
    mean_confidence: StrictFloat = Field(ge=0.0, le=1.0)
    word_count: StrictInt = Field(ge=0)
    low_confidence_words: StrictInt = Field(default=0, ge=0)


class ExtractedFieldConfidence(BaseModel):
    """Confidence score and review flag for an individual extracted field."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field_name: StrictStr = Field(min_length=1, max_length=64)
    value: StrictStr | None = Field(default=None, max_length=512)
    confidence: StrictFloat = Field(ge=0.0, le=1.0)
    needs_review: bool
    source_page: StrictInt | None = Field(default=None, ge=1)


class ExtractedCertificateFields(BaseModel):
    """Structured, normalized fields extracted deterministically from certificate text."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: StrictStr | None = Field(default=None, max_length=256)
    issuer: StrictStr | None = Field(default=None, max_length=256)
    issue_date: date | None = None
    expiry_date: date | None = None
    credential_id: StrictStr | None = Field(default=None, max_length=128)
    verification_url: StrictStr | None = Field(default=None, max_length=512)
    overall_confidence: StrictFloat = Field(ge=0.0, le=1.0)
    needs_review: bool
    review_reasons: list[StrictStr] = Field(default_factory=list)
    field_confidences: list[ExtractedFieldConfidence] = Field(default_factory=list)
    detected_injection_markers: list[StrictStr] = Field(default_factory=list)


class CertificateQuarantineRecord(BaseModel):
    """Sanitized quarantine entry for unsafe, malformed, or unsupported documents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relative_path: StrictStr = Field(min_length=1, max_length=512)
    sha256_digest: Sha256Digest | None = None
    reason_code: StrictStr = Field(min_length=1, max_length=64)
    reason_summary: StrictStr = Field(min_length=1, max_length=256)
    detected_format: CertificateDocumentFormat | None = None


class CertificateDeduplicationResult(BaseModel):
    """Result of checking a certificate against existing vault/KB records."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    is_duplicate: bool
    duplicate_kind: Literal["none", "exact", "semantic"]
    matched_certificate_id: StableId | None = None
    reason: StrictStr = Field(min_length=1, max_length=256)


class CertificateLifecycleAssessment(BaseModel):
    """Deterministic expiry lifecycle assessment at an explicit evaluation date."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: CertificateLifecycleStatus
    days_until_expiry: StrictInt | None = None
    evaluation_date: date


class ProcessedCertificateOutcome(BaseModel):
    """Full processing result for a single certificate document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: CertificateProcessingStatus
    relative_path: StrictStr = Field(min_length=1, max_length=512)
    sha256_digest: Sha256Digest | None = None
    input_summary: ValidatedCertificateInput | None = None
    fields: ExtractedCertificateFields | None = None
    deduplication: CertificateDeduplicationResult | None = None
    lifecycle: CertificateLifecycleAssessment | None = None
    quarantine: CertificateQuarantineRecord | None = None
    certification_record: CertificationRecord | None = None
    evidence_record: EvidenceRecord | None = None
    warnings: list[StrictStr] = Field(default_factory=list)


class CertificateBatchResult(BaseModel):
    """Aggregated result for a bounded batch of certificate documents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    processed_count: StrictInt = Field(ge=0)
    needs_review_count: StrictInt = Field(ge=0)
    quarantined_count: StrictInt = Field(ge=0)
    duplicate_count: StrictInt = Field(ge=0)
    outcomes: list[ProcessedCertificateOutcome] = Field(default_factory=list)
    elapsed_seconds: StrictFloat = Field(ge=0.0)

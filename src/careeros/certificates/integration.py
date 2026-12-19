"""End-to-end certificate processing pipeline and KnowledgeSnapshot integration."""

from __future__ import annotations

import time
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from careeros.certificates.deduplication import check_certificate_duplicate
from careeros.certificates.extraction import PdfRenderer, extract_document_pages
from careeros.certificates.fields import extract_certificate_fields
from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateBatchResult,
    CertificateProcessingPolicy,
    CertificateProcessingStatus,
    CertificateQuarantineRecord,
    ProcessedCertificateOutcome,
)
from careeros.certificates.ocr import OcrEngine, TesseractSubprocessEngine
from careeros.certificates.validation import validate_certificate_file
from careeros.errors import CertificateProcessingError, CertificateQuarantineError
from careeros.knowledge.entities import CertificationRecord, EvidenceRecord
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.vault.models import VAULT_CERTIFICATES_RAW_PREFIX


def _safe_relative_label(file_path: Path, root_dir: Path) -> str:
    try:
        return file_path.resolve().relative_to(root_dir.resolve()).as_posix()
    except (OSError, ValueError):
        return file_path.name or "unknown_input"


def process_certificate_file(
    file_path: Path,
    *,
    root_dir: Path,
    existing_certifications: Sequence[CertificationRecord] = (),
    existing_evidence: Sequence[EvidenceRecord] = (),
    observed_at: datetime | None = None,
    evaluation_date: date | None = None,
    policy: CertificateProcessingPolicy | None = None,
    ocr_engine: OcrEngine | None = None,
    pdf_renderer: PdfRenderer | None = None,
) -> ProcessedCertificateOutcome:
    """Validate, extract, score, deduplicate, and materialize one certificate file."""
    active_policy = policy or CertificateProcessingPolicy()
    active_ocr = ocr_engine or TesseractSubprocessEngine()
    active_observed_at = observed_at or datetime.now(UTC)
    active_eval_date = evaluation_date or active_observed_at.date()

    try:
        validated = validate_certificate_file(file_path, root_dir=root_dir, policy=active_policy)
    except CertificateQuarantineError as exc:
        rel_label = _safe_relative_label(file_path, root_dir)
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.QUARANTINED,
            relative_path=rel_label,
            quarantine=CertificateQuarantineRecord(
                relative_path=rel_label,
                sha256_digest=None,
                reason_code=exc.code,
                reason_summary=exc.message[:256],
                detected_format=None,
            ),
        )

    pages, warnings = extract_document_pages(
        file_path,
        validated,
        policy=active_policy,
        ocr_engine=active_ocr,
        pdf_renderer=pdf_renderer,
    )
    fields = extract_certificate_fields(pages, policy=active_policy)
    dedup = check_certificate_duplicate(
        sha256_digest=validated.sha256_digest,
        fields=fields,
        existing_certifications=existing_certifications,
        existing_evidence=existing_evidence,
    )
    lifecycle = assess_certificate_lifecycle(
        fields.expiry_date,
        evaluation_date=active_eval_date,
        expiring_soon_days=active_policy.expiring_soon_days,
    )

    if dedup.is_duplicate:
        dup_status = (
            CertificateProcessingStatus.DUPLICATE_EXACT
            if dedup.duplicate_kind == "exact"
            else CertificateProcessingStatus.DUPLICATE_SEMANTIC
        )
        return ProcessedCertificateOutcome(
            status=dup_status,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            input_summary=validated,
            fields=fields,
            deduplication=dedup,
            lifecycle=lifecycle,
            warnings=warnings,
        )

    cert_record: CertificationRecord | None = None
    ev_record: EvidenceRecord | None = None

    if fields.title is not None and fields.issuer is not None and fields.issue_date is not None:
        hex_digest = validated.sha256_digest.removeprefix("sha256:")
        short_hash = hex_digest[:12]
        ev_id = f"ev_cert_{short_hash}"
        cert_id = f"cert_{short_hash}"
        safe_expiry = (
            fields.expiry_date
            if fields.expiry_date is not None and fields.expiry_date >= fields.issue_date
            else None
        )
        ev_record = EvidenceRecord(
            id=ev_id,
            privacy_tier=PrivacyClassification.RESTRICTED,
            provenance=ProvenanceSource.OCR_PIPELINE,
            created_at=active_observed_at,
            updated_at=active_observed_at,
            source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
            stable_source_id=f"certdoc:{hex_digest[:16]}",
            source_digest=validated.sha256_digest,
            source_file_digest=validated.sha256_digest,
            source_path=f"{VAULT_CERTIFICATES_RAW_PREFIX}{validated.relative_path}",
            observed_at=active_observed_at,
            extraction_method=pages[0].method.value if pages else "ocr_pipeline",
            verification_state=VerificationState.EXTRACTED,
            contribution_scope=ContributionScope.SOLE_AUTHOR,
            excerpt=None,
            manifest_facts={
                "format": validated.detected_format.value,
                "pages": str(validated.page_count),
                "confidence": f"{fields.overall_confidence:.2f}",
            },
            retrieval_required=False,
            is_current=True,
        )
        cert_record = CertificationRecord(
            id=cert_id,
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OCR_PIPELINE,
            created_at=active_observed_at,
            updated_at=active_observed_at,
            title=fields.title,
            issuer=fields.issuer,
            issue_date=fields.issue_date,
            expiry_date=safe_expiry,
            credential_id=fields.credential_id,
            verification_url=fields.verification_url,
            verification_state=VerificationState.EXTRACTED,
            confidence=fields.overall_confidence,
            evidence_ids=[ev_id],
        )

    outcome_status = (
        CertificateProcessingStatus.NEEDS_REVIEW
        if fields.needs_review or cert_record is None
        else CertificateProcessingStatus.PROCESSED
    )
    return ProcessedCertificateOutcome(
        status=outcome_status,
        relative_path=validated.relative_path,
        sha256_digest=validated.sha256_digest,
        input_summary=validated,
        fields=fields,
        deduplication=dedup,
        lifecycle=lifecycle,
        certification_record=cert_record,
        evidence_record=ev_record,
        warnings=warnings,
    )


def process_certificate_batch(
    file_paths: Sequence[Path],
    *,
    root_dir: Path,
    existing_certifications: Sequence[CertificationRecord] = (),
    existing_evidence: Sequence[EvidenceRecord] = (),
    observed_at: datetime | None = None,
    evaluation_date: date | None = None,
    policy: CertificateProcessingPolicy | None = None,
    ocr_engine: OcrEngine | None = None,
    pdf_renderer: PdfRenderer | None = None,
) -> CertificateBatchResult:
    """Process a bounded batch of certificates with batch-wide deduplication."""
    active_policy = policy or CertificateProcessingPolicy()
    if len(file_paths) > active_policy.max_documents_per_batch:
        raise CertificateProcessingError(
            f"Batch size {len(file_paths)} exceeds max_documents_per_batch "
            f"({active_policy.max_documents_per_batch}).",
            code="BATCH_LIMIT_EXCEEDED",
        )

    started = time.monotonic()
    accumulated_certs = list(existing_certifications)
    accumulated_evidence = list(existing_evidence)
    outcomes: list[ProcessedCertificateOutcome] = []

    processed_count = 0
    needs_review_count = 0
    quarantined_count = 0
    duplicate_count = 0

    for file_path in file_paths:
        if (time.monotonic() - started) > active_policy.max_batch_seconds:
            raise CertificateProcessingError(
                "Certificate batch exceeded max_batch_seconds.",
                code="BATCH_TIMEOUT",
            )
        outcome = process_certificate_file(
            file_path,
            root_dir=root_dir,
            existing_certifications=accumulated_certs,
            existing_evidence=accumulated_evidence,
            observed_at=observed_at,
            evaluation_date=evaluation_date,
            policy=active_policy,
            ocr_engine=ocr_engine,
            pdf_renderer=pdf_renderer,
        )
        outcomes.append(outcome)

        if outcome.evidence_record is not None:
            accumulated_evidence.append(outcome.evidence_record)
        if outcome.certification_record is not None:
            accumulated_certs.append(outcome.certification_record)

        if outcome.status == CertificateProcessingStatus.PROCESSED:
            processed_count += 1
        elif outcome.status == CertificateProcessingStatus.NEEDS_REVIEW:
            needs_review_count += 1
        elif outcome.status == CertificateProcessingStatus.QUARANTINED:
            quarantined_count += 1
        elif outcome.status in {
            CertificateProcessingStatus.DUPLICATE_EXACT,
            CertificateProcessingStatus.DUPLICATE_SEMANTIC,
        }:
            duplicate_count += 1

    return CertificateBatchResult(
        processed_count=processed_count,
        needs_review_count=needs_review_count,
        quarantined_count=quarantined_count,
        duplicate_count=duplicate_count,
        outcomes=outcomes,
        elapsed_seconds=round(time.monotonic() - started, 4),
    )


def materialize_certificate_outcomes_into_snapshot(
    snapshot: KnowledgeSnapshot,
    outcomes: Sequence[ProcessedCertificateOutcome],
) -> KnowledgeSnapshot:
    """Idempotently merge materialized certificate and evidence records into a snapshot."""
    existing_cert_ids = {cert.id for cert in snapshot.certifications}
    existing_ev_ids = {ev.id for ev in snapshot.evidence}

    new_certs = list(snapshot.certifications)
    new_evidence = list(snapshot.evidence)

    for outcome in outcomes:
        if (
            outcome.evidence_record is not None
            and outcome.evidence_record.id not in existing_ev_ids
        ):
            new_evidence.append(outcome.evidence_record)
            existing_ev_ids.add(outcome.evidence_record.id)
        if (
            outcome.certification_record is not None
            and outcome.certification_record.id not in existing_cert_ids
        ):
            new_certs.append(outcome.certification_record)
            existing_cert_ids.add(outcome.certification_record.id)

    return snapshot.model_copy(
        update={
            "certifications": new_certs,
            "evidence": new_evidence,
        }
    )

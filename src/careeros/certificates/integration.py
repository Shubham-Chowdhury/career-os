"""End-to-end hardened certificate processing pipeline and snapshot materialization."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.certificates.deduplication import (
    check_certificate_duplicate,
    check_exact_digest_duplicate,
)
from careeros.certificates.fields import extract_certificate_fields
from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateBatchResult,
    CertificateProcessingPolicy,
    CertificateProcessingStatus,
    CertificateQuarantineRecord,
    ExtractionCompleteness,
    PendingReviewProposal,
    ProcessedCertificateOutcome,
)
from careeros.certificates.sandbox import DockerContainerSandboxWorker, DocumentSandboxWorker
from careeros.certificates.validation import acquire_immutable_certificate_input
from careeros.errors import (
    CertificateProcessingError,
    CertificateQuarantineError,
    KnowledgeValidationError,
)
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
    authorized_owner_names: Sequence[str] = (),
    source_commit_sha: str | None = None,
    expected_digest: str | None = None,
    observed_at: datetime | None = None,
    evaluation_date: date | None = None,
    policy: CertificateProcessingPolicy | None = None,
    sandbox_worker: DocumentSandboxWorker | None = None,
    clock: Callable[[], float] = time.monotonic,
    batch_deadline_monotonic: float | None = None,
) -> ProcessedCertificateOutcome:
    """Acquire immutable bytes, pre-dedup, run isolated OCR/PDF worker, and materialize."""
    active_policy = policy or CertificateProcessingPolicy()
    active_worker = sandbox_worker or DockerContainerSandboxWorker()
    active_observed_at = observed_at or datetime.now(UTC)
    active_eval_date = evaluation_date or active_observed_at.date()

    doc_deadline = clock() + active_policy.ocr_timeout_per_document_seconds
    if batch_deadline_monotonic is not None:
        doc_deadline = min(doc_deadline, batch_deadline_monotonic)

    try:
        validated, staged_bytes = acquire_immutable_certificate_input(
            file_path,
            root_dir=root_dir,
            policy=active_policy,
            source_commit_sha=source_commit_sha,
            expected_digest=expected_digest,
        )
    except CertificateQuarantineError as exc:
        rel_label = _safe_relative_label(file_path, root_dir)
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.QUARANTINED,
            relative_path=rel_label,
            policy_version=active_policy.policy_version,
            quarantine=CertificateQuarantineRecord(
                relative_path=rel_label,
                sha256_digest=None,
                reason_code=exc.code,
                reason_summary=exc.message[:256],
                detected_format=None,
            ),
        )

    # F-043: Exact SHA-256 duplicate check BEFORE expensive sandboxed OCR/rendering
    exact_dedup = check_exact_digest_duplicate(
        sha256_digest=validated.sha256_digest,
        existing_certifications=existing_certifications,
        existing_evidence=existing_evidence,
        policy_version=active_policy.policy_version,
    )
    if exact_dedup.is_duplicate:
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.DUPLICATE_EXACT,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=validated,
            deduplication=exact_dedup,
        )

    try:
        worker_res = active_worker.process_document(
            staged_bytes,
            detected_format=validated.detected_format,
            policy=active_policy,
            deadline_monotonic=doc_deadline,
        )
    except CertificateQuarantineError as exc:
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.QUARANTINED,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=validated,
            quarantine=CertificateQuarantineRecord(
                relative_path=validated.relative_path,
                sha256_digest=validated.sha256_digest,
                reason_code=exc.code,
                reason_summary=exc.message[:256],
                detected_format=validated.detected_format,
            ),
        )

    enriched_input = validated.model_copy(
        update={
            "page_count": worker_res.page_count,
            "image_width": worker_res.image_width,
            "image_height": worker_res.image_height,
        }
    )
    extracted_pages = worker_res.pages
    completeness = ExtractionCompleteness(
        is_complete=(
            not worker_res.truncated
            and not worker_res.incomplete_pages
            and len(extracted_pages) == worker_res.page_count
        ),
        truncated=worker_res.truncated,
        incomplete_pages=worker_res.incomplete_pages,
        budget_exhausted=worker_res.incomplete_pages,
        expected_pages=worker_res.page_count,
        extracted_pages=len(extracted_pages),
    )

    warnings: list[str] = []
    if worker_res.truncated:
        warnings.append("Extracted text truncated to max_extracted_chars_per_document.")
    if worker_res.incomplete_pages:
        warnings.append("Document processing stopped before all pages completed.")

    fields = extract_certificate_fields(
        extracted_pages,
        policy=active_policy,
        authorized_owner_names=authorized_owner_names,
        completeness=completeness,
    )
    dedup = check_certificate_duplicate(
        sha256_digest=validated.sha256_digest,
        fields=fields,
        existing_certifications=existing_certifications,
        existing_evidence=existing_evidence,
        policy_version=active_policy.policy_version,
    )
    lifecycle = assess_certificate_lifecycle(
        fields.expiry_date,
        evaluation_date=active_eval_date,
        expiring_soon_days=active_policy.expiring_soon_days,
        explicit_no_expiry=fields.explicit_no_expiry,
        no_expiry_evidence=fields.no_expiry_evidence,
        ambiguous_expiry=fields.ambiguous_expiry,
        conflicting_dates=fields.conflicting_dates,
    )

    hex_digest = validated.sha256_digest.removeprefix("sha256:")
    short_hash = hex_digest[:12]
    ev_id = f"ev_cert_{short_hash}"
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
        source_commit_sha=validated.source_commit_sha,
        source_path=f"{VAULT_CERTIFICATES_RAW_PREFIX}{validated.relative_path}",
        observed_at=active_observed_at,
        extraction_method=(extracted_pages[0].method.value if extracted_pages else "ocr_pipeline"),
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
        excerpt=None,
        manifest_facts={
            "format": validated.detected_format.value,
            "pages": str(worker_res.page_count),
            "confidence": f"{fields.overall_confidence:.2f}",
            "policy_version": active_policy.policy_version,
            "provenance_incomplete": str(validated.provenance_incomplete).lower(),
        },
        retrieval_required=(fields.needs_review or dedup.requires_review),
        is_current=True,
    )

    if dedup.duplicate_kind == "conflicting_credential":
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.CONFLICTING_CREDENTIAL,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=enriched_input,
            completeness=completeness,
            fields=fields,
            deduplication=dedup,
            lifecycle=lifecycle,
            evidence_record=ev_record,
            warnings=warnings,
        )

    if dedup.duplicate_kind == "possible_semantic":
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.POSSIBLE_DUPLICATE,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=enriched_input,
            completeness=completeness,
            fields=fields,
            deduplication=dedup,
            lifecycle=lifecycle,
            evidence_record=ev_record,
            warnings=warnings,
        )

    if dedup.duplicate_kind == "renewal_candidate":
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.RENEWAL_CANDIDATE,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=enriched_input,
            completeness=completeness,
            fields=fields,
            deduplication=dedup,
            lifecycle=lifecycle,
            evidence_record=ev_record,
            warnings=warnings,
        )

    # F-042: Keep questionable/incomplete NEEDS_REVIEW candidates in PendingReviewProposal,
    # separate from validated CertificationRecord entities.
    if fields.needs_review or not completeness.is_complete:
        proposal = PendingReviewProposal(
            proposal_id=f"prop_{short_hash}",
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            fields=fields,
            review_reasons=list(fields.review_reasons),
            evidence_id=ev_id,
        )
        return ProcessedCertificateOutcome(
            status=CertificateProcessingStatus.NEEDS_REVIEW,
            relative_path=validated.relative_path,
            sha256_digest=validated.sha256_digest,
            policy_version=active_policy.policy_version,
            input_summary=enriched_input,
            completeness=completeness,
            fields=fields,
            deduplication=dedup,
            lifecycle=lifecycle,
            pending_proposal=proposal,
            evidence_record=ev_record,
            warnings=warnings,
        )

    assert fields.title is not None and fields.issuer is not None and fields.issue_date is not None
    cert_record = CertificationRecord(
        id=f"cert_{short_hash}",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=active_observed_at,
        updated_at=active_observed_at,
        title=fields.title,
        issuer=fields.issuer,
        issue_date=fields.issue_date,
        expiry_date=fields.expiry_date,
        credential_id=fields.credential_id,
        verification_url=fields.verification_url,
        verification_state=VerificationState.EXTRACTED,
        confidence=fields.overall_confidence,
        evidence_ids=[ev_id],
    )
    return ProcessedCertificateOutcome(
        status=CertificateProcessingStatus.PROCESSED,
        relative_path=validated.relative_path,
        sha256_digest=validated.sha256_digest,
        policy_version=active_policy.policy_version,
        input_summary=enriched_input,
        completeness=completeness,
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
    authorized_owner_names: Sequence[str] = (),
    observed_at: datetime | None = None,
    evaluation_date: date | None = None,
    policy: CertificateProcessingPolicy | None = None,
    sandbox_worker: DocumentSandboxWorker | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> CertificateBatchResult:
    """Process a bounded batch with monotonic deadline continuation and failure isolation."""
    active_policy = policy or CertificateProcessingPolicy()
    if len(file_paths) > active_policy.max_documents_per_batch:
        raise CertificateProcessingError(
            f"Batch size {len(file_paths)} exceeds max_documents_per_batch "
            f"({active_policy.max_documents_per_batch}).",
            code="BATCH_LIMIT_EXCEEDED",
        )

    started = clock()
    batch_deadline = started + active_policy.max_batch_seconds
    accumulated_certs = list(existing_certifications)
    accumulated_evidence = list(existing_evidence)
    outcomes: list[ProcessedCertificateOutcome] = []
    pending_paths: list[str] = []

    processed_count = 0
    needs_review_count = 0
    quarantined_count = 0
    duplicate_count = 0
    error_count = 0
    paused_for_budget = False
    pause_reason: str | None = None
    infrastructure_error: str | None = None

    for idx, file_path in enumerate(file_paths):
        if clock() >= batch_deadline:
            paused_for_budget = True
            pause_reason = "batch_budget_exhausted"
            pending_paths = [_safe_relative_label(p, root_dir) for p in file_paths[idx:]]
            break

        try:
            outcome = process_certificate_file(
                file_path,
                root_dir=root_dir,
                existing_certifications=accumulated_certs,
                existing_evidence=accumulated_evidence,
                authorized_owner_names=authorized_owner_names,
                observed_at=observed_at,
                evaluation_date=evaluation_date,
                policy=active_policy,
                sandbox_worker=sandbox_worker,
                clock=clock,
                batch_deadline_monotonic=batch_deadline,
            )
        except CertificateProcessingError as exc:
            rel = _safe_relative_label(file_path, root_dir)
            if exc.code == "ISOLATION_UNAVAILABLE":
                infrastructure_error = exc.code
                pending_paths = [_safe_relative_label(p, root_dir) for p in file_paths[idx:]]
                break
            error_count += 1
            outcomes.append(
                ProcessedCertificateOutcome(
                    status=CertificateProcessingStatus.PROCESSING_ERROR,
                    relative_path=rel,
                    policy_version=active_policy.policy_version,
                    error_code=exc.code,
                    error_summary=exc.message[:256],
                )
            )
            continue

        outcomes.append(outcome)
        if outcome.evidence_record is not None:
            accumulated_evidence.append(outcome.evidence_record)
        if outcome.certification_record is not None:
            accumulated_certs.append(outcome.certification_record)

        if outcome.status == CertificateProcessingStatus.PROCESSED:
            processed_count += 1
        elif outcome.status in {
            CertificateProcessingStatus.NEEDS_REVIEW,
            CertificateProcessingStatus.POSSIBLE_DUPLICATE,
            CertificateProcessingStatus.CONFLICTING_CREDENTIAL,
            CertificateProcessingStatus.RENEWAL_CANDIDATE,
        }:
            needs_review_count += 1
        elif outcome.status == CertificateProcessingStatus.QUARANTINED:
            quarantined_count += 1
        elif outcome.status == CertificateProcessingStatus.DUPLICATE_EXACT:
            duplicate_count += 1

    return CertificateBatchResult(
        processed_count=processed_count,
        needs_review_count=needs_review_count,
        quarantined_count=quarantined_count,
        duplicate_count=duplicate_count,
        error_count=error_count,
        paused_for_budget=paused_for_budget,
        pause_reason=pause_reason,
        pending_paths=pending_paths,
        infrastructure_error=infrastructure_error,
        outcomes=outcomes,
        elapsed_seconds=round(max(0.0, clock() - started), 4),
    )


def materialize_certificate_outcomes_into_snapshot(
    snapshot: KnowledgeSnapshot,
    outcomes: Sequence[ProcessedCertificateOutcome],
) -> KnowledgeSnapshot:
    """Validate snapshot and merge processed certificate/evidence records safely."""
    try:
        validated_snapshot = KnowledgeSnapshot.model_validate(
            snapshot.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        raise KnowledgeValidationError(
            "Invalid knowledge snapshot supplied to certificate materializer."
        ) from None

    certs_by_id: dict[str, CertificationRecord] = {
        cert.id: cert for cert in validated_snapshot.certifications
    }
    ev_by_id: dict[str, EvidenceRecord] = {ev.id: ev for ev in validated_snapshot.evidence}

    for outcome in outcomes:
        if outcome.evidence_record is not None:
            ev_rec = outcome.evidence_record
            existing_ev = ev_by_id.get(ev_rec.id)
            if existing_ev is not None:
                if existing_ev.source_digest != ev_rec.source_digest:
                    raise KnowledgeValidationError(
                        f"Evidence stable ID collision for '{ev_rec.id}'."
                    )
            else:
                ev_by_id[ev_rec.id] = ev_rec

        if (
            outcome.status == CertificateProcessingStatus.PROCESSED
            and outcome.certification_record is not None
        ):
            cert_rec = outcome.certification_record
            existing_cert = certs_by_id.get(cert_rec.id)
            if existing_cert is not None:
                if existing_cert.verification_state == VerificationState.OWNER_CONFIRMED:
                    continue
                if existing_cert.evidence_ids != cert_rec.evidence_ids:
                    raise KnowledgeValidationError(
                        f"Certification stable ID collision for '{cert_rec.id}'."
                    )
            else:
                certs_by_id[cert_rec.id] = cert_rec

    candidate = validated_snapshot.model_copy(
        update={
            "certifications": [certs_by_id[k] for k in sorted(certs_by_id)],
            "evidence": [ev_by_id[k] for k in sorted(ev_by_id)],
        }
    )
    try:
        return KnowledgeSnapshot.model_validate(
            candidate.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        raise KnowledgeValidationError(
            "Materialized certificate snapshot failed full schema validation."
        ) from None

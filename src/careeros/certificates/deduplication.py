"""Exact SHA-256 and conservative semantic duplicate detection for certificates."""

from __future__ import annotations

from collections.abc import Sequence

from careeros.certificates.models import (
    CertificateDeduplicationResult,
    ExtractedCertificateFields,
)
from careeros.knowledge.entities import CertificationRecord, EvidenceRecord
from careeros.knowledge.enums import EvidenceSourceType


def _norm(value: str | None) -> str:
    if value is None:
        return ""
    return " ".join(value.lower().split())


def check_certificate_duplicate(
    *,
    sha256_digest: str,
    fields: ExtractedCertificateFields,
    existing_certifications: Sequence[CertificationRecord],
    existing_evidence: Sequence[EvidenceRecord],
) -> CertificateDeduplicationResult:
    """Check whether a certificate matches an existing exact digest or semantic record."""
    for ev in existing_evidence:
        if (
            ev.source_type == EvidenceSourceType.CERTIFICATE_DOCUMENT
            and ev.source_digest == sha256_digest
        ):
            matched_cert_id: str | None = None
            for cert in existing_certifications:
                if ev.id in cert.evidence_ids:
                    matched_cert_id = cert.id
                    break
            return CertificateDeduplicationResult(
                is_duplicate=True,
                duplicate_kind="exact",
                matched_certificate_id=matched_cert_id,
                reason="Exact SHA-256 digest matches previously ingested certificate evidence.",
            )

    norm_issuer = _norm(fields.issuer)
    norm_title = _norm(fields.title)
    norm_cred = fields.credential_id.strip().upper() if fields.credential_id else ""

    for cert in existing_certifications:
        if cert.superseded_by is not None:
            continue
        cert_issuer = _norm(cert.issuer)
        cert_title = _norm(cert.title)
        cert_cred = cert.credential_id.strip().upper() if cert.credential_id else ""

        if norm_cred and cert_cred and norm_cred == cert_cred and norm_issuer == cert_issuer:
            return CertificateDeduplicationResult(
                is_duplicate=True,
                duplicate_kind="semantic",
                matched_certificate_id=cert.id,
                reason="Credential ID and issuer match an active certification record.",
            )

        if (
            norm_title
            and norm_issuer
            and fields.issue_date is not None
            and norm_title == cert_title
            and norm_issuer == cert_issuer
            and fields.issue_date == cert.issue_date
        ):
            return CertificateDeduplicationResult(
                is_duplicate=True,
                duplicate_kind="semantic",
                matched_certificate_id=cert.id,
                reason="Normalized title, issuer, and issue_date match an active record.",
            )

    return CertificateDeduplicationResult(
        is_duplicate=False,
        duplicate_kind="none",
        matched_certificate_id=None,
        reason="No exact or semantic duplicate detected.",
    )

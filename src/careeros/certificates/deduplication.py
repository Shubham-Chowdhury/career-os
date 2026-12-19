"""Exact pre-OCR digest deduplication and conservative semantic candidate matching."""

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
    return " ".join(value.casefold().split())


def check_exact_digest_duplicate(
    *,
    sha256_digest: str,
    existing_certifications: Sequence[CertificationRecord],
    existing_evidence: Sequence[EvidenceRecord],
    policy_version: str | None = None,
) -> CertificateDeduplicationResult:
    """Check exact SHA-256 digest before OCR, respecting policy version & valid prior completion."""
    for ev in existing_evidence:
        if (
            ev.source_type == EvidenceSourceType.CERTIFICATE_DOCUMENT
            and ev.source_digest == sha256_digest
            and ev.is_current
        ):
            if policy_version is not None:
                recorded_policy = ev.manifest_facts.get("policy_version")
                if recorded_policy != policy_version:
                    continue
            matched_cert_id: str | None = None
            for cert in existing_certifications:
                if ev.id in cert.evidence_ids:
                    matched_cert_id = cert.id
                    break
            if matched_cert_id is None:
                # Prior incomplete/failed attempt without a materialized record must re-run
                continue
            return CertificateDeduplicationResult(
                is_duplicate=True,
                duplicate_kind="exact",
                matched_certificate_id=matched_cert_id,
                requires_review=False,
                reason="Exact SHA-256 digest matches completed certificate under current policy.",
            )

    return CertificateDeduplicationResult(
        is_duplicate=False,
        duplicate_kind="none",
        matched_certificate_id=None,
        requires_review=False,
        reason="No exact digest match found.",
    )


def check_certificate_duplicate(
    *,
    sha256_digest: str,
    fields: ExtractedCertificateFields,
    existing_certifications: Sequence[CertificationRecord],
    existing_evidence: Sequence[EvidenceRecord],
    policy_version: str | None = None,
) -> CertificateDeduplicationResult:
    """Distinguish exact duplicates, semantic candidates, conflicts, and renewal candidates."""
    exact = check_exact_digest_duplicate(
        sha256_digest=sha256_digest,
        existing_certifications=existing_certifications,
        existing_evidence=existing_evidence,
        policy_version=policy_version,
    )
    if exact.is_duplicate:
        return exact

    norm_issuer = _norm(fields.issuer)
    norm_title = _norm(fields.title)
    norm_cred = fields.credential_id.strip().upper() if fields.credential_id else ""

    for cert in existing_certifications:
        if cert.superseded_by is not None:
            continue
        cert_issuer = _norm(cert.issuer)
        cert_title = _norm(cert.title)
        cert_cred = cert.credential_id.strip().upper() if cert.credential_id else ""

        # Same credential_id + issuer
        if norm_cred and cert_cred and norm_cred == cert_cred and norm_issuer == cert_issuer:
            if (
                fields.expiry_date is not None
                and cert.expiry_date is not None
                and fields.expiry_date > cert.expiry_date
            ):
                return CertificateDeduplicationResult(
                    is_duplicate=False,
                    duplicate_kind="renewal_candidate",
                    matched_certificate_id=cert.id,
                    requires_review=True,
                    reason="Matching credential ID with later expiry date; renewal candidate.",
                )
            if norm_title and norm_title != cert_title:
                return CertificateDeduplicationResult(
                    is_duplicate=False,
                    duplicate_kind="conflicting_credential",
                    matched_certificate_id=cert.id,
                    requires_review=True,
                    reason="Credential ID and issuer match but title differs; review conflict.",
                )
            return CertificateDeduplicationResult(
                is_duplicate=False,
                duplicate_kind="possible_semantic",
                matched_certificate_id=cert.id,
                requires_review=True,
                reason="Credential ID and issuer match an active record; candidate for review.",
            )

        # Same title + issuer + issue_date, but check differing credential IDs or renewal dates
        if (
            norm_title
            and norm_issuer
            and fields.issue_date is not None
            and norm_title == cert_title
            and norm_issuer == cert_issuer
            and fields.issue_date == cert.issue_date
        ):
            if norm_cred and cert_cred and norm_cred != cert_cred:
                return CertificateDeduplicationResult(
                    is_duplicate=False,
                    duplicate_kind="conflicting_credential",
                    matched_certificate_id=cert.id,
                    requires_review=True,
                    reason="Title, issuer, and issue_date match with differing credential ID.",
                )
            return CertificateDeduplicationResult(
                is_duplicate=False,
                duplicate_kind="possible_semantic",
                matched_certificate_id=cert.id,
                requires_review=True,
                reason="Normalized title, issuer, and issue_date match an active record.",
            )

        # Same title + issuer with later issue_date -> renewal candidate
        if (
            norm_title
            and norm_issuer
            and fields.issue_date is not None
            and norm_title == cert_title
            and norm_issuer == cert_issuer
            and fields.issue_date > cert.issue_date
        ):
            return CertificateDeduplicationResult(
                is_duplicate=False,
                duplicate_kind="renewal_candidate",
                matched_certificate_id=cert.id,
                requires_review=True,
                reason="Matching title and issuer with later issue_date; renewal candidate.",
            )

    return CertificateDeduplicationResult(
        is_duplicate=False,
        duplicate_kind="none",
        matched_certificate_id=None,
        requires_review=False,
        reason="No exact or semantic duplicate detected.",
    )

"""Deterministic expiry lifecycle assessment with inclusive expiration policy.

Inclusive expiration-date policy:
- When `evaluation_date >= expiry_date` (`days_remaining <= 0`), status is `EXPIRED`.
- When `1 <= days_remaining <= expiring_soon_days`, status is `EXPIRING_SOON`.
- When `days_remaining > expiring_soon_days`, status is `VALID`.
- Missing `expiry_date` without an explicit no-expiry declaration returns `EXPIRY_UNKNOWN`.
"""

from __future__ import annotations

from datetime import date

from careeros.certificates.models import (
    CertificateLifecycleAssessment,
    CertificateLifecycleStatus,
)


def assess_certificate_lifecycle(
    expiry_date: date | None,
    *,
    evaluation_date: date,
    expiring_soon_days: int = 30,
    explicit_no_expiry: bool = False,
    no_expiry_evidence: str | None = None,
    ambiguous_expiry: bool = False,
    conflicting_dates: bool = False,
) -> CertificateLifecycleAssessment:
    """Classify certification validity relative to an explicit evaluation_date."""
    if conflicting_dates or ambiguous_expiry:
        return CertificateLifecycleAssessment(
            status=CertificateLifecycleStatus.CONFLICTING_DATES,
            days_until_expiry=None,
            evaluation_date=evaluation_date,
            evidence_note="Expiry date is ambiguous, unparseable, or conflicts with issue date.",
        )

    if explicit_no_expiry and expiry_date is None:
        return CertificateLifecycleAssessment(
            status=CertificateLifecycleStatus.EXPLICIT_NO_EXPIRY,
            days_until_expiry=None,
            evaluation_date=evaluation_date,
            evidence_note=no_expiry_evidence or "Explicit no-expiry declaration retained.",
        )

    if expiry_date is None:
        return CertificateLifecycleAssessment(
            status=CertificateLifecycleStatus.EXPIRY_UNKNOWN,
            days_until_expiry=None,
            evaluation_date=evaluation_date,
            evidence_note="No expiry date present; cannot infer lifetime validity.",
        )

    days_remaining = (expiry_date - evaluation_date).days
    if days_remaining <= 0:
        status = CertificateLifecycleStatus.EXPIRED
    elif days_remaining <= expiring_soon_days:
        status = CertificateLifecycleStatus.EXPIRING_SOON
    else:
        status = CertificateLifecycleStatus.VALID

    return CertificateLifecycleAssessment(
        status=status,
        days_until_expiry=days_remaining,
        evaluation_date=evaluation_date,
    )

"""Deterministic expiry lifecycle assessment for certifications."""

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
) -> CertificateLifecycleAssessment:
    """Classify certification validity relative to an explicit evaluation_date."""
    if expiry_date is None:
        return CertificateLifecycleAssessment(
            status=CertificateLifecycleStatus.NO_EXPIRY,
            days_until_expiry=None,
            evaluation_date=evaluation_date,
        )

    days_remaining = (expiry_date - evaluation_date).days
    if days_remaining < 0:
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

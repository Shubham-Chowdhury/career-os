"""Five-tier field ownership policy registry for portfolio reconciliation (`MOD-06B`)."""

from __future__ import annotations

import hashlib
import json
from typing import Final

from careeros.knowledge.entities import Sha256Digest
from careeros.portfolio.models import OwnershipPolicy

DEFAULT_FIELD_OWNERSHIP: Final[dict[str, OwnershipPolicy]] = {
    # CAREEROS_MANAGED — safe fast-forward only when B == A
    "projects.title": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.category": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.summary": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.highlights": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.technologies": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.github_url": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.demo_url": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.featured": OwnershipPolicy.CAREEROS_MANAGED,
    "projects.public_evidence_refs": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.title": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.issuer": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.issue_date": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.verification_url": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.status": OwnershipPolicy.CAREEROS_MANAGED,
    "certifications.category": OwnershipPolicy.CAREEROS_MANAGED,
    "skills.name": OwnershipPolicy.CAREEROS_MANAGED,
    "skills.category": OwnershipPolicy.CAREEROS_MANAGED,
    "skills.proficiency_label": OwnershipPolicy.CAREEROS_MANAGED,
    "skills.project_ids": OwnershipPolicy.CAREEROS_MANAGED,
    "educations.institution": OwnershipPolicy.CAREEROS_MANAGED,
    "educations.program": OwnershipPolicy.CAREEROS_MANAGED,
    "educations.date_range": OwnershipPolicy.CAREEROS_MANAGED,
    "public_cv": OwnershipPolicy.CAREEROS_MANAGED,
    # OWNER_MANAGED — never overwritten by CareerOS
    "projects.image_ref": OwnershipPolicy.OWNER_MANAGED,
    "projects.display_order": OwnershipPolicy.OWNER_MANAGED,
    "certifications.display_order": OwnershipPolicy.OWNER_MANAGED,
    "achievements.summary": OwnershipPolicy.OWNER_MANAGED,
    "custom_sections": OwnershipPolicy.OWNER_MANAGED,
    # SHARED_REVIEW — always requires owner approval
    "achievements.title": OwnershipPolicy.SHARED_REVIEW,
    "achievements.issuer_or_context": OwnershipPolicy.SHARED_REVIEW,
    "achievements.year": OwnershipPolicy.SHARED_REVIEW,
    "hero.bio": OwnershipPolicy.SHARED_REVIEW,
    "about.narrative": OwnershipPolicy.SHARED_REVIEW,
    # IMMUTABLE — presentation/layout/build files never writable
    "presentation": OwnershipPolicy.IMMUTABLE,
    "styles": OwnershipPolicy.IMMUTABLE,
    "components": OwnershipPolicy.IMMUTABLE,
    "routing": OwnershipPolicy.IMMUTABLE,
    "build_config": OwnershipPolicy.IMMUTABLE,
    # PRIVATE_ONLY — never exported to portfolio repository
    "private_cv": OwnershipPolicy.PRIVATE_ONLY,
    "raw_certificates": OwnershipPolicy.PRIVATE_ONLY,
    "credentials": OwnershipPolicy.PRIVATE_ONLY,
    "private_evidence": OwnershipPolicy.PRIVATE_ONLY,
}


def resolve_ownership(
    field_key: str,
    overrides: dict[str, OwnershipPolicy] | None = None,
) -> OwnershipPolicy:
    """Resolve ownership policy for a field; unknown fields default to OWNER_MANAGED."""
    if overrides and field_key in overrides:
        # Never allow an override to weaken IMMUTABLE or PRIVATE_ONLY defaults
        default_policy = DEFAULT_FIELD_OWNERSHIP.get(field_key)
        if default_policy in (OwnershipPolicy.IMMUTABLE, OwnershipPolicy.PRIVATE_ONLY):
            return default_policy
        return overrides[field_key]
    return DEFAULT_FIELD_OWNERSHIP.get(field_key, OwnershipPolicy.OWNER_MANAGED)


def is_writable_policy(policy: OwnershipPolicy, *, owner_approved: bool = False) -> bool:
    """Return whether a field policy permits writing (IMMUTABLE/PRIVATE_ONLY never allowed)."""
    if policy in (OwnershipPolicy.IMMUTABLE, OwnershipPolicy.PRIVATE_ONLY):
        return False
    if policy == OwnershipPolicy.CAREEROS_MANAGED:
        return True
    if policy == OwnershipPolicy.SHARED_REVIEW:
        return owner_approved
    return False


def compute_ownership_policy_digest(
    overrides: dict[str, OwnershipPolicy] | None = None,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest of the active ownership policy map."""
    effective: dict[str, str] = {k: v.value for k, v in DEFAULT_FIELD_OWNERSHIP.items()}
    if overrides:
        for k, v in overrides.items():
            effective[k] = resolve_ownership(k, overrides).value
    encoded = json.dumps(effective, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"

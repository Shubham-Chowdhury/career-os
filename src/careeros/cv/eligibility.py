"""Privacy, destination approval, certificate lifecycle & contact disclosure (`MOD-06A`)."""

from __future__ import annotations

from datetime import date
from urllib.parse import urlparse

from careeros.cv.models import ContactDisclosurePolicy, ContactHeader, CVAudience
from careeros.knowledge.entities import (
    ApprovalRecord,
    CertificationRecord,
    EvidenceRecord,
    PersonalProfile,
    ProjectRecord,
    RepositoryRecord,
)
from careeros.knowledge.enums import (
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel

_DISALLOWED_EVIDENCE_STATES = frozenset(
    {VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN}
)
_CONFIRMED_CERT_STATES = frozenset(
    {VerificationState.ISSUER_VERIFIED, VerificationState.OWNER_CONFIRMED}
)
_UNAPPROVED_TIERS = frozenset(
    {
        PrivacyClassification.CONFIDENTIAL,
        PrivacyClassification.RESTRICTED,
        PrivacyClassification.UNKNOWN,
    }
)


def resolve_destination(audience: CVAudience) -> PublicationDestination:
    """Map CV audience strictly to its PublicationDestination."""
    if audience == CVAudience.PUBLIC:
        return PublicationDestination.PUBLIC_CV
    return PublicationDestination.PRIVATE_CV


def is_safe_https_url(raw_url: str | None) -> bool:
    """Validate that a hyperlink uses HTTPS with a non-empty host and no control chars."""
    if not raw_url or any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
        return False
    parsed = urlparse(raw_url)
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


def is_evidence_valid(ev: EvidenceRecord) -> bool:
    """Return True iff evidence is current, non-archived, non-superseded, and valid."""
    if ev.archived or not ev.is_current or ev.superseded_by is not None:
        return False
    return ev.verification_state not in _DISALLOWED_EVIDENCE_STATES


def index_approvals_by_target(
    approvals: list[ApprovalRecord],
) -> dict[tuple[str, PublicationDestination], ApprovalRecord]:
    """Index latest non-archived ApprovalRecord per (target_id, destination)."""
    indexed: dict[tuple[str, PublicationDestination], ApprovalRecord] = {}
    for appr in sorted(approvals, key=lambda a: (a.approved_at, a.id)):
        if appr.archived:
            continue
        indexed[(appr.target_id, appr.destination)] = appr
    return indexed


def verify_destination_approval(
    record: StrictBaseModel,
    target_id: str,
    destination: PublicationDestination,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
    *,
    allow_public_fallback_for_private_cv: bool = False,
) -> ApprovalRecord | None:
    """Return valid non-archived ApprovalRecord bound to destination and content digest."""
    appr = approvals_by_target.get((target_id, destination))
    if appr is None and allow_public_fallback_for_private_cv:
        appr = approvals_by_target.get((target_id, PublicationDestination.PUBLIC_CV))
    if appr is None or appr.archived or appr.decision != "approved":
        return None
    if appr.target_digest != record_content_digest(record):
        return None
    return appr


def is_record_eligible_for_audience(
    record: StrictBaseModel,
    *,
    record_id: str,
    privacy_tier: PrivacyClassification,
    archived: bool,
    audience: CVAudience,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
) -> tuple[bool, ApprovalRecord | None, str | None]:
    """Enforce strict PUBLIC_APPROVED vs PRIVATE tier & destination approval checks."""
    if archived:
        return False, None, f"archived:{record_id}"
    if privacy_tier in _UNAPPROVED_TIERS:
        return False, None, f"restricted_tier:{record_id}"

    dest = resolve_destination(audience)
    if audience == CVAudience.PUBLIC:
        if privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
            return False, None, f"non_public_tier:{record_id}"
        appr = verify_destination_approval(record, record_id, dest, approvals_by_target)
        if appr is None:
            return False, None, f"missing_or_stale_public_cv_approval:{record_id}"
        return True, appr, None

    appr = verify_destination_approval(
        record,
        record_id,
        dest,
        approvals_by_target,
        allow_public_fallback_for_private_cv=(
            privacy_tier == PrivacyClassification.PUBLIC_APPROVED
        ),
    )
    if appr is None:
        return False, None, f"missing_or_stale_private_cv_approval:{record_id}"
    return True, appr, None


def evaluate_project_eligibility(
    project: ProjectRecord,
    *,
    snapshot: KnowledgeSnapshot,
    audience: CVAudience,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
    repos_by_id: dict[str, RepositoryRecord],
    evidence_by_id: dict[str, EvidenceRecord],
) -> tuple[bool, ApprovalRecord | None, list[str], str | None]:
    """Recheck project eligibility against current snapshot, repo visibility & approval."""
    if project.excluded or project.status == "archived":
        return False, None, [], f"excluded_or_archived_project:{project.id}"

    ok, appr, reason = is_record_eligible_for_audience(
        project,
        record_id=project.id,
        privacy_tier=project.privacy_tier,
        archived=project.archived,
        audience=audience,
        approvals_by_target=approvals_by_target,
    )
    if not ok:
        return False, None, [], reason

    repo_urls: list[str] = []
    for rid in project.repo_ids:
        repo = repos_by_id.get(rid)
        if repo is None or repo.archived or repo.availability_status != "observed":
            return False, None, [], f"unavailable_repository:{project.id}"
        if audience == CVAudience.PUBLIC:
            if (
                repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                or repo.visibility != "public"
            ):
                return False, None, [], f"non_public_repository:{project.id}"
            if repo.url and is_safe_https_url(repo.url):
                repo_urls.append(repo.url)
        else:
            if repo.privacy_tier in _UNAPPROVED_TIERS:
                return False, None, [], f"restricted_repository:{project.id}"
            if repo.visibility == "public" and repo.url and is_safe_https_url(repo.url):
                repo_urls.append(repo.url)

    # Confirm at least one current non-revoked evidence record exists for claims/features
    has_valid_ev = any(
        (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
        for c in snapshot.claims
        if c.entity_id == project.id and not c.archived
        for eid in c.evidence_ids
    ) or any(
        (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
        for f in snapshot.project_features
        if f.project_id == project.id and not f.archived and f.verified
        for eid in f.evidence_ids
    )
    if not has_valid_ev:
        return False, None, [], f"no_current_evidence:{project.id}"

    return True, appr, repo_urls, None


def evaluate_certificate_status(
    cert: CertificationRecord,
    *,
    audience: CVAudience,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
    evidence_by_id: dict[str, EvidenceRecord],
    reference_date: date,
    allow_expired: bool,
) -> tuple[bool, ApprovalRecord | None, str | None, str | None]:
    """Evaluate certificate lifecycle: valid, expiring_soon, expired, revoked, quarantined."""
    if cert.superseded_by is not None:
        return False, None, None, f"superseded_certificate:{cert.id}"
    if cert.verification_state in {VerificationState.REVOKED, VerificationState.DISPUTED}:
        return False, None, None, f"revoked_or_disputed_certificate:{cert.id}"
    if cert.verification_state not in _CONFIRMED_CERT_STATES:
        return False, None, None, f"quarantined_unconfirmed_certificate:{cert.id}"
    if cert.confidence is not None and cert.confidence < 0.7:
        return False, None, None, f"quarantined_low_confidence_certificate:{cert.id}"

    ok, appr, reason = is_record_eligible_for_audience(
        cert,
        record_id=cert.id,
        privacy_tier=cert.privacy_tier,
        archived=cert.archived,
        audience=audience,
        approvals_by_target=approvals_by_target,
    )
    if not ok:
        return False, None, None, reason

    if cert.evidence_ids and not any(
        (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
        for eid in cert.evidence_ids
    ):
        return False, None, None, f"invalid_certificate_evidence:{cert.id}"

    if cert.expiry_date is not None:
        if cert.expiry_date < reference_date:
            if not allow_expired:
                return False, None, None, f"expired_certificate:{cert.id}"
            return True, appr, "expired", None
        if (cert.expiry_date - reference_date).days <= 60:
            return True, appr, "expiring_soon", None
    return True, appr, "valid", None


def extract_contact_header(
    profile: PersonalProfile,
    *,
    audience: CVAudience,
    contact_policy: ContactDisclosurePolicy,
) -> ContactHeader:
    """Build contact header using explicit field-level disclosure authorization."""
    if profile.archived or profile.privacy_tier in _UNAPPROVED_TIERS:
        return ContactHeader(full_name="Authorized Profile Unavailable")
    if (
        audience == CVAudience.PUBLIC
        and profile.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
    ):
        return ContactHeader(full_name="Authorized Profile Unavailable")

    full_name = profile.full_name if contact_policy.include_full_name else "Candidate"
    headline = profile.headline if contact_policy.include_headline else None

    if audience == CVAudience.PUBLIC:
        allowed_set = set(contact_policy.include_public_emails)
        emails = [e for e in profile.emails if e in allowed_set]
    else:
        emails = (
            [e for e in profile.emails if e in set(contact_policy.include_public_emails)]
            if contact_policy.include_public_emails
            else list(profile.emails)
        )

    phone = profile.phone if (contact_policy.include_phone and profile.phone) else None
    allowed_links = set(contact_policy.allowed_link_keys)
    links = {
        k: v
        for k, v in profile.links.items()
        if k in allowed_links and is_safe_https_url(v)
    }
    return ContactHeader(
        full_name=full_name,
        headline=headline,
        emails=emails,
        phone=phone,
        links=links,
    )

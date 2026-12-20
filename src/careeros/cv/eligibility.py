"""Privacy, destination approval, certificate lifecycle & contact disclosure (`MOD-06A`)."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from urllib.parse import urlparse

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.models import ContactDisclosurePolicy, ContactHeader, CVAudience
from careeros.knowledge.entities import (
    ApprovalRecord,
    CertificationRecord,
    EvidenceRecord,
    PersonalProfile,
    ProjectRecord,
    RepositoryRecord,
    VerifiedClaim,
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
_DISALLOWED_CLAIM_STATES = frozenset(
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
_ENCODED_CTRL_RE = re.compile(r"%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])")


def resolve_destination(audience: CVAudience) -> PublicationDestination:
    """Map CV audience strictly to its PublicationDestination."""
    if audience == CVAudience.PUBLIC:
        return PublicationDestination.PUBLIC_CV
    return PublicationDestination.PRIVATE_CV


def is_safe_https_url(raw_url: str | None) -> bool:
    """Validate HTTPS-only URL without credentials, local/private hosts, or control chars."""
    if not raw_url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        return False
    if _ENCODED_CTRL_RE.search(raw_url):
        return False
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname
    if not host:
        return False
    host_l = host.lower()
    if host_l in {"localhost", "localhost.localdomain"} or host_l.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host_l)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            return False
    except ValueError:
        if "." not in host_l:
            return False
    return True


def is_evidence_valid(ev: EvidenceRecord) -> bool:
    """Return True iff evidence is current, non-archived, non-superseded, and valid."""
    if ev.archived or not ev.is_current or ev.superseded_by is not None:
        return False
    return ev.verification_state not in _DISALLOWED_EVIDENCE_STATES


def is_evidence_eligible_for_audience(
    ev: EvidenceRecord,
    *,
    audience: CVAudience,
) -> bool:
    """Enforce evidence validity AND destination-appropriate privacy classification."""
    if not is_evidence_valid(ev):
        return False
    if ev.privacy_tier in _UNAPPROVED_TIERS:
        return False
    if audience == CVAudience.PUBLIC:
        return ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    return ev.privacy_tier in {PrivacyClassification.PUBLIC_APPROVED, PrivacyClassification.PRIVATE}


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
    """Return valid non-archived ApprovalRecord; explicit denial blocks fallback."""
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


def evaluate_claim_eligibility(
    claim: VerifiedClaim,
    *,
    audience: CVAudience,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
    evidence_by_id: dict[str, EvidenceRecord],
) -> tuple[bool, list[str], str | None]:
    """Verify claim privacy, destination approval, state, and evidence eligibility."""
    if claim.archived or claim.verification_state in _DISALLOWED_CLAIM_STATES:
        return False, [], f"invalid_claim_state:{claim.id}"
    ok, _, reason = is_record_eligible_for_audience(
        claim,
        record_id=claim.id,
        privacy_tier=claim.privacy_tier,
        archived=claim.archived,
        audience=audience,
        approvals_by_target=approvals_by_target,
    )
    if not ok:
        return False, [], reason

    eligible_ev: list[str] = []
    for eid in claim.evidence_ids:
        ev = evidence_by_id.get(eid)
        if ev is None or not is_evidence_eligible_for_audience(ev, audience=audience):
            return False, [], f"ineligible_claim_evidence:{claim.id}"
        eligible_ev.append(eid)

    if eligible_ev:
        return True, eligible_ev, None
    if claim.owner_confirmed and claim.verification_state == VerificationState.OWNER_CONFIRMED:
        return True, [], None
    return False, [], f"ungrounded_claim:{claim.id}"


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

    has_valid_ev = any(
        evaluate_claim_eligibility(
            c,
            audience=audience,
            approvals_by_target=approvals_by_target,
            evidence_by_id=evidence_by_id,
        )[0]
        for c in snapshot.claims
        if c.entity_id == project.id
    ) or any(
        is_record_eligible_for_audience(
            f,
            record_id=f.id,
            privacy_tier=f.privacy_tier,
            archived=f.archived,
            audience=audience,
            approvals_by_target=approvals_by_target,
        )[0]
        and all(
            (ev := evidence_by_id.get(eid)) is not None
            and is_evidence_eligible_for_audience(ev, audience=audience)
            for eid in f.evidence_ids
        )
        for f in snapshot.project_features
        if f.project_id == project.id and not f.archived and f.verified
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
    cert_policy: CertificateProcessingPolicy | None = None,
    allow_low_confidence_owner_confirmed: bool = True,
) -> tuple[bool, ApprovalRecord | None, str | None, str | None]:
    """Evaluate certificate lifecycle using canonical CertificateProcessingPolicy."""
    pol = cert_policy or CertificateProcessingPolicy()
    if cert.superseded_by is not None:
        return False, None, None, f"superseded_certificate:{cert.id}"
    if cert.verification_state in {VerificationState.REVOKED, VerificationState.DISPUTED}:
        return False, None, None, f"revoked_or_disputed_certificate:{cert.id}"
    if cert.verification_state not in _CONFIRMED_CERT_STATES:
        return False, None, None, f"quarantined_unconfirmed_certificate:{cert.id}"
    if cert.confidence is not None and cert.confidence < pol.min_confidence_threshold:
        is_owner_override = (
            allow_low_confidence_owner_confirmed
            and cert.verification_state == VerificationState.OWNER_CONFIRMED
        )
        if not is_owner_override:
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

    if cert.evidence_ids and not all(
        (ev := evidence_by_id.get(eid)) is not None
        and is_evidence_eligible_for_audience(ev, audience=audience)
        for eid in cert.evidence_ids
    ):
        return False, None, None, f"invalid_certificate_evidence:{cert.id}"

    assessment = assess_certificate_lifecycle(
        cert.expiry_date,
        evaluation_date=reference_date,
        expiring_soon_days=pol.expiring_soon_days,
        explicit_no_expiry=(cert.expiry_date is None),
    )
    if assessment.status == CertificateLifecycleStatus.EXPIRED:
        if not allow_expired:
            return False, None, None, f"expired_certificate:{cert.id}"
        return True, appr, "expired", None
    if assessment.status == CertificateLifecycleStatus.EXPIRING_SOON:
        return True, appr, "expiring_soon", None
    return True, appr, "valid", None


def extract_contact_header(
    profile: PersonalProfile,
    *,
    audience: CVAudience,
    contact_policy: ContactDisclosurePolicy,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
    owner_contact_policy: ContactDisclosurePolicy | None = None,
) -> ContactHeader:
    """Build contact header from trusted owner approval; request flags only narrow scope."""
    ok, _, _ = is_record_eligible_for_audience(
        profile,
        record_id=profile.id,
        privacy_tier=profile.privacy_tier,
        archived=profile.archived,
        audience=audience,
        approvals_by_target=approvals_by_target,
    )
    if not ok:
        return ContactHeader(full_name="Authorized Profile Unavailable")

    # Trusted owner policy bounds request-level flags (default-deny for PUBLIC if absent)
    trusted = owner_contact_policy or (
        ContactDisclosurePolicy(
            include_full_name=True,
            include_headline=True,
            include_public_emails=[],
            include_phone=False,
            allowed_link_keys=[],
        )
        if audience == CVAudience.PUBLIC
        else ContactDisclosurePolicy(
            include_full_name=True,
            include_headline=True,
            include_public_emails=list(profile.emails),
            include_phone=True,
            allowed_link_keys=list(profile.links.keys()),
        )
    )

    full_name = (
        profile.full_name
        if (trusted.include_full_name and contact_policy.include_full_name)
        else "Candidate"
    )
    headline = (
        profile.headline if (trusted.include_headline and contact_policy.include_headline) else None
    )

    trusted_emails = set(trusted.include_public_emails)
    req_emails = set(contact_policy.include_public_emails)
    if audience == CVAudience.PUBLIC:
        emails = [e for e in profile.emails if e in trusted_emails and e in req_emails]
    else:
        allowed_priv = trusted_emails if not req_emails else (trusted_emails & req_emails)
        emails = [e for e in profile.emails if e in allowed_priv]

    phone = (
        profile.phone
        if (trusted.include_phone and contact_policy.include_phone and profile.phone)
        else None
    )
    allowed_links = set(trusted.allowed_link_keys) & set(contact_policy.allowed_link_keys)
    links = {k: v for k, v in profile.links.items() if k in allowed_links and is_safe_https_url(v)}
    return ContactHeader(
        full_name=full_name,
        headline=headline,
        emails=emails,
        phone=phone,
        links=links,
    )

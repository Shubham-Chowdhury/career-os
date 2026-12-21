"""Final portfolio authorization, presentation scope, & inventory QA (`QA-005`–`QA-007`)."""

from __future__ import annotations

import hashlib
from datetime import date
from typing import Literal

from pydantic import Field, StrictBool, StrictStr

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.eligibility import (
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    verify_destination_approval,
)
from careeros.cv.models import CVAudience
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.enums import (
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import (
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    BaselineSnapshot,
    CandidatePatchPlan,
    PortfolioContent,
)
from careeros.portfolio.patching import validate_safe_relative_content_path
from careeros.portfolio.service import validate_portfolio_content
from careeros.qa.models import QAFinding, QAGateResult, QAGateStatus, QASeverity

_CERT_POLICY = CertificateProcessingPolicy()
_DISALLOWED_STATES = frozenset(
    {VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN}
)


class InventoryCompletenessProof(StrictBaseModel):
    """Structured proof of collection completeness (bare bool is insufficient)."""

    source_revision: StrictStr = Field(min_length=1, max_length=128)
    complete: StrictBool
    status: Literal["complete", "partial", "interrupted", "unverified"]
    collection_digest: Sha256Digest | None = None


def run_portfolio_qa_gate(
    snapshot: KnowledgeSnapshot,
    *,
    portfolio_content: PortfolioContent | None,
    evaluation_date: date,
    config: AdapterConfig | None = None,
    manifest: AdapterManifest | None = None,
    baseline: BaselineSnapshot | None = None,
    patch_plan: CandidatePatchPlan | None = None,
    public_cv_pdf_bytes: bytes | None = None,
) -> QAGateResult:
    """Validate final retained + proposed portfolio content, CV link, and presentation scope."""
    if portfolio_content is None:
        return QAGateResult(
            gate_id="qa_portfolio_authorization",
            status=QAGateStatus.PASS,
            severity=QASeverity.INFO,
            requirement_ids=["REQ-CON-006", "REQ-PRT-001"],
            details={"portfolio_present": "false"},
        )

    cfg = config or AdapterConfig()
    findings: list[QAFinding] = []
    approvals = index_approvals_by_target(snapshot.approvals)
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    repos_by_id = {r.id: r for r in snapshot.repositories}
    proj_by_id = {p.id: p for p in snapshot.projects}
    cert_by_id = {c.id: c for c in snapshot.certifications}
    sk_by_id = {s.id: s for s in snapshot.skills}
    ach_by_id = {a.id: a for a in snapshot.achievements}
    edu_by_id = {e.id: e for e in snapshot.educations}

    ok_val, val_errs = validate_portfolio_content(
        portfolio_content, allowed_cv_download_path=cfg.public_cv_path
    )
    if not ok_val:
        for err in sorted(set(val_errs)):
            findings.append(
                QAFinding(
                    code=f"portfolio_{err.split(':', 1)[0]}",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.content",
                    requirement_id="REQ-PRT-001",
                    detail="Portfolio content failed structural or safety validation.",
                )
            )

    # Retained + new entity fresh authorization
    for proj in portfolio_content.projects:
        sp = proj_by_id.get(proj.id)
        if sp is None or sp.archived or sp.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
            findings.append(
                QAFinding(
                    code="portfolio_project_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.projects.{proj.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Project is missing, archived, or non-public in current snapshot.",
                )
            )
            continue
        if (
            verify_destination_approval(
                sp, sp.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_project_approval_missing",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.projects.{proj.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Project lacks current PUBLIC_PORTFOLIO approval.",
                )
            )
        for rid in sp.repo_ids:
            repo = repos_by_id.get(rid)
            if (
                repo is None
                or repo.archived
                or repo.visibility != "public"
                or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                or repo.availability_status != "observed"
            ):
                findings.append(
                    QAFinding(
                        code="portfolio_project_repo_ineligible",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.projects.{proj.id}",
                        requirement_id="REQ-SEC-001",
                        detail="Linked repository is unavailable, archived, or non-public.",
                    )
                )
                break

    for cert in portfolio_content.certifications:
        sc = cert_by_id.get(cert.id)
        if sc is None or sc.archived or sc.superseded_by is not None:
            findings.append(
                QAFinding(
                    code="portfolio_cert_missing_or_superseded",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Certification is missing, archived, or superseded.",
                )
            )
            continue
        lc = assess_certificate_lifecycle(
            sc.expiry_date,
            evaluation_date=evaluation_date,
            expiring_soon_days=_CERT_POLICY.expiring_soon_days,
        )
        appr = verify_destination_approval(
            sc, sc.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        if (
            sc.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or sc.verification_state in _DISALLOWED_STATES
            or lc.status == CertificateLifecycleStatus.EXPIRED
            or appr is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_cert_unauthorized_or_expired",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Certification is expired, disputed, revoked, or unapproved.",
                )
            )
        if sc.evidence_ids:
            ev_ok = all(
                (ev := evidence_by_id.get(eid)) is not None
                and is_evidence_eligible_for_audience(ev, audience=CVAudience.PUBLIC)
                for eid in sc.evidence_ids
            )
            if not ev_ok:
                findings.append(
                    QAFinding(
                        code="portfolio_cert_evidence_invalid",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.certifications.{cert.id}",
                        requirement_id="REQ-SEC-001",
                        detail="Certification evidence is missing, stale, or ineligible.",
                    )
                )
        elif sc.verification_state != VerificationState.OWNER_CONFIRMED:
            findings.append(
                QAFinding(
                    code="portfolio_cert_evidence_missing",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Unconfirmed certification lacks backing evidence.",
                )
            )

    for sk in portfolio_content.skills:
        ss = sk_by_id.get(sk.id)
        if (
            ss is None
            or ss.archived
            or ss.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                ss, ss.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_skill_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.skills.{sk.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Skill lacks current PUBLIC_PORTFOLIO approval or is non-public.",
                )
            )

    for ach in portfolio_content.achievements:
        sa = ach_by_id.get(ach.id)
        if (
            sa is None
            or sa.archived
            or sa.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                sa, sa.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_achievement_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.achievements.{ach.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Achievement lacks current PUBLIC_PORTFOLIO approval.",
                )
            )

    for edu in portfolio_content.educations:
        se = edu_by_id.get(edu.id)
        if (
            se is None
            or se.archived
            or se.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                se, se.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_education_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.educations.{edu.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Education record lacks current PUBLIC_PORTFOLIO approval.",
                )
            )

    # Public CV actual-bytes provenance binding
    if portfolio_content.public_cv is not None:
        if public_cv_pdf_bytes is None or not public_cv_pdf_bytes:
            findings.append(
                QAFinding(
                    code="portfolio_public_cv_bytes_missing",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.public_cv",
                    requirement_id="REQ-CON-010",
                    detail="Actual public CV PDF bytes are required to verify portfolio link.",
                )
            )
        else:
            actual_sha = f"sha256:{hashlib.sha256(public_cv_pdf_bytes).hexdigest()}"
            if actual_sha != portfolio_content.public_cv.sha256:
                findings.append(
                    QAFinding(
                        code="portfolio_public_cv_sha256_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="portfolio.public_cv",
                        requirement_id="REQ-CON-010",
                        detail="Public CV metadata SHA-256 does not match actual PDF bytes.",
                    )
                )

    # Presentation integrity & patch scope (QA-006)
    if manifest is not None:
        if manifest.status != AdapterStatus.READY:
            findings.append(
                QAFinding(
                    code="portfolio_adapter_not_ready",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.manifest",
                    requirement_id="REQ-CON-006",
                    detail="Portfolio adapter manifest status is not READY.",
                )
            )
        if "presentation_file_unreadable_or_oversized" in manifest.issues:
            findings.append(
                QAFinding(
                    code="portfolio_presentation_unverified",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.presentation",
                    requirement_id="REQ-CON-006",
                    detail="Presentation file could not be read or verified within byte limits.",
                )
            )
        if baseline is not None and baseline.presentation_digests:
            for p_rel, old_dig in sorted(baseline.presentation_digests.items()):
                cur_dig = manifest.presentation_digests.get(p_rel)
                if cur_dig is None:
                    findings.append(
                        QAFinding(
                            code="portfolio_presentation_digest_missing",
                            severity=QASeverity.CRITICAL,
                            location=f"portfolio.presentation.{p_rel}",
                            requirement_id="REQ-CON-006",
                            detail="Required presentation file digest is missing from manifest.",
                        )
                    )
                elif cur_dig != old_dig:
                    findings.append(
                        QAFinding(
                            code="portfolio_presentation_changed",
                            severity=QASeverity.CRITICAL,
                            location=f"portfolio.presentation.{p_rel}",
                            requirement_id="REQ-CON-006",
                            detail="Protected presentation file digest differs from baseline.",
                        )
                    )

    if patch_plan is not None:
        if baseline is not None and patch_plan.baseline_digest != baseline.content_digest:
            findings.append(
                QAFinding(
                    code="portfolio_patch_stale_baseline",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.patch_plan",
                    requirement_id="REQ-CON-010",
                    detail="Patch plan baseline_digest does not match provided baseline.",
                )
            )
        if patch_plan.status not in ("ready", "no_op"):
            findings.append(
                QAFinding(
                    code="portfolio_patch_not_ready",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.patch_plan",
                    requirement_id="REQ-CON-010",
                    detail="CandidatePatchPlan status is not ready or no_op.",
                )
            )
        allowlist = {cfg.content_path}
        for op in patch_plan.operations:
            path_ok, _ = validate_safe_relative_content_path(
                op.relative_path, allowlisted_paths=allowlist
            )
            if not path_ok:
                findings.append(
                    QAFinding(
                        code="portfolio_patch_path_forbidden",
                        severity=QASeverity.CRITICAL,
                        location="portfolio.patch_plan.operations",
                        requirement_id="REQ-CON-006",
                        detail="Patch targets an unauthorized or presentation path.",
                    )
                )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_portfolio_authorization",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-CON-006", "REQ-PRT-001", "REQ-SEC-001"],
        candidate_digest=portfolio_content.compute_digest(),
        details={"portfolio_present": "true"},
    )


def run_inventory_completeness_gate(
    proof: InventoryCompletenessProof | None,
    *,
    expected_source_revision: str | None = None,
) -> QAGateResult:
    """Validate structured repository inventory completeness proof (QA-007)."""
    findings: list[QAFinding] = []
    if proof is None:
        findings.append(
            QAFinding(
                code="inventory_completeness_proof_missing",
                severity=QASeverity.CRITICAL,
                location="inventory",
                requirement_id="REQ-NFR-001",
                detail="Structured inventory completeness proof is required.",
            )
        )
    else:
        if proof.status != "complete" or not proof.complete:
            findings.append(
                QAFinding(
                    code=f"inventory_incomplete_{proof.status}",
                    severity=QASeverity.CRITICAL,
                    location="inventory.status",
                    requirement_id="REQ-NFR-001",
                    detail="Repository inventory collection did not complete cleanly.",
                )
            )
        if proof.collection_digest is None:
            findings.append(
                QAFinding(
                    code="inventory_collection_digest_missing",
                    severity=QASeverity.CRITICAL,
                    location="inventory.collection_digest",
                    requirement_id="REQ-NFR-001",
                    detail="Inventory proof lacks verifiable collection_digest.",
                )
            )
        if expected_source_revision and proof.source_revision != expected_source_revision:
            findings.append(
                QAFinding(
                    code="inventory_source_revision_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="inventory.source_revision",
                    requirement_id="REQ-NFR-001",
                    detail="Inventory proof source_revision does not match candidate revision.",
                )
            )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_inventory_completeness",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-NFR-001"],
    )

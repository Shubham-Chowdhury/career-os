"""Independent claim grounding & final CV semantic verification (`QA-002`, `QA-003`)."""

from __future__ import annotations

from careeros.cv.eligibility import (
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    verify_destination_approval,
)
from careeros.cv.models import (
    ContentBudgetPolicy,
    CVAudience,
    CVContentDocument,
    CVTemplateConfig,
)
from careeros.cv.render_models import CVRenderResult
from careeros.cv.validation import validate_cv_document
from careeros.knowledge.enums import (
    ContributionScope,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import QAFinding, QAGateResult, QAGateStatus, QASeverity

_DISALLOWED_STATES = frozenset(
    {VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN}
)


def run_claim_grounding_gate(
    snapshot: KnowledgeSnapshot,
    *,
    cv_document: CVContentDocument | None = None,
    portfolio_content: PortfolioContent | None = None,
    candidate_digest: str | None = None,
) -> QAGateResult:
    """Revalidate claims and evidence directly against the current authoritative snapshot."""
    findings: list[QAFinding] = []
    approvals = index_approvals_by_target(snapshot.approvals)
    claims_by_id = {c.id: c for c in snapshot.claims}
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    projects_by_id = {p.id: p for p in snapshot.projects}
    skills_by_id = {s.id: s for s in snapshot.skills}

    if cv_document is not None:
        dest = (
            PublicationDestination.PUBLIC_CV
            if cv_document.audience == CVAudience.PUBLIC
            else PublicationDestination.PRIVATE_CV
        )
        for sec in cv_document.sections:
            for ent in sec.entries:
                for bul in ent.bullets:
                    if not bul.claim_ids:
                        findings.append(
                            QAFinding(
                                code="ungrounded_cv_bullet",
                                severity=QASeverity.CRITICAL,
                                location=f"cv.{sec.section.value}.{ent.entry_id}.{bul.bullet_id}",
                                requirement_id="REQ-DEC-001",
                                detail="CV bullet lacks backing claim_id.",
                            )
                        )
                        continue
                    for cid in bul.claim_ids:
                        claim = claims_by_id.get(cid)
                        if claim is None or claim.archived:
                            findings.append(
                                QAFinding(
                                    code="missing_or_archived_claim",
                                    severity=QASeverity.CRITICAL,
                                    location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                    requirement_id="REQ-DEC-001",
                                    detail="Referenced claim is missing or archived.",
                                )
                            )
                            continue
                        if claim.verification_state in _DISALLOWED_STATES:
                            findings.append(
                                QAFinding(
                                    code="disallowed_claim_state",
                                    severity=QASeverity.CRITICAL,
                                    location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                    requirement_id="REQ-DEC-001",
                                    detail="Claim verification state is not eligible.",
                                )
                            )
                        if ent.source_entity_id and claim.entity_id != ent.source_entity_id:
                            findings.append(
                                QAFinding(
                                    code="wrong_claim_subject",
                                    severity=QASeverity.CRITICAL,
                                    location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                    requirement_id="REQ-DEC-001",
                                    detail="Claim entity_id does not match CV entry subject.",
                                )
                            )
                        if claim.evidence_ids:
                            for eid in claim.evidence_ids:
                                ev = evidence_by_id.get(eid)
                                if ev is None or not is_evidence_eligible_for_audience(
                                    ev, audience=cv_document.audience
                                ):
                                    findings.append(
                                        QAFinding(
                                            code="invalid_claim_evidence",
                                            severity=QASeverity.CRITICAL,
                                            location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                            requirement_id="REQ-SEC-001",
                                            detail="Claim evidence is stale or ineligible.",
                                        )
                                    )
                        elif not claim.owner_confirmed:
                            findings.append(
                                QAFinding(
                                    code="unconfirmed_claim_without_evidence",
                                    severity=QASeverity.CRITICAL,
                                    location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                    requirement_id="REQ-DEC-001",
                                    detail="Claim lacks both evidence and owner confirmation.",
                                )
                            )
                        if cv_document.audience == CVAudience.PUBLIC:
                            appr = verify_destination_approval(
                                claim,
                                claim.id,
                                dest,
                                approvals,
                                allow_public_fallback_for_private_cv=False,
                            )
                            if (
                                claim.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                                or appr is None
                            ):
                                findings.append(
                                    QAFinding(
                                        code="unauthorized_public_cv_claim",
                                        severity=QASeverity.CRITICAL,
                                        location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                        requirement_id="REQ-SEC-001",
                                        detail="Public CV claim lacks current PUBLIC_CV approval.",
                                    )
                                )

    if portfolio_content is not None:
        for proj in portfolio_content.projects:
            src_proj = projects_by_id.get(proj.id)
            if src_proj is None or src_proj.archived:
                findings.append(
                    QAFinding(
                        code="retained_project_missing_in_snapshot",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.projects.{proj.id}",
                        requirement_id="REQ-PRT-001",
                        detail="Retained portfolio project is missing or archived in snapshot.",
                    )
                )
                continue
            valid_claim_texts: set[str] = set()
            for claim in snapshot.claims:
                if claim.entity_id != proj.id or claim.archived:
                    continue
                if claim.verification_state in _DISALLOWED_STATES:
                    continue
                if claim.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
                    continue
                appr = verify_destination_approval(
                    claim,
                    claim.id,
                    PublicationDestination.PUBLIC_PORTFOLIO,
                    approvals,
                    allow_public_fallback_for_private_cv=False,
                )
                if appr is None:
                    continue
                if claim.evidence_ids:
                    ev_ok = all(
                        (ev := evidence_by_id.get(eid)) is not None
                        and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                        and ev.contribution_scope != ContributionScope.UNSPECIFIED
                        and is_evidence_eligible_for_audience(ev, audience=CVAudience.PUBLIC)
                        for eid in claim.evidence_ids
                    )
                    if not ev_ok:
                        continue
                elif not claim.owner_confirmed:
                    continue
                valid_claim_texts.add(claim.text)
            for hl in proj.highlights:
                if hl not in valid_claim_texts:
                    findings.append(
                        QAFinding(
                            code="unsupported_portfolio_highlight",
                            severity=QASeverity.CRITICAL,
                            location=f"portfolio.projects.{proj.id}",
                            requirement_id="REQ-PRT-001",
                            detail="Portfolio highlight does not match any current approved claim.",
                        )
                    )
        for sk in portfolio_content.skills:
            src_sk = skills_by_id.get(sk.id)
            if src_sk is None or src_sk.archived:
                findings.append(
                    QAFinding(
                        code="retained_skill_missing_in_snapshot",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.skills.{sk.id}",
                        requirement_id="REQ-PRT-001",
                        detail="Retained portfolio skill is missing or archived in snapshot.",
                    )
                )
                continue
            has_ev = bool(src_sk.evidence_ids) and any(
                (ev := evidence_by_id.get(eid)) is not None
                and is_evidence_eligible_for_audience(ev, audience=CVAudience.PUBLIC)
                for eid in src_sk.evidence_ids
            )
            if not has_ev:
                findings.append(
                    QAFinding(
                        code="unsupported_portfolio_skill",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.skills.{sk.id}",
                        requirement_id="REQ-PRT-001",
                        detail="Retained portfolio skill lacks valid current public evidence.",
                    )
                )

    findings.sort(key=lambda f: (f.location, f.code))
    codes = sorted({f.code for f in findings})
    return QAGateResult(
        gate_id="qa_claim_evidence_grounding",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=codes,
        findings=findings,
        requirement_ids=["REQ-DEC-001", "REQ-PRT-001", "REQ-SEC-001"],
        candidate_digest=candidate_digest,
    )


def run_final_cv_gate(
    snapshot: KnowledgeSnapshot,
    *,
    cv_document: CVContentDocument | None,
    template: CVTemplateConfig | None = None,
    budget: ContentBudgetPolicy | None = None,
    render_result: CVRenderResult | None = None,
) -> QAGateResult:
    """Validate final post-trimming CV semantic identity and authorization binding (QA-003)."""
    if cv_document is None:
        return QAGateResult(
            gate_id="qa_final_cv_integrity",
            status=QAGateStatus.PASS,
            severity=QASeverity.INFO,
            requirement_ids=["REQ-CON-001"],
            details={"cv_present": "false"},
        )

    findings: list[QAFinding] = []
    snap_digest = snapshot.compute_digest()
    if cv_document.snapshot_digest != snap_digest:
        findings.append(
            QAFinding(
                code="cv_stale_snapshot_digest",
                severity=QASeverity.CRITICAL,
                location="cv.snapshot_digest",
                requirement_id="REQ-SEC-001",
                detail="CV document snapshot_digest does not match current snapshot.",
            )
        )

    expected_dest = (
        PublicationDestination.PUBLIC_CV
        if cv_document.audience == CVAudience.PUBLIC
        else PublicationDestination.PRIVATE_CV
    )
    if cv_document.destination != expected_dest:
        findings.append(
            QAFinding(
                code="cv_destination_mismatch",
                severity=QASeverity.CRITICAL,
                location="cv.destination",
                requirement_id="REQ-SEC-001",
                detail="CV audience and destination do not match.",
            )
        )

    val_report = validate_cv_document(
        cv_document,
        expected_snapshot_digest=snap_digest,
        budget=budget or ContentBudgetPolicy(),
    )
    if not val_report.valid:
        for err in sorted(set(val_report.errors)):
            findings.append(
                QAFinding(
                    code=f"cv_validation_{err.split(':', 1)[0]}",
                    severity=QASeverity.CRITICAL,
                    location="cv.document",
                    requirement_id="REQ-SEC-001",
                    detail="CV document failed independent domain validation.",
                )
            )

    doc_sem_digest = cv_document.compute_semantic_digest()
    if render_result is not None:
        if render_result.audience != cv_document.audience:
            findings.append(
                QAFinding(
                    code="cv_render_audience_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.audience",
                    requirement_id="REQ-SEC-001",
                    detail="CVRenderResult audience does not match CV document.",
                )
            )
        if render_result.destination != cv_document.destination:
            findings.append(
                QAFinding(
                    code="cv_render_destination_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.destination",
                    requirement_id="REQ-SEC-001",
                    detail="CVRenderResult destination does not match CV document.",
                )
            )
        if template is not None and render_result.template_digest != template.template_digest():
            findings.append(
                QAFinding(
                    code="cv_template_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.template_digest",
                    requirement_id="REQ-CON-010",
                    detail="Rendered template digest does not match authorized template config.",
                )
            )
        if (
            render_result.final_semantic_digest is not None
            and render_result.final_semantic_digest != doc_sem_digest
        ):
            findings.append(
                QAFinding(
                    code="cv_final_semantic_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_semantic_digest",
                    requirement_id="REQ-CON-010",
                    detail="Post-trimming CVRenderResult semantic digest differs from CV document.",
                )
            )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_final_cv_integrity",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-CON-010", "REQ-SEC-001"],
        candidate_digest=doc_sem_digest,
        details={"cv_present": "true", "audience": cv_document.audience.value},
    )

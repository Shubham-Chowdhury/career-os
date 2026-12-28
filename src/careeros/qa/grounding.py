"""Independent claim grounding & final CV semantic verification (`QA-002`, `QA-003`)."""

from __future__ import annotations

from datetime import date

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.eligibility import (
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    is_safe_https_url,
    verify_destination_approval,
)
from careeros.cv.models import (
    ContentBudgetPolicy,
    CVAudience,
    CVContentDocument,
    CVEntry,
    CVSectionKind,
    CVTemplateConfig,
    RendererSafeCVDocument,
)
from careeros.cv.render_models import CVRenderResult
from careeros.cv.render_pdf import load_packaged_typst_template
from careeros.cv.render_validation import normalize_for_parity
from careeros.cv.validation import strip_to_renderer_safe, validate_cv_document
from careeros.errors import CVRenderingError
from careeros.knowledge.education_dates import (
    EducationDate,
    education_date_iso,
    education_portfolio_range,
)
from careeros.knowledge.entities import (
    ApprovalRecord,
    EvidenceRecord,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
)
from careeros.knowledge.enums import (
    ContributionScope,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    QACandidateIntent,
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QASeverity,
)

_CERT_POLICY = CertificateProcessingPolicy()
_DISALLOWED_STATES = frozenset(
    {VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN}
)
_CONFIRMED_CERT_STATES = frozenset(
    {VerificationState.ISSUER_VERIFIED, VerificationState.OWNER_CONFIRMED}
)
_ALLOWED_PROJECT_CATEGORIES = frozenset({"Featured", "Engineering"})


def _norm(val: str | None) -> str:
    return normalize_for_parity(val or "")


def _fmt_iso_range(start: EducationDate, end: EducationDate | None) -> str:
    return f"{education_date_iso(start)} - {education_date_iso(end) if end else 'Present'}"


def _allowed_project_repo_urls(
    proj: ProjectRecord,
    repos_by_id: dict[str, RepositoryRecord],
    *,
    public_only: bool,
) -> set[str]:
    urls: set[str] = set()
    for rid in proj.repo_ids:
        repo = repos_by_id.get(rid)
        if repo is None or repo.archived or repo.availability_status != "observed":
            continue
        if public_only and (
            repo.visibility != "public"
            or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
        ):
            continue
        if repo.url and is_safe_https_url(repo.url):
            urls.add(repo.url)
    return urls


def _is_skill_evidence_eligible(
    sk: SkillRecord,
    evidence_by_id: dict[str, EvidenceRecord],
    *,
    audience: CVAudience,
) -> bool:
    return bool(sk.evidence_ids) and any(
        (ev := evidence_by_id.get(eid)) is not None
        and is_evidence_eligible_for_audience(ev, audience=audience)
        for eid in sk.evidence_ids
    )


def _validate_cv_entry_fields(
    ent: CVEntry,
    section: CVSectionKind,
    snapshot: KnowledgeSnapshot,
    *,
    audience: CVAudience,
    approvals: dict[tuple[str, PublicationDestination], ApprovalRecord],
    projects_by_id: dict[str, ProjectRecord],
    repos_by_id: dict[str, RepositoryRecord],
    skills_by_id: dict[str, SkillRecord],
    evidence_by_id: dict[str, EvidenceRecord],
    evaluation_date: date | None = None,
) -> list[QAFinding]:
    findings: list[QAFinding] = []
    loc = f"cv.{section.value}.{ent.entry_id}"
    src_id = ent.source_entity_id or ""

    def _add(code: str, detail: str) -> None:
        findings.append(
            QAFinding(
                code=code,
                severity=QASeverity.CRITICAL,
                location=loc,
                requirement_id="REQ-DEC-001",
                detail=detail,
            )
        )

    if section in (CVSectionKind.PROJECTS, CVSectionKind.SKILLS):
        if ent.subtitle is not None or ent.date_range is not None:
            _add(
                "cv_entry_unexpected_field",
                "CV entry contains unsupported subtitle or date_range.",
            )
    if section != CVSectionKind.PROJECTS and ent.extra_urls:
        _add(
            "cv_entry_unexpected_field",
            "CV entry contains unsupported extra_urls for this section.",
        )
    if section != CVSectionKind.CERTIFICATIONS and ent.status_badge is not None:
        _add(
            "cv_entry_status_badge_invalid",
            "CV status_badge is permitted only on certifications.",
        )

    if section == CVSectionKind.PROJECTS:
        proj = projects_by_id.get(src_id)
        if proj is None or proj.archived or proj.excluded:
            _add("cv_entry_source_missing", "CV project entry lacks active snapshot source.")
            return findings
        if _norm(ent.title) != _norm(proj.title):
            _add("cv_entry_field_mismatch", "CV project title does not match snapshot.")
        if ent.description is not None and _norm(ent.description) != _norm(proj.summary):
            _add("cv_entry_field_mismatch", "CV project description does not match snapshot.")
        allowed_tags = {
            _norm(sk.name)
            for sid in proj.skill_ids
            if (sk := skills_by_id.get(sid)) is not None
            and not sk.archived
            and (
                audience != CVAudience.PUBLIC
                or sk.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            )
        }
        if any(_norm(t) not in allowed_tags for t in ent.tags):
            _add("cv_entry_tag_ungrounded", "CV project tag does not match authorized skill.")
        allowed_urls = _allowed_project_repo_urls(
            proj, repos_by_id, public_only=(audience == CVAudience.PUBLIC)
        )
        if proj.demo_url and is_safe_https_url(proj.demo_url):
            allowed_urls.add(proj.demo_url)
        for u in ([ent.url] if ent.url else []) + list(ent.extra_urls):
            if u not in allowed_urls:
                _add("cv_entry_url_ungrounded", "CV project URL is not authorized by snapshot.")
                break
        return findings

    if section == CVSectionKind.EDUCATION:
        edu = next((e for e in snapshot.educations if e.id == src_id), None)
        if edu is None or edu.archived:
            _add("cv_entry_source_missing", "CV education entry lacks active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(edu.degree)
            or _norm(ent.subtitle) != _norm(edu.institution)
            or ent.date_range != _fmt_iso_range(edu.start_date, edu.end_date)
        ):
            _add("cv_entry_field_mismatch", "CV education fields do not match snapshot.")
        allowed_cw = {_norm(c) for c in edu.coursework}
        if any(_norm(t) not in allowed_cw for t in ent.tags):
            _add("cv_entry_tag_ungrounded", "CV education tag does not match snapshot coursework.")
        return findings

    if section == CVSectionKind.SKILLS:
        cat = src_id.removeprefix("skill_cat_") if src_id.startswith("skill_cat_") else ""
        if not cat:
            _add("cv_entry_source_missing", "CV skill entry lacks category source identifier.")
            return findings
        allowed_sk = {
            _norm(sk.name)
            for sk in snapshot.skills
            if not sk.archived
            and sk.category == cat
            and _is_skill_evidence_eligible(sk, evidence_by_id, audience=audience)
            and (
                audience != CVAudience.PUBLIC
                or sk.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            )
        }
        if _norm(ent.title) != _norm(cat.title()):
            _add("cv_entry_field_mismatch", "CV skill heading does not match category.")
        if any(_norm(t) not in allowed_sk for t in ent.tags):
            _add("cv_entry_tag_ungrounded", "CV skill tag lacks eligible snapshot backing.")
        return findings

    if section == CVSectionKind.EXPERIENCE:
        exp = next((e for e in snapshot.experiences if e.id == src_id), None)
        if exp is None or exp.archived:
            _add("cv_entry_source_missing", "CV experience entry lacks active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(exp.role)
            or _norm(ent.subtitle) != _norm(exp.organization)
            or ent.date_range != _fmt_iso_range(exp.start_date, exp.end_date)
        ):
            _add("cv_entry_field_mismatch", "CV experience fields do not match snapshot.")
        allowed_exp_buls = {_norm(b) for b in exp.bullets}
        for bul in ent.bullets:
            if not bul.claim_ids and _norm(bul.text) not in allowed_exp_buls:
                _add("cv_bullet_text_ungrounded", "CV experience bullet differs from snapshot.")
        return findings

    if section == CVSectionKind.CERTIFICATIONS:
        cert = next((c for c in snapshot.certifications if c.id == src_id), None)
        if (
            cert is None
            or cert.archived
            or cert.superseded_by is not None
            or cert.verification_state not in _CONFIRMED_CERT_STATES
        ):
            _add("cv_entry_source_missing", "CV certification lacks valid active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(cert.title)
            or _norm(ent.subtitle) != _norm(cert.issuer)
            or ent.date_range != cert.issue_date.isoformat()
        ):
            _add("cv_entry_field_mismatch", "CV certification fields do not match snapshot.")
        if ent.url and (not is_safe_https_url(ent.url) or ent.url != cert.verification_url):
            _add("cv_entry_url_ungrounded", "CV certification URL does not match snapshot.")
        if ent.status_badge is not None and evaluation_date is not None:
            lc = assess_certificate_lifecycle(
                cert.expiry_date,
                evaluation_date=evaluation_date,
                expiring_soon_days=_CERT_POLICY.expiring_soon_days,
                explicit_no_expiry=(cert.expiry_date is None),
            )
            if lc.status == CertificateLifecycleStatus.EXPIRED:
                expected_badge = "expired"
            elif lc.status == CertificateLifecycleStatus.EXPIRING_SOON:
                expected_badge = "expiring_soon"
            else:
                expected_badge = "valid"
            if ent.status_badge != expected_badge:
                _add(
                    "cv_entry_status_badge_invalid",
                    "CV certification status_badge does not match lifecycle status.",
                )
        if audience == CVAudience.PUBLIC:
            appr = verify_destination_approval(
                cert,
                cert.id,
                PublicationDestination.PUBLIC_CV,
                approvals,
                allow_public_fallback_for_private_cv=False,
            )
            if cert.privacy_tier != PrivacyClassification.PUBLIC_APPROVED or appr is None:
                _add("unauthorized_public_cv_entry", "Public CV certification lacks approval.")
        return findings

    if section == CVSectionKind.ACHIEVEMENTS:
        ach = next((a for a in snapshot.achievements if a.id == src_id), None)
        if ach is None or ach.archived:
            _add("cv_entry_source_missing", "CV achievement lacks active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(ach.title)
            or _norm(ent.subtitle) != _norm(ach.issuer)
            or ent.date_range != ach.achieved_date.isoformat()
            or _norm(ent.description) != _norm(ach.description)
        ):
            _add("cv_entry_field_mismatch", "CV achievement fields do not match snapshot.")
        return findings

    if section == CVSectionKind.COMPETITIONS:
        comp = next((c for c in snapshot.competitions if c.id == src_id), None)
        if comp is None or comp.archived:
            _add("cv_entry_source_missing", "CV competition lacks active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(comp.event_name)
            or _norm(ent.subtitle) != _norm(comp.placement)
            or ent.date_range != comp.event_date.isoformat()
        ):
            _add("cv_entry_field_mismatch", "CV competition fields do not match snapshot.")
        return findings

    if section == CVSectionKind.PUBLICATIONS:
        pub = next((p for p in snapshot.publications if p.id == src_id), None)
        if pub is None or pub.archived:
            _add("cv_entry_source_missing", "CV publication lacks active snapshot source.")
            return findings
        if (
            _norm(ent.title) != _norm(pub.title)
            or _norm(ent.subtitle) != _norm(pub.venue)
            or ent.date_range != str(pub.year)
        ):
            _add("cv_entry_field_mismatch", "CV publication fields do not match snapshot.")
        if ent.url and (not is_safe_https_url(ent.url) or ent.url != pub.doi_or_url):
            _add("cv_entry_url_ungrounded", "CV publication URL does not match snapshot.")
        return findings

    return findings


def _validate_portfolio_grounding(
    snapshot: KnowledgeSnapshot,
    portfolio_content: PortfolioContent,
    *,
    approvals: dict[tuple[str, PublicationDestination], ApprovalRecord],
    evidence_by_id: dict[str, EvidenceRecord],
    projects_by_id: dict[str, ProjectRecord],
    repos_by_id: dict[str, RepositoryRecord],
    skills_by_id: dict[str, SkillRecord],
    evaluation_date: date | None = None,
    allowed_asset_refs: set[str] | None = None,
    authorized_custom_sections: dict[str, str] | None = None,
) -> list[QAFinding]:
    findings: list[QAFinding] = []

    def _add(code: str, location: str, detail: str) -> None:
        findings.append(
            QAFinding(
                code=code,
                severity=QASeverity.CRITICAL,
                location=location,
                requirement_id="REQ-PRT-001",
                detail=detail,
            )
        )

    def _pub_port_ok(
        rec: StrictBaseModel,
        rec_id: str,
        tier: PrivacyClassification,
        arch: bool,
    ) -> bool:
        if arch or tier != PrivacyClassification.PUBLIC_APPROVED:
            return False
        return (
            verify_destination_approval(
                rec,
                rec_id,
                PublicationDestination.PUBLIC_PORTFOLIO,
                approvals,
                allow_public_fallback_for_private_cv=False,
            )
            is not None
        )

    for proj in portfolio_content.projects:
        loc = f"portfolio.projects.{proj.id}"
        src_proj = projects_by_id.get(proj.id)
        if src_proj is None or src_proj.archived or src_proj.excluded:
            _add(
                "retained_project_missing_in_snapshot",
                loc,
                "Retained portfolio project is missing or archived in snapshot.",
            )
            continue
        if _norm(proj.title) != _norm(src_proj.title):
            _add(
                "portfolio_project_field_mismatch",
                loc,
                "Portfolio project title does not match snapshot.",
            )
        if proj.category not in _ALLOWED_PROJECT_CATEGORIES:
            _add(
                "portfolio_project_field_mismatch",
                loc,
                "Portfolio project category is not an authorized value.",
            )
        if proj.image_ref is not None and (
            allowed_asset_refs is None or proj.image_ref not in allowed_asset_refs
        ):
            _add(
                "unsupported_portfolio_asset_ref",
                loc,
                "Portfolio project image_ref is not in authorized asset allowlist.",
            )
        for ev_ref in proj.public_evidence_refs:
            ev_rec = evidence_by_id.get(ev_ref)
            if (
                ev_rec is None
                or ev_rec.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                or not is_evidence_eligible_for_audience(ev_rec, audience=CVAudience.PUBLIC)
            ):
                _add(
                    "unsupported_portfolio_evidence_ref",
                    loc,
                    "Portfolio public_evidence_ref lacks valid public snapshot evidence.",
                )
                break
        valid_claim_norms: set[str] = set()
        for claim in snapshot.claims:
            if claim.entity_id != proj.id or claim.archived:
                continue
            if claim.verification_state in _DISALLOWED_STATES:
                continue
            if not _pub_port_ok(claim, claim.id, claim.privacy_tier, claim.archived):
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
            valid_claim_norms.add(_norm(claim.text))

        summary_ok = (
            src_proj.summary is not None and _norm(proj.summary) == _norm(src_proj.summary)
        ) or (_norm(proj.summary) in valid_claim_norms)
        if not summary_ok:
            _add(
                "unsupported_portfolio_summary",
                loc,
                "Portfolio project summary does not match approved snapshot text.",
            )
        for hl in proj.highlights:
            if _norm(hl) not in valid_claim_norms:
                _add(
                    "unsupported_portfolio_highlight",
                    loc,
                    "Portfolio highlight does not match any current approved claim.",
                )
        allowed_techs = {
            _norm(linked_skill.name)
            for sid in src_proj.skill_ids
            if (linked_skill := skills_by_id.get(sid)) is not None
            and _pub_port_ok(
                linked_skill,
                linked_skill.id,
                linked_skill.privacy_tier,
                linked_skill.archived,
            )
            and _is_skill_evidence_eligible(
                linked_skill, evidence_by_id, audience=CVAudience.PUBLIC
            )
        }
        if any(_norm(t) not in allowed_techs for t in proj.technologies):
            _add(
                "unsupported_portfolio_technology",
                loc,
                "Portfolio project technology lacks approved skill backing.",
            )
        if proj.github_url is not None and proj.github_url not in _allowed_project_repo_urls(
            src_proj, repos_by_id, public_only=True
        ):
            _add(
                "unsupported_portfolio_url",
                loc,
                "Portfolio project GitHub URL is not authorized by snapshot.",
            )
        if proj.demo_url is not None and (
            not is_safe_https_url(proj.demo_url) or proj.demo_url != src_proj.demo_url
        ):
            _add(
                "unsupported_portfolio_url",
                loc,
                "Portfolio project demo URL does not match snapshot.",
            )

    for portfolio_skill in portfolio_content.skills:
        loc = f"portfolio.skills.{portfolio_skill.id}"
        source_skill = skills_by_id.get(portfolio_skill.id)
        if source_skill is None or source_skill.archived:
            _add(
                "retained_skill_missing_in_snapshot",
                loc,
                "Retained portfolio skill is missing or archived in snapshot.",
            )
            continue
        if _norm(portfolio_skill.name) != _norm(source_skill.name) or _norm(
            portfolio_skill.category
        ) != _norm(source_skill.category):
            _add(
                "portfolio_skill_field_mismatch",
                loc,
                "Portfolio skill fields do not match snapshot.",
            )
        if not _is_skill_evidence_eligible(
            source_skill, evidence_by_id, audience=CVAudience.PUBLIC
        ):
            _add(
                "unsupported_portfolio_skill",
                loc,
                "Retained portfolio skill lacks valid current public evidence.",
            )
        if portfolio_skill.proficiency_label != "unspecified" and source_skill.proficiency is None:
            _add(
                "unsupported_portfolio_proficiency",
                loc,
                "Portfolio skill proficiency_label lacks snapshot backing.",
            )
        for pid in portfolio_skill.project_ids:
            linked_proj = projects_by_id.get(pid)
            if (
                linked_proj is None
                or linked_proj.excluded
                or source_skill.id not in linked_proj.skill_ids
                or not _pub_port_ok(
                    linked_proj,
                    linked_proj.id,
                    linked_proj.privacy_tier,
                    linked_proj.archived,
                )
            ):
                _add(
                    "unsupported_portfolio_skill_project_link",
                    loc,
                    "Portfolio skill references an unapproved or unlinked project.",
                )
                break

    certs_by_id = {c.id: c for c in snapshot.certifications}
    for cert in portfolio_content.certifications:
        loc = f"portfolio.certifications.{cert.id}"
        src_cert = certs_by_id.get(cert.id)
        if (
            src_cert is None
            or src_cert.archived
            or src_cert.superseded_by is not None
            or src_cert.verification_state not in _CONFIRMED_CERT_STATES
        ):
            _add(
                "retained_certification_missing_in_snapshot",
                loc,
                "Portfolio certification lacks valid active snapshot source.",
            )
            continue
        if (
            _norm(cert.title) != _norm(src_cert.title)
            or _norm(cert.issuer) != _norm(src_cert.issuer)
            or cert.issue_date != src_cert.issue_date.isoformat()
            or cert.verification_url != src_cert.verification_url
        ):
            _add(
                "portfolio_certification_field_mismatch",
                loc,
                "Portfolio certification fields do not match snapshot.",
            )
        if not _pub_port_ok(src_cert, src_cert.id, src_cert.privacy_tier, src_cert.archived):
            _add(
                "unsupported_portfolio_certification",
                loc,
                "Portfolio certification lacks current PUBLIC_PORTFOLIO approval.",
            )
        if cert.category != "Certification":
            _add(
                "portfolio_certification_field_mismatch",
                loc,
                "Portfolio certification category is not an authorized value.",
            )
        if evaluation_date is not None:
            lc = assess_certificate_lifecycle(
                src_cert.expiry_date,
                evaluation_date=evaluation_date,
                expiring_soon_days=_CERT_POLICY.expiring_soon_days,
                explicit_no_expiry=(src_cert.expiry_date is None),
            )
            if lc.status == CertificateLifecycleStatus.EXPIRED:
                exp_status = "expired"
            elif lc.status == CertificateLifecycleStatus.EXPIRING_SOON:
                exp_status = "expiring_soon"
            else:
                exp_status = "active"
            if cert.status != exp_status:
                _add(
                    "portfolio_certification_status_mismatch",
                    loc,
                    "Portfolio certification status does not match lifecycle assessment.",
                )

    achs_by_id = {a.id: a for a in snapshot.achievements}
    for ach in portfolio_content.achievements:
        loc = f"portfolio.achievements.{ach.id}"
        src_ach = achs_by_id.get(ach.id)
        if src_ach is None or src_ach.archived:
            _add(
                "retained_achievement_missing_in_snapshot",
                loc,
                "Portfolio achievement is missing or archived in snapshot.",
            )
            continue
        if _norm(ach.title) != _norm(src_ach.title) or ach.year != src_ach.achieved_date.year:
            _add(
                "portfolio_achievement_field_mismatch",
                loc,
                "Portfolio achievement fields do not match snapshot.",
            )
        if (
            ach.issuer_or_context is not None
            and _norm(ach.issuer_or_context) != _norm(src_ach.issuer)
        ) or (ach.summary is not None and _norm(ach.summary) != _norm(src_ach.description)):
            _add(
                "portfolio_achievement_field_mismatch",
                loc,
                "Portfolio achievement optional fields do not match snapshot.",
            )
        if not _pub_port_ok(src_ach, src_ach.id, src_ach.privacy_tier, src_ach.archived):
            _add(
                "unsupported_portfolio_achievement",
                loc,
                "Portfolio achievement lacks current PUBLIC_PORTFOLIO approval.",
            )

    edus_by_id = {e.id: e for e in snapshot.educations}
    for edu in portfolio_content.educations:
        loc = f"portfolio.educations.{edu.id}"
        src_edu = edus_by_id.get(edu.id)
        if src_edu is None or src_edu.archived:
            _add(
                "retained_education_missing_in_snapshot",
                loc,
                "Portfolio education is missing or archived in snapshot.",
            )
            continue
        expected_range = education_portfolio_range(src_edu.start_date, src_edu.end_date)
        if (
            _norm(edu.institution) != _norm(src_edu.institution)
            or _norm(edu.program) != _norm(src_edu.degree)
            or _norm(edu.date_range) != _norm(expected_range)
        ):
            _add(
                "portfolio_education_field_mismatch",
                loc,
                "Portfolio education fields do not match snapshot.",
            )
        if not _pub_port_ok(src_edu, src_edu.id, src_edu.privacy_tier, src_edu.archived):
            _add(
                "unsupported_portfolio_education",
                loc,
                "Portfolio education lacks current PUBLIC_PORTFOLIO approval.",
            )

    for sec_key, sec_val in sorted(portfolio_content.custom_sections.items()):
        if authorized_custom_sections is None or authorized_custom_sections.get(sec_key) != sec_val:
            _add(
                "unauthorized_portfolio_custom_section",
                "portfolio.custom_sections",
                "Portfolio custom section lacks matching owner authorization.",
            )
            break

    return findings


def run_claim_grounding_gate(
    snapshot: KnowledgeSnapshot,
    *,
    cv_document: CVContentDocument | None = None,
    portfolio_content: PortfolioContent | None = None,
    candidate_digest: str | None = None,
    evaluation_date: date | None = None,
    allowed_asset_refs: set[str] | None = None,
    authorized_custom_sections: dict[str, str] | None = None,
) -> QAGateResult:
    """Revalidate claims, bullet text, CV fields, and portfolio facts against snapshot."""
    findings: list[QAFinding] = []
    approvals = index_approvals_by_target(snapshot.approvals)
    claims_by_id = {c.id: c for c in snapshot.claims}
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    projects_by_id = {p.id: p for p in snapshot.projects}
    repos_by_id = {r.id: r for r in snapshot.repositories}
    skills_by_id = {s.id: s for s in snapshot.skills}

    if cv_document is not None:
        dest = (
            PublicationDestination.PUBLIC_CV
            if cv_document.audience == CVAudience.PUBLIC
            else PublicationDestination.PRIVATE_CV
        )
        for sec in cv_document.sections:
            for ent in sec.entries:
                findings.extend(
                    _validate_cv_entry_fields(
                        ent,
                        sec.section,
                        snapshot,
                        audience=cv_document.audience,
                        approvals=approvals,
                        projects_by_id=projects_by_id,
                        repos_by_id=repos_by_id,
                        skills_by_id=skills_by_id,
                        evidence_by_id=evidence_by_id,
                        evaluation_date=evaluation_date,
                    )
                )
                for bul in ent.bullets:
                    if (
                        bul.source_entity_id
                        and ent.source_entity_id
                        and bul.source_entity_id != ent.source_entity_id
                    ):
                        findings.append(
                            QAFinding(
                                code="wrong_claim_subject",
                                severity=QASeverity.CRITICAL,
                                location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                requirement_id="REQ-DEC-001",
                                detail="Bullet source_entity_id does not match CV entry subject.",
                            )
                        )
                    if sec.section == CVSectionKind.EXPERIENCE and not bul.claim_ids:
                        continue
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
                    valid_claim_norms: set[str] = set()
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
                        valid_claim_norms.add(_norm(claim.text))
                    if valid_claim_norms and _norm(bul.text) not in valid_claim_norms:
                        findings.append(
                            QAFinding(
                                code="cv_bullet_text_ungrounded",
                                severity=QASeverity.CRITICAL,
                                location=f"cv.{ent.entry_id}.{bul.bullet_id}",
                                requirement_id="REQ-DEC-001",
                                detail="CV bullet text differs from authoritative claim text.",
                            )
                        )

    if portfolio_content is not None:
        findings.extend(
            _validate_portfolio_grounding(
                snapshot,
                portfolio_content,
                approvals=approvals,
                evidence_by_id=evidence_by_id,
                projects_by_id=projects_by_id,
                repos_by_id=repos_by_id,
                skills_by_id=skills_by_id,
                evaluation_date=evaluation_date,
                allowed_asset_refs=allowed_asset_refs,
                authorized_custom_sections=authorized_custom_sections,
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
    cv_view: RendererSafeCVDocument | None = None,
    template: CVTemplateConfig | None = None,
    budget: ContentBudgetPolicy | None = None,
    render_result: CVRenderResult | None = None,
    intent: QACandidateIntent = QACandidateIntent.CV_RELEASE,
    expected_template_resource_digest: str | None = None,
) -> QAGateResult:
    """Validate final post-trimming CV semantic identity, view, and template provenance."""
    if cv_document is None:
        if intent == QACandidateIntent.CV_RELEASE:
            return QAGateResult(
                gate_id="qa_final_cv_integrity",
                status=QAGateStatus.FAIL,
                severity=QASeverity.CRITICAL,
                finding_codes=["cv_document_missing_for_release"],
                findings=[
                    QAFinding(
                        code="cv_document_missing_for_release",
                        severity=QASeverity.CRITICAL,
                        location="cv.document",
                        requirement_id="REQ-CON-010",
                        detail="Authoritative final CVContentDocument is required for CV_RELEASE.",
                    )
                ],
                requirement_ids=["REQ-CON-010"],
                details={"cv_present": "false"},
            )
        return QAGateResult(
            gate_id="qa_final_cv_integrity",
            status=QAGateStatus.PASS,
            severity=QASeverity.INFO,
            requirement_ids=["REQ-CON-001"],
            details={"cv_present": "false"},
        )

    findings: list[QAFinding] = []
    # Revalidate full nested structure to catch unvalidated model_copy(update=...) mutations
    try:
        validated_doc = CVContentDocument.model_validate(
            cv_document.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return QAGateResult(
            gate_id="qa_final_cv_integrity",
            status=QAGateStatus.FAIL,
            severity=QASeverity.CRITICAL,
            finding_codes=["cv_document_schema_invalid"],
            findings=[
                QAFinding(
                    code="cv_document_schema_invalid",
                    severity=QASeverity.CRITICAL,
                    location="cv.document",
                    requirement_id="REQ-DAT-001",
                    detail="CVContentDocument failed full structural revalidation.",
                )
            ],
            requirement_ids=["REQ-DAT-001"],
        )

    snap_digest = snapshot.compute_digest()
    if validated_doc.snapshot_digest != snap_digest:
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
        if validated_doc.audience == CVAudience.PUBLIC
        else PublicationDestination.PRIVATE_CV
    )
    if validated_doc.destination != expected_dest:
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
        validated_doc,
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

    # Independently reconstruct renderer-safe projection and compare completely (QA-F09)
    reconstructed_view = strip_to_renderer_safe(validated_doc)
    reconstructed_proj_digest = reconstructed_view.compute_projection_digest()
    if cv_view is not None:
        try:
            view_payload = cv_view.model_dump(mode="python", warnings="error")
            validated_view = RendererSafeCVDocument.model_validate(view_payload)
        except (ValidationError, PydanticSerializationError):
            findings.append(
                QAFinding(
                    code="cv_view_schema_invalid",
                    severity=QASeverity.CRITICAL,
                    location="cv.view",
                    requirement_id="REQ-SEC-001",
                    detail="Renderer-safe CV view failed full structural revalidation.",
                )
            )
        else:
            if validated_view != reconstructed_view:
                findings.append(
                    QAFinding(
                        code="cv_view_projection_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="cv.view",
                        requirement_id="REQ-SEC-001",
                        detail="Supplied cv_view differs from reconstructed projection.",
                    )
                )

    doc_sem_digest = validated_doc.compute_semantic_digest()
    if render_result is not None:
        if render_result.audience != validated_doc.audience:
            findings.append(
                QAFinding(
                    code="cv_render_audience_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.audience",
                    requirement_id="REQ-SEC-001",
                    detail="CVRenderResult audience does not match CV document.",
                )
            )
        if render_result.destination != validated_doc.destination:
            findings.append(
                QAFinding(
                    code="cv_render_destination_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.destination",
                    requirement_id="REQ-SEC-001",
                    detail="CVRenderResult destination does not match CV document.",
                )
            )
        if template is not None:
            if (
                render_result.template_id != template.template_id
                or render_result.template_version != template.template_version
            ):
                findings.append(
                    QAFinding(
                        code="cv_template_identity_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="cv.render_result.template_id",
                        requirement_id="REQ-CON-010",
                        detail="Rendered template ID or version does not match config.",
                    )
                )
            # Separate config digest check from packaged Typst resource digest check (FIX-004)
            if render_result.template_config_digest is None:
                findings.append(
                    QAFinding(
                        code="cv_template_config_digest_missing",
                        severity=QASeverity.CRITICAL,
                        location="cv.render_result.template_config_digest",
                        requirement_id="REQ-CON-010",
                        detail="CVRenderResult is missing template_config_digest provenance.",
                    )
                )
            elif render_result.template_config_digest != template.template_digest():
                findings.append(
                    QAFinding(
                        code="cv_template_config_digest_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="cv.render_result.template_config_digest",
                        requirement_id="REQ-CON-010",
                        detail="Rendered template_config_digest differs from authorized config.",
                    )
                )
        # Always verify against authoritative packaged Typst resource digest (FIX-004)
        try:
            _, auth_res_digest = load_packaged_typst_template()
        except CVRenderingError:
            auth_res_digest = None
        if auth_res_digest is None or render_result.template_digest != auth_res_digest:
            findings.append(
                QAFinding(
                    code="cv_template_resource_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.template_digest",
                    requirement_id="REQ-CON-010",
                    detail="Rendered template resource digest does not match packaged template.",
                )
            )
        if (
            expected_template_resource_digest is not None
            and expected_template_resource_digest != auth_res_digest
        ):
            findings.append(
                QAFinding(
                    code="cv_template_resource_constraint_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.expected_template_resource_digest",
                    requirement_id="REQ-CON-010",
                    detail="Caller template resource digest does not match packaged template.",
                )
            )
        if render_result.final_semantic_digest is None:
            findings.append(
                QAFinding(
                    code="cv_missing_final_semantic_digest",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_semantic_digest",
                    requirement_id="REQ-CON-010",
                    detail="CVRenderResult is missing required final_semantic_digest.",
                )
            )
        elif render_result.final_semantic_digest != doc_sem_digest:
            findings.append(
                QAFinding(
                    code="cv_final_semantic_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_semantic_digest",
                    requirement_id="REQ-CON-010",
                    detail="Post-trimming CVRenderResult semantic digest differs from CV document.",
                )
            )
        if render_result.final_content_digest is None:
            findings.append(
                QAFinding(
                    code="cv_missing_final_content_digest",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_content_digest",
                    requirement_id="REQ-CON-010",
                    detail="CVRenderResult is missing required final_content_digest.",
                )
            )
        elif render_result.final_content_digest != reconstructed_view.content_digest:
            findings.append(
                QAFinding(
                    code="cv_final_content_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_content_digest",
                    requirement_id="REQ-CON-010",
                    detail="Rendered final_content_digest differs from reconstructed view.",
                )
            )
        if render_result.final_projection_digest is None:
            findings.append(
                QAFinding(
                    code="cv_missing_final_projection_digest",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_projection_digest",
                    requirement_id="REQ-CON-010",
                    detail="CVRenderResult is missing required final_projection_digest.",
                )
            )
        elif render_result.final_projection_digest != reconstructed_proj_digest:
            findings.append(
                QAFinding(
                    code="cv_final_projection_digest_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="cv.render_result.final_projection_digest",
                    requirement_id="REQ-CON-010",
                    detail="Rendered projection digest differs from reconstructed view.",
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
        details={"cv_present": "true", "audience": validated_doc.audience.value},
    )

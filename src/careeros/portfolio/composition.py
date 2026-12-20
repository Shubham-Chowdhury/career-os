"""Privacy-first public portfolio content composition (`MOD-06B`)."""

from __future__ import annotations

import re
from datetime import date

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.eligibility import index_approvals_by_target, is_evidence_valid, is_safe_https_url
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import (
    ContributionScope,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import (
    PortfolioAchievement,
    PortfolioCertification,
    PortfolioCompositionResult,
    PortfolioContent,
    PortfolioEducation,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.ranking.models import RankingResult

_LEAK_RE = re.compile(
    r"(AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}"
    r"|sk-[0-9A-Za-z]{20,}|certificates/raw/|C:\\\\|/home/runner/|/tmp/"
    r"|\bev_[a-zA-Z0-9_-]{3,}\b|\bappr_[a-zA-Z0-9_-]{3,}\b)"
)
_CERT_POLICY = CertificateProcessingPolicy()


def _is_public_portfolio_approved(
    record: StrictBaseModel,
    *,
    record_id: str,
    privacy_tier: PrivacyClassification,
    archived: bool,
    approvals_by_target: dict[str, list[ApprovalRecord]],
) -> tuple[bool, str | None]:
    if archived:
        return False, f"archived:{record_id}"
    if privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
        return False, f"non_public_tier:{record_id}"
    digest = record_content_digest(record)
    matching = [
        appr
        for appr in approvals_by_target.get(record_id, [])
        if appr.destination == PublicationDestination.PUBLIC_PORTFOLIO
        and appr.target_digest == digest
    ]
    if not matching:
        return False, f"missing_public_portfolio_approval:{record_id}"
    latest = max(matching, key=lambda a: (a.approved_at, a.id))
    if latest.decision != "approved":
        return False, f"explicitly_denied:{record_id}"
    return True, None


def _scan_public_text(text: str | None) -> bool:
    if not text:
        return True
    return _LEAK_RE.search(text) is None


def compose_public_portfolio_content(
    snapshot: KnowledgeSnapshot,
    *,
    evaluation_date: date,
    ranking_result: RankingResult | None = None,
    public_cv: PortfolioPublicCV | None = None,
) -> PortfolioCompositionResult:
    """Compose strictly public-approved PortfolioContent from canonical KnowledgeSnapshot."""
    snap_digest = snapshot.compute_digest()
    if ranking_result is not None:
        if ranking_result.snapshot_digest != snap_digest:
            return PortfolioCompositionResult(
                status="blocked",
                blockers=["stale_ranking_decision"],
            )
        if ranking_result.conflict_blocked:
            return PortfolioCompositionResult(
                status="blocked",
                blockers=["ranking_conflict_blocked"],
            )

    approvals = index_approvals_by_target(snapshot.approvals)
    repos_by_id = {r.id: r for r in snapshot.repositories}
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    skills_by_id = {s.id: s for s in snapshot.skills}
    excluded: list[str] = []

    featured_ids = set(ranking_result.selected_featured_ids) if ranking_result else set()
    ordered_proj_ids = (
        list(ranking_result.eligible_ranked_ids)
        if ranking_result
        else sorted(p.id for p in snapshot.projects)
    )
    proj_by_id = {p.id: p for p in snapshot.projects}

    projects: list[PortfolioProject] = []
    eligible_project_ids: set[str] = set()
    for order_idx, pid in enumerate(ordered_proj_ids):
        proj = proj_by_id.get(pid)
        if proj is None or proj.excluded:
            if proj is not None and proj.excluded:
                excluded.append(f"excluded_project:{pid}")
            continue
        ok, reason = _is_public_portfolio_approved(
            proj,
            record_id=proj.id,
            privacy_tier=proj.privacy_tier,
            archived=proj.archived,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded.append(reason)
            continue

        github_url: str | None = None
        repo_blocked = False
        for rid in proj.repo_ids:
            repo = repos_by_id.get(rid)
            if repo is None or repo.archived:
                repo_blocked = True
                excluded.append(f"missing_or_archived_repo:{proj.id}")
                break
            if (
                repo.visibility != "public"
                or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            ):
                repo_blocked = True
                excluded.append(f"non_public_repo:{proj.id}")
                break
            if github_url is None and repo.url and is_safe_https_url(repo.url):
                github_url = repo.url
        if repo_blocked:
            continue

        claims = [
            c
            for c in snapshot.claims
            if c.entity_id == proj.id
            and not c.archived
            and c.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            and all(
                (ev := evidence_by_id.get(eid)) is not None
                and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and ev.contribution_scope != ContributionScope.UNSPECIFIED
                and is_evidence_valid(ev)
                for eid in c.evidence_ids
            )
        ]
        summary = proj.summary or (claims[0].text if claims else "")
        if not summary or not _scan_public_text(summary) or not _scan_public_text(proj.title):
            excluded.append(f"unsafe_or_empty_project:{proj.id}")
            continue

        highlights = [c.text for c in claims if _scan_public_text(c.text)][:4]
        techs: list[str] = []
        for sid in proj.skill_ids:
            sk = skills_by_id.get(sid)
            if sk is None or sk.archived:
                continue
            sk_ok, _ = _is_public_portfolio_approved(
                sk,
                record_id=sk.id,
                privacy_tier=sk.privacy_tier,
                archived=sk.archived,
                approvals_by_target=approvals,
            )
            if sk_ok and _scan_public_text(sk.name) and sk.name not in techs:
                techs.append(sk.name)

        demo_url = None
        if proj.demo_url and is_safe_https_url(proj.demo_url):
            demo_url = proj.demo_url

        projects.append(
            PortfolioProject(
                id=proj.id,
                title=proj.title,
                category="Featured" if proj.id in featured_ids else "Engineering",
                summary=summary,
                highlights=highlights,
                technologies=techs,
                github_url=github_url,
                demo_url=demo_url,
                featured=proj.id in featured_ids or proj.pinned,
                display_order=order_idx,
            )
        )
        eligible_project_ids.add(proj.id)

    certifications: list[PortfolioCertification] = []
    for cert_idx, cert in enumerate(sorted(snapshot.certifications, key=lambda c: c.id)):
        ok, reason = _is_public_portfolio_approved(
            cert,
            record_id=cert.id,
            privacy_tier=cert.privacy_tier,
            archived=cert.archived,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded.append(reason)
            continue
        lc = assess_certificate_lifecycle(
            cert.expiry_date,
            evaluation_date=evaluation_date,
            expiring_soon_days=_CERT_POLICY.expiring_soon_days,
        )
        if cert.verification_state not in (
            VerificationState.ISSUER_VERIFIED,
            VerificationState.OWNER_CONFIRMED,
        ):
            excluded.append(f"unverified_cert:{cert.id}")
            continue
        if lc.status == CertificateLifecycleStatus.EXPIRED:
            excluded.append(f"expired_cert:{cert.id}")
            continue
        v_url = (
            cert.verification_url
            if cert.verification_url and is_safe_https_url(cert.verification_url)
            else None
        )
        cert_status: str = (
            "expiring_soon" if lc.status == CertificateLifecycleStatus.EXPIRING_SOON else "active"
        )
        if not _scan_public_text(cert.title) or not _scan_public_text(cert.issuer):
            excluded.append(f"unsafe_cert_text:{cert.id}")
            continue
        certifications.append(
            PortfolioCertification(
                id=cert.id,
                title=cert.title,
                issuer=cert.issuer,
                issue_date=cert.issue_date.isoformat() if cert.issue_date else None,
                verification_url=v_url,
                status="expiring_soon" if cert_status == "expiring_soon" else "active",
                display_order=cert_idx,
            )
        )

    skills: list[PortfolioSkill] = []
    for sk in sorted(snapshot.skills, key=lambda s: s.id):
        ok, reason = _is_public_portfolio_approved(
            sk,
            record_id=sk.id,
            privacy_tier=sk.privacy_tier,
            archived=sk.archived,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded.append(reason)
            continue
        has_valid_ev = any(
            (ev := evidence_by_id.get(eid)) is not None
            and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            and is_evidence_valid(ev)
            for eid in sk.evidence_ids
        )
        if not has_valid_ev or not _scan_public_text(sk.name):
            excluded.append(f"ungrounded_or_unsafe_skill:{sk.id}")
            continue
        linked_projs = [pid for pid in eligible_project_ids if sk.id in proj_by_id[pid].skill_ids]
        skills.append(
            PortfolioSkill(
                id=sk.id,
                name=sk.name,
                category=sk.category,
                project_ids=sorted(linked_projs),
            )
        )

    achievements: list[PortfolioAchievement] = []
    for ach in sorted(snapshot.achievements, key=lambda a: a.id):
        ok, reason = _is_public_portfolio_approved(
            ach,
            record_id=ach.id,
            privacy_tier=ach.privacy_tier,
            archived=ach.archived,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded.append(reason)
            continue
        if not _scan_public_text(ach.title):
            excluded.append(f"unsafe_achievement:{ach.id}")
            continue
        achievements.append(
            PortfolioAchievement(
                id=ach.id,
                title=ach.title,
                year=ach.achieved_date.year,
            )
        )

    educations: list[PortfolioEducation] = []
    for edu in sorted(snapshot.educations, key=lambda e: e.id):
        ok, reason = _is_public_portfolio_approved(
            edu,
            record_id=edu.id,
            privacy_tier=edu.privacy_tier,
            archived=edu.archived,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded.append(reason)
            continue
        if not _scan_public_text(edu.institution) or not _scan_public_text(edu.degree):
            excluded.append(f"unsafe_education:{edu.id}")
            continue
        date_range = None
        if edu.start_date and edu.end_date:
            date_range = f"{edu.start_date.year}–{edu.end_date.year}"
        elif edu.start_date:
            date_range = f"{edu.start_date.year}–Present"
        educations.append(
            PortfolioEducation(
                id=edu.id,
                institution=edu.institution,
                program=edu.degree,
                date_range=date_range,
            )
        )

    content = PortfolioContent(
        projects=projects,
        certifications=certifications,
        skills=skills,
        achievements=achievements,
        educations=educations,
        public_cv=public_cv,
    )
    return PortfolioCompositionResult(
        status="ready",
        content=content,
        content_digest=content.compute_digest(),
        excluded_reasons=sorted(set(excluded)),
    )

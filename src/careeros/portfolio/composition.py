"""Privacy-first public portfolio content composition (`MOD-06B`)."""

from __future__ import annotations

import hashlib
import re
from datetime import date

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.eligibility import (
    index_approvals_by_target,
    is_evidence_valid,
    is_safe_https_url,
    verify_destination_approval,
)
from careeros.cv.models import CVAudience
from careeros.cv.render_models import CVRenderResult, RenderFormat
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import (
    ContributionScope,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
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
_DISALLOWED_STATES = frozenset(
    {VerificationState.UNKNOWN, VerificationState.DISPUTED, VerificationState.REVOKED}
)


def _is_public_portfolio_approved(
    record: StrictBaseModel,
    *,
    record_id: str,
    privacy_tier: PrivacyClassification,
    archived: bool,
    approvals_by_target: dict[tuple[str, PublicationDestination], ApprovalRecord],
) -> tuple[bool, str | None]:
    if archived:
        return False, f"archived:{record_id}"
    if privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
        return False, f"non_public_tier:{record_id}"
    # Reuse canonical latest-approval & explicit-denial semantics (no PUBLIC_CV/PRIVATE_CV fallback)
    appr = verify_destination_approval(
        record,
        record_id,
        PublicationDestination.PUBLIC_PORTFOLIO,
        approvals_by_target,
        allow_public_fallback_for_private_cv=False,
    )
    if appr is None:
        return False, f"missing_or_denied_public_portfolio_approval:{record_id}"
    return True, None


def _scan_public_text(text: str | None) -> bool:
    if not text:
        return True
    return _LEAK_RE.search(text) is None


def _is_safe_cv_download_path(dp: str, allowed_download_path: str | None) -> bool:
    if not dp or ":" in dp or dp.startswith("/") or "\\" in dp or ".." in dp:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in dp):
        return False
    low = dp.lower()
    if "%2e" in low or "%2f" in low or "%5c" in low or not low.endswith(".pdf"):
        return False
    if allowed_download_path is not None and dp != allowed_download_path:
        return False
    return True


def _verify_public_cv_authorization(
    public_cv: PortfolioPublicCV | None,
    *,
    cv_render_result: CVRenderResult | None,
    public_cv_bytes: bytes | None,
    allowed_download_path: str | None = None,
) -> tuple[PortfolioPublicCV | None, list[str]]:
    """Reject unverified or unvalidated caller-supplied public CV metadata (F-064 / FIX-003)."""
    if public_cv is None:
        return None, []
    if not _is_safe_cv_download_path(public_cv.download_path, allowed_download_path):
        return None, ["public_cv_invalid_download_path"]
    if cv_render_result is None:
        return None, ["public_cv_missing_render_authorization"]
    if (
        cv_render_result.status != "rendered"
        or cv_render_result.audience != CVAudience.PUBLIC
        or cv_render_result.destination != PublicationDestination.PUBLIC_CV
        or bool(cv_render_result.blockers)
    ):
        return None, ["public_cv_unauthorized_render_result"]
    pdf_art = next((a for a in cv_render_result.artifacts if a.format == RenderFormat.PDF), None)
    if pdf_art is None:
        return None, ["public_cv_missing_pdf_artifact"]
    if not pdf_art.page_count_verified or pdf_art.page_count is None:
        return None, ["public_cv_page_count_unverified"]
    pdf_val = next(
        (v for v in cv_render_result.validation_reports if v.format == RenderFormat.PDF),
        None,
    )
    if pdf_val is None or not pdf_val.valid:
        return None, ["public_cv_missing_or_invalid_validation_report"]
    if public_cv.sha256 != pdf_art.sha256:
        return None, ["public_cv_digest_mismatch"]
    if public_cv_bytes is not None:
        actual_sha = f"sha256:{hashlib.sha256(public_cv_bytes).hexdigest()}"
        if actual_sha != public_cv.sha256:
            return None, ["public_cv_bytes_digest_mismatch"]
    return public_cv, []


def compose_public_portfolio_content(
    snapshot: KnowledgeSnapshot,
    *,
    evaluation_date: date,
    ranking_result: RankingResult | None = None,
    public_cv: PortfolioPublicCV | None = None,
    cv_render_result: CVRenderResult | None = None,
    public_cv_bytes: bytes | None = None,
    allowed_download_path: str | None = None,
) -> PortfolioCompositionResult:
    """Compose strictly public-approved PortfolioContent from canonical KnowledgeSnapshot."""
    snap_digest = snapshot.compute_digest()
    if ranking_result is not None:
        if ranking_result.snapshot_digest != snap_digest:
            return PortfolioCompositionResult(status="blocked", blockers=["stale_ranking_decision"])
        if ranking_result.destination != PublicationDestination.PUBLIC_PORTFOLIO:
            return PortfolioCompositionResult(
                status="blocked", blockers=["invalid_ranking_destination"]
            )
        if ranking_result.conflict_blocked:
            return PortfolioCompositionResult(
                status="blocked", blockers=["ranking_conflict_blocked"]
            )
        if ranking_result.incomplete:
            return PortfolioCompositionResult(status="blocked", blockers=["ranking_incomplete"])
        if not set(ranking_result.selected_featured_ids).issubset(
            set(ranking_result.eligible_ranked_ids)
        ):
            return PortfolioCompositionResult(
                status="blocked", blockers=["ranking_selected_not_in_eligible"]
            )

    verified_cv, cv_blockers = _verify_public_cv_authorization(
        public_cv,
        cv_render_result=cv_render_result,
        public_cv_bytes=public_cv_bytes,
        allowed_download_path=allowed_download_path,
    )
    if cv_blockers:
        return PortfolioCompositionResult(status="blocked", blockers=cv_blockers)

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
        if proj is None:
            continue
        if proj.excluded:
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
            if repo is None or repo.archived or repo.availability_status != "observed":
                repo_blocked = True
                excluded.append(f"unavailable_repo:{proj.id}")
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

        claims = []
        for c in snapshot.claims:
            if c.entity_id != proj.id or c.archived:
                continue
            if c.verification_state in _DISALLOWED_STATES:
                continue
            c_ok, _ = _is_public_portfolio_approved(
                c,
                record_id=c.id,
                privacy_tier=c.privacy_tier,
                archived=c.archived,
                approvals_by_target=approvals,
            )
            if not c_ok:
                continue
            if c.evidence_ids:
                ev_ok = all(
                    (ev := evidence_by_id.get(eid)) is not None
                    and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                    and ev.contribution_scope != ContributionScope.UNSPECIFIED
                    and is_evidence_valid(ev)
                    for eid in c.evidence_ids
                )
                if not ev_ok:
                    continue
            elif not c.owner_confirmed:
                continue
            claims.append(c)

        summary = proj.summary or (claims[0].text if claims else "")
        if not claims and not proj.summary:
            excluded.append(f"no_current_evidence:{proj.id}")
            continue
        if not summary or not _scan_public_text(summary) or not _scan_public_text(proj.title):
            excluded.append(f"unsafe_or_empty_project:{proj.id}")
            continue
        if not claims:
            excluded.append(f"missing_verified_claim_evidence:{proj.id}")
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
            has_sk_ev = bool(sk.evidence_ids) and any(
                (ev := evidence_by_id.get(eid)) is not None
                and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and is_evidence_valid(ev)
                for eid in sk.evidence_ids
            )
            if sk_ok and has_sk_ev and _scan_public_text(sk.name) and sk.name not in techs:
                techs.append(sk.name)

        demo_url = proj.demo_url if proj.demo_url and is_safe_https_url(proj.demo_url) else None
        # Never re-enable pinned project as featured when ranking did not select it
        is_featured = (proj.id in featured_ids) if ranking_result is not None else proj.pinned
        projects.append(
            PortfolioProject(
                id=proj.id,
                title=proj.title,
                category="Featured" if is_featured else "Engineering",
                summary=summary,
                highlights=highlights,
                technologies=techs,
                github_url=github_url,
                demo_url=demo_url,
                featured=is_featured,
                display_order=order_idx,
            )
        )
        eligible_project_ids.add(proj.id)

    certifications: list[PortfolioCertification] = []
    for cert_idx, cert in enumerate(sorted(snapshot.certifications, key=lambda c: c.id)):
        if cert.superseded_by is not None:
            excluded.append(f"superseded_cert:{cert.id}")
            continue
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
        if cert.verification_state not in (
            VerificationState.ISSUER_VERIFIED,
            VerificationState.OWNER_CONFIRMED,
        ):
            excluded.append(f"unverified_cert:{cert.id}")
            continue
        if (
            cert.confidence is not None
            and cert.confidence < _CERT_POLICY.min_confidence_threshold
            and cert.verification_state != VerificationState.OWNER_CONFIRMED
        ):
            excluded.append(f"low_confidence_cert:{cert.id}")
            continue
        if cert.evidence_ids:
            cert_ev_ok = all(
                (ev := evidence_by_id.get(eid)) is not None
                and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and is_evidence_valid(ev)
                for eid in cert.evidence_ids
            )
            if not cert_ev_ok:
                excluded.append(f"invalid_cert_evidence:{cert.id}")
                continue
        elif cert.verification_state != VerificationState.OWNER_CONFIRMED:
            excluded.append(f"missing_cert_evidence:{cert.id}")
            continue
        lc = assess_certificate_lifecycle(
            cert.expiry_date,
            evaluation_date=evaluation_date,
            expiring_soon_days=_CERT_POLICY.expiring_soon_days,
        )
        if lc.status == CertificateLifecycleStatus.EXPIRED:
            excluded.append(f"expired_cert:{cert.id}")
            continue
        v_url = (
            cert.verification_url
            if cert.verification_url and is_safe_https_url(cert.verification_url)
            else None
        )
        cert_status = (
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
        has_valid_ev = bool(sk.evidence_ids) and any(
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
            PortfolioAchievement(id=ach.id, title=ach.title, year=ach.achieved_date.year)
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
        date_range = (
            f"{edu.start_date.year}–{edu.end_date.year}"
            if edu.end_date
            else f"{edu.start_date.year}–Present"
        )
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
        public_cv=verified_cv,
    )
    return PortfolioCompositionResult(
        status="ready",
        content=content,
        content_digest=content.compute_digest(),
        excluded_reasons=sorted(set(excluded)),
    )

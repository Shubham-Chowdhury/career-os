"""High-level portfolio validation, reconciliation, and planning service (`MOD-06B`)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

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
from careeros.cv.render_models import CVRenderResult
from careeros.knowledge.enums import (
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.portfolio.composition import (
    _LEAK_RE,
    _is_safe_cv_download_path,
    compose_public_portfolio_content,
)
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    AdapterConfig,
    AdapterStatus,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    OwnershipPolicy,
    PortfolioContent,
    PortfolioPublicCV,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import plan_content_patch
from careeros.ranking.models import RankingResult

_CERT_POLICY = CertificateProcessingPolicy()


def _is_safe_local_image_ref(raw_ref: str | None) -> bool:
    if not raw_ref:
        return True
    if raw_ref.startswith("https://"):
        return is_safe_https_url(raw_ref)
    if ".." in raw_ref or "\\" in raw_ref or "\x00" in raw_ref:
        return False
    return raw_ref.startswith("/images/") or raw_ref.startswith("/assets/")


def validate_portfolio_content(
    content: PortfolioContent,
    *,
    allowed_cv_download_path: str | None = None,
) -> tuple[bool, list[str]]:
    """Validate public URLs, image refs, cross-references, and secret/internal-ID leaks."""
    errors: list[str] = []
    raw_json = content.canonical_json()
    if _LEAK_RE.search(raw_json):
        errors.append("secret_or_internal_id_leak")

    proj_ids = {p.id for p in content.projects}
    for proj in content.projects:
        for url_field, url_val in (
            ("github_url", proj.github_url),
            ("demo_url", proj.demo_url),
        ):
            if url_val is not None and not is_safe_https_url(url_val):
                errors.append(f"unsafe_project_{url_field}:{proj.id}")
        if not _is_safe_local_image_ref(proj.image_ref):
            errors.append(f"unsafe_project_image_ref:{proj.id}")

    for cert in content.certifications:
        if cert.verification_url is not None and not is_safe_https_url(cert.verification_url):
            errors.append(f"unsafe_cert_url:{cert.id}")

    for sk in content.skills:
        for pid in sk.project_ids:
            if pid not in proj_ids:
                errors.append(f"dangling_skill_project_ref:{sk.id}")

    if content.public_cv is not None:
        if not _is_safe_cv_download_path(content.public_cv.download_path, allowed_cv_download_path):
            errors.append("unsafe_public_cv_path")

    return not errors, sorted(set(errors))


def _derive_entity_authorization_state(
    snapshot: KnowledgeSnapshot,
    *,
    baseline: BaselineSnapshot,
    current_b: PortfolioContent,
    evaluation_date: date | None = None,
) -> tuple[set[str], list[str]]:
    """Classify revoked entities vs unverified availability (FIX-006)."""
    revoked: set[str] = set()
    unverified_blockers: list[str] = []
    approvals = index_approvals_by_target(snapshot.approvals)
    repos_by_id = {r.id: r for r in snapshot.repositories}
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    candidate_ids: set[str] = set()
    for items in (
        baseline.content.projects,
        baseline.content.certifications,
        baseline.content.skills,
        baseline.content.achievements,
        baseline.content.educations,
        current_b.projects,
        current_b.certifications,
        current_b.skills,
        current_b.achievements,
        current_b.educations,
    ):
        for item in items:
            candidate_ids.add(item.id)

    for proj in snapshot.projects:
        if proj.id not in candidate_ids:
            continue
        appr = verify_destination_approval(
            proj, proj.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        if (
            proj.archived
            or proj.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or appr is None
        ):
            revoked.add(proj.id)
            continue
        for rid in proj.repo_ids:
            repo = repos_by_id.get(rid)
            if repo is None or repo.availability_status != "observed":
                # Temporary unavailability or missing inventory must not auto-delete
                unverified_blockers.append(f"repo_availability_unverified:{proj.id}")
                continue
            if (
                repo.archived
                or repo.visibility != "public"
                or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            ):
                revoked.add(proj.id)
                break

    for cert in snapshot.certifications:
        if cert.id not in candidate_ids:
            continue
        appr = verify_destination_approval(
            cert, cert.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        cert_ev_invalid = bool(cert.evidence_ids) and not all(
            (ev := evidence_by_id.get(eid)) is not None
            and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            and is_evidence_valid(ev)
            for eid in cert.evidence_ids
        )
        is_expired = (
            evaluation_date is not None
            and assess_certificate_lifecycle(
                cert.expiry_date,
                evaluation_date=evaluation_date,
                expiring_soon_days=_CERT_POLICY.expiring_soon_days,
            ).status
            == CertificateLifecycleStatus.EXPIRED
        )
        if (
            cert.archived
            or cert.superseded_by is not None
            or cert.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or cert.verification_state
            in (VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN)
            or appr is None
            or cert_ev_invalid
            or is_expired
        ):
            revoked.add(cert.id)

    for sk in snapshot.skills:
        if sk.id not in candidate_ids:
            continue
        appr = verify_destination_approval(
            sk, sk.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        sk_ev_invalid = bool(sk.evidence_ids) and not any(
            (ev := evidence_by_id.get(eid)) is not None
            and ev.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            and is_evidence_valid(ev)
            for eid in sk.evidence_ids
        )
        if (
            sk.archived
            or sk.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or appr is None
            or sk_ev_invalid
        ):
            revoked.add(sk.id)

    for ach in snapshot.achievements:
        if ach.id not in candidate_ids:
            continue
        appr = verify_destination_approval(
            ach, ach.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        if (
            ach.archived
            or ach.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or appr is None
        ):
            revoked.add(ach.id)

    for edu in snapshot.educations:
        if edu.id not in candidate_ids:
            continue
        appr = verify_destination_approval(
            edu, edu.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        if (
            edu.archived
            or edu.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or appr is None
        ):
            revoked.add(edu.id)

    return revoked, sorted(set(unverified_blockers))


def _derive_revoked_entity_ids(
    snapshot: KnowledgeSnapshot,
    *,
    baseline: BaselineSnapshot,
    current_b: PortfolioContent,
    evaluation_date: date | None = None,
) -> set[str]:
    """Derive confirmed revoked/disqualified managed entity IDs from canonical state (FIX-006)."""
    revoked, _ = _derive_entity_authorization_state(
        snapshot,
        baseline=baseline,
        current_b=current_b,
        evaluation_date=evaluation_date,
    )
    return revoked


def reconcile_portfolio_candidate(
    *,
    snapshot: KnowledgeSnapshot,
    repo_root: Path,
    baseline: BaselineSnapshot,
    evaluation_date: date,
    current_source_revision: str | None = None,
    config: AdapterConfig | None = None,
    ranking_result: RankingResult | None = None,
    public_cv: PortfolioPublicCV | None = None,
    cv_render_result: CVRenderResult | None = None,
    public_cv_bytes: bytes | None = None,
    ownership_overrides: dict[str, OwnershipPolicy] | None = None,
    owner_approved_shared: bool = False,
    complete_inventory: bool = True,
) -> tuple[ChangePlan | None, CandidatePatchPlan | None, list[str]]:
    """Run discover -> extract -> compose -> validate -> 3-way merge -> revalidate -> patch."""
    del owner_approved_shared  # FIX-005: bare bool cannot authorize SHARED_REVIEW before T-702
    cfg = config or AdapterConfig()
    if baseline.adapter_id != cfg.adapter_id:
        return None, None, ["adapter_id_mismatch"]
    if current_source_revision is None or not current_source_revision.strip():
        return None, None, ["missing_current_source_revision"]

    manifest = discover_portfolio_adapter(repo_root, cfg)
    if manifest.status != AdapterStatus.READY:
        return None, None, [f"adapter_not_ready:{manifest.status.value}", *manifest.issues]

    current_b, current_file_sha = extract_portfolio_content(repo_root, cfg)
    comp = compose_public_portfolio_content(
        snapshot,
        evaluation_date=evaluation_date,
        ranking_result=ranking_result,
        public_cv=public_cv,
        cv_render_result=cv_render_result,
        public_cv_bytes=public_cv_bytes,
        allowed_download_path=cfg.public_cv_path,
    )
    if comp.status != "ready" or comp.content is None:
        return None, None, list(comp.blockers) or ["composition_failed"]

    valid_ok, val_errs = validate_portfolio_content(
        comp.content, allowed_cv_download_path=cfg.public_cv_path
    )
    if not valid_ok:
        return None, None, val_errs

    revoked_ids = _derive_revoked_entity_ids(
        snapshot,
        baseline=baseline,
        current_b=current_b,
        evaluation_date=evaluation_date,
    )
    _, unverified_blockers = _derive_entity_authorization_state(
        snapshot,
        baseline=baseline,
        current_b=current_b,
        evaluation_date=evaluation_date,
    )
    if unverified_blockers:
        return None, None, unverified_blockers
    change_plan = plan_three_way_changes(
        baseline_a=baseline,
        current_b=current_b,
        proposal_c=comp.content,
        current_presentation_digests=manifest.presentation_digests,
        ownership_overrides=ownership_overrides,
        owner_approved_shared=False,
        complete_inventory=complete_inventory,
        revoked_entity_ids=revoked_ids,
    )

    # F-062 / FIX-002: Revalidate final merged output (structure, CV path, & revoked entities)
    merged_ok, merged_errs = validate_portfolio_content(
        change_plan.merged_content, allowed_cv_download_path=cfg.public_cv_path
    )
    retained_ids = {
        item.id
        for col in (
            change_plan.merged_content.projects,
            change_plan.merged_content.certifications,
            change_plan.merged_content.skills,
            change_plan.merged_content.achievements,
            change_plan.merged_content.educations,
        )
        for item in col
    }
    leaked_revoked = sorted(retained_ids & revoked_ids)
    if leaked_revoked:
        rev_errs = [f"revoked_retained:{r}" for r in leaked_revoked]
        merged_errs = sorted(set([*merged_errs, *rev_errs]))
        merged_ok = False
    if not merged_ok:
        return change_plan, None, merged_errs

    patch_plan = plan_content_patch(
        config=cfg,
        baseline=baseline,
        change_plan=change_plan,
        current_content_digest=current_b.compute_digest(),
        current_source_revision=current_source_revision,
        current_ownership_digest=compute_ownership_policy_digest(ownership_overrides),
        current_file_digest=current_file_sha,
    )
    return change_plan, patch_plan, []

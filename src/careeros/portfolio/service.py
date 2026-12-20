"""High-level portfolio validation, reconciliation, and planning service (`MOD-06B`)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from careeros.cv.eligibility import is_safe_https_url
from careeros.cv.render_models import CVRenderResult
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.portfolio.composition import _LEAK_RE, compose_public_portfolio_content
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


def _is_safe_local_image_ref(raw_ref: str | None) -> bool:
    if not raw_ref:
        return True
    if raw_ref.startswith("https://"):
        return is_safe_https_url(raw_ref)
    if ".." in raw_ref or "\\" in raw_ref or "\x00" in raw_ref:
        return False
    return raw_ref.startswith("/images/") or raw_ref.startswith("/assets/")


def validate_portfolio_content(content: PortfolioContent) -> tuple[bool, list[str]]:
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
        cv_path = content.public_cv.download_path
        if ".." in cv_path or "\\" in cv_path or not cv_path.endswith(".pdf"):
            errors.append("unsafe_public_cv_path")

    return not errors, sorted(set(errors))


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
    cfg = config or AdapterConfig()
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
    )
    if comp.status != "ready" or comp.content is None:
        return None, None, list(comp.blockers) or ["composition_failed"]

    valid_ok, val_errs = validate_portfolio_content(comp.content)
    if not valid_ok:
        return None, None, val_errs

    change_plan = plan_three_way_changes(
        baseline_a=baseline,
        current_b=current_b,
        proposal_c=comp.content,
        current_presentation_digests=manifest.presentation_digests,
        ownership_overrides=ownership_overrides,
        owner_approved_shared=owner_approved_shared,
        complete_inventory=complete_inventory,
    )

    # F-062: Revalidate final merged output before planning any patch write
    merged_ok, merged_errs = validate_portfolio_content(change_plan.merged_content)
    if not merged_ok:
        return change_plan, None, merged_errs

    eff_revision = (
        current_source_revision
        if current_source_revision is not None
        else baseline.source_revision
    )
    patch_plan = plan_content_patch(
        config=cfg,
        baseline=baseline,
        change_plan=change_plan,
        current_content_digest=current_b.compute_digest(),
        current_source_revision=eff_revision,
        current_ownership_digest=compute_ownership_policy_digest(ownership_overrides),
        current_file_digest=current_file_sha,
    )
    return change_plan, patch_plan, []

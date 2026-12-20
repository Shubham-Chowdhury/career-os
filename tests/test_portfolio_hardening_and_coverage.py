"""Focused security & coverage regression tests for Prompt 013-A (F-056 through F-064)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from careeros.cv.models import CVAudience
from careeros.cv.render_models import (
    CVDocumentValidationResult,
    CVRenderResult,
    RenderArtifactReport,
    RenderFormat,
)
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import (
    AchievementRecord,
    ApprovalRecord,
    CertificationRecord,
    EducationRecord,
)
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    AdapterConfig,
    AdapterStatus,
    ConflictReason,
    OwnershipPolicy,
    PortfolioAchievement,
    PortfolioContent,
    PortfolioProject,
    PortfolioPublicCV,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import apply_patch_in_isolated_dir, plan_content_patch
from careeros.portfolio.service import reconcile_portfolio_candidate, validate_portfolio_content
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline
from careeros.ranking.models import RankingResult


def _appr(
    aid: str,
    rec: StrictBaseModel,
    target_id: str,
    ts: datetime,
    *,
    dest: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    decision: str = "approved",
) -> ApprovalRecord:
    return ApprovalRecord(
        id=aid,
        target_id=target_id,
        target_digest=record_content_digest(rec),
        destination=dest,
        decision=decision,
        approved_at=ts,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )


def _rendered_public_cv(sha: str, ts: datetime) -> CVRenderResult:
    return CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id="tmpl_ats_neutral_v1",
        template_version="1.0.0",
        template_digest=f"sha256:{'1' * 64}",
        artifacts=[
            RenderArtifactReport(
                format=RenderFormat.PDF,
                filename="cv_public.pdf",
                sha256=sha,
                byte_size=1024,
                page_count=1,
                page_count_method="pypdf",
                page_count_verified=True,
                tool_name="typst",
                tool_version="0.14.2",
                font_family_used="Liberation Sans",
            )
        ],
        validation_reports=[
            CVDocumentValidationResult(
                valid=True, format=RenderFormat.PDF, page_count=1, extracted_text_chars=120
            )
        ],
        parity_ok=True,
        rendered_at=ts,
    )


def test_f056_f061_approval_denial_certs_achievements_edu_and_ranking() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    pub_skill = next(s for s in snap.skills if s.id == "skill_cvpy01")

    cert_ok = CertificationRecord(
        id="cert_port01",
        title="Cloud Architecture Cert",
        issuer="Cloud Guild",
        issue_date=date(2026, 6, 1),
        expiry_date=date(2028, 6, 1),
        verification_url="https://verify.example.com/cert01",
        verification_state=VerificationState.ISSUER_VERIFIED,
        confidence=0.95,
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    cert_sup = cert_ok.model_copy(update={"id": "cert_sup01", "superseded_by": "cert_port01"})
    cert_exp = cert_ok.model_copy(update={"id": "cert_exp01", "expiry_date": date(2025, 1, 1)})
    cert_low = cert_ok.model_copy(
        update={
            "id": "cert_low01",
            "confidence": 0.50,
            "verification_state": VerificationState.ISSUER_VERIFIED,
        }
    )
    ach_ok = AchievementRecord(
        id="ach_port01",
        title="Best Systems Design",
        achieved_date=date(2026, 10, 1),
        issuer="Tech Guild",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    edu_ok = EducationRecord(
        id="edu_port01",
        institution="Example University",
        degree="B.Tech CS",
        start_date=date(2022, 8, 1),
        end_date=date(2026, 5, 1),
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )

    apprs = [
        _appr("appr_pp01", pub_proj, pub_proj.id, ts),
        _appr("appr_pc01", pub_claim, pub_claim.id, ts),
        _appr("appr_ps01", pub_skill, pub_skill.id, ts),
        _appr("appr_ct01", cert_ok, cert_ok.id, ts),
        _appr("appr_ce01", cert_exp, cert_exp.id, ts),
        _appr("appr_cl01", cert_low, cert_low.id, ts),
        _appr("appr_ac01", ach_ok, ach_ok.id, ts),
        _appr("appr_ed01", edu_ok, edu_ok.id, ts),
    ]
    full_snap = snap.model_copy(
        update={
            "certifications": [cert_ok, cert_sup, cert_exp, cert_low],
            "achievements": [ach_ok],
            "educations": [edu_ok],
            "approvals": [*snap.approvals, *apprs],
        }
    )
    res = compose_public_portfolio_content(full_snap, evaluation_date=date(2026, 12, 20))
    assert res.status == "ready" and res.content is not None
    assert [p.id for p in res.content.projects] == ["proj_cvpub01"]
    assert [c.id for c in res.content.certifications] == ["cert_port01"]
    assert [s.id for s in res.content.skills] == ["skill_cvpy01"]
    assert [a.id for a in res.content.achievements] == ["ach_port01"]
    assert [e.id for e in res.content.educations] == ["edu_port01"]
    assert "superseded_cert:cert_sup01" in res.excluded_reasons
    assert "expired_cert:cert_exp01" in res.excluded_reasons
    assert "low_confidence_cert:cert_low01" in res.excluded_reasons

    # Newer explicit denial overrides older approval (no fallback!)
    later = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    denied_snap = full_snap.model_copy(
        update={
            "approvals": [
                *full_snap.approvals,
                _appr("appr_pp_deny", pub_proj, pub_proj.id, later, decision="rejected"),
            ]
        }
    )
    res_denied = compose_public_portfolio_content(denied_snap, evaluation_date=date(2026, 12, 20))
    assert res_denied.status == "ready" and res_denied.content is not None
    assert res_denied.content.projects == []

    # Ranking validation: wrong destination, stale snapshot, selected not in eligible
    bad_dest_rank = RankingResult(
        snapshot_digest=full_snap.compute_digest(),
        policy_digest=f"sha256:{'a' * 64}",
        destination=PublicationDestination.PUBLIC_CV,
        evaluated_at=ts,
        selected_featured_ids=[],
        eligible_ranked_ids=["proj_cvpub01"],
    )
    r_bd = compose_public_portfolio_content(
        full_snap, evaluation_date=date(2026, 12, 20), ranking_result=bad_dest_rank
    )
    assert r_bd.status == "blocked" and r_bd.blockers == ["invalid_ranking_destination"]

    bad_sel_rank = RankingResult(
        snapshot_digest=full_snap.compute_digest(),
        policy_digest=f"sha256:{'a' * 64}",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        evaluated_at=ts,
        selected_featured_ids=["proj_unlisted"],
        eligible_ranked_ids=["proj_cvpub01"],
    )
    r_bs = compose_public_portfolio_content(
        full_snap, evaluation_date=date(2026, 12, 20), ranking_result=bad_sel_rank
    )
    assert r_bs.status == "blocked" and r_bs.blockers == ["ranking_selected_not_in_eligible"]


def test_f059_f060_f064_new_entity_ownership_revocation_and_cv_auth() -> None:
    base = build_synthetic_portfolio_baseline()
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)

    # F-059: New SHARED_REVIEW achievement requires owner approval
    c_ach = base.content.model_copy(
        update={
            "achievements": [
                PortfolioAchievement(
                    id="ach_new01", title="New Award", issuer_or_context="Guild", year=2026
                )
            ]
        }
    )
    plan_ach = plan_three_way_changes(
        baseline_a=base, current_b=base.content, proposal_c=c_ach, owner_approved_shared=False
    )
    assert plan_ach.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.SHARED_REVIEW_REQUIRED for c in plan_ach.conflicts)
    assert plan_ach.merged_content.achievements == []

    # F-059: Public CV honors IMMUTABLE ownership override
    plan_cv_imm = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=base.content.model_copy(
            update={
                "public_cv": PortfolioPublicCV(
                    artifact_id="cvpub_999", sha256=f"sha256:{'e' * 64}", version="2.0.0"
                )
            }
        ),
        ownership_overrides={"public_cv": OwnershipPolicy.IMMUTABLE},
    )
    assert plan_cv_imm.status == "blocked"
    assert any(c.reason == ConflictReason.IMMUTABLE_FIELD_BLOCKED for c in plan_cv_imm.conflicts)

    # F-060: Revoked entity removed; incomplete inventory blocks dropping baseline entity
    b_without_beta = base.content.model_copy(update={"projects": [base.content.projects[0]]})
    plan_rev = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=b_without_beta,
        revoked_entity_ids={"proj_beta"},
    )
    assert [p.id for p in plan_rev.merged_content.projects] == ["proj_alpha"]

    plan_inc = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=b_without_beta,
        complete_inventory=False,
    )
    assert plan_inc.status == "blocked"
    assert [p.id for p in plan_inc.merged_content.projects] == ["proj_alpha", "proj_beta"]

    # F-064: Authorized public CV with verified bytes succeeds; mismatched bytes fail
    pdf_bytes = b"%PDF-1.4 synthetic public cv"
    pdf_sha = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
    cv_meta = PortfolioPublicCV(artifact_id="cvpub_002", sha256=pdf_sha, version="1.0.0")
    cv_res = _rendered_public_cv(pdf_sha, ts)
    snap = build_synthetic_cv_snapshot()
    ok_cv = compose_public_portfolio_content(
        snap,
        evaluation_date=date(2026, 12, 20),
        public_cv=cv_meta,
        cv_render_result=cv_res,
        public_cv_bytes=pdf_bytes,
        allowed_download_path=cv_meta.download_path,
    )
    assert ok_cv.status == "ready" and ok_cv.content is not None
    assert ok_cv.content.public_cv == cv_meta

    bad_cv = compose_public_portfolio_content(
        snap,
        evaluation_date=date(2026, 12, 20),
        public_cv=cv_meta,
        cv_render_result=cv_res,
        public_cv_bytes=b"tampered bytes",
        allowed_download_path=cv_meta.download_path,
    )
    assert bad_cv.status == "blocked" and "public_cv_bytes_digest_mismatch" in bad_cv.blockers


def test_f057_f058_f062_f063_discovery_and_patch_hardening(tmp_path: Path) -> None:
    cfg = AdapterConfig()
    base = build_synthetic_portfolio_baseline()

    # F-058: A != B (owner changed image) still allows C to update unrelated project summary
    b_img = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"image_ref": "/images/custom.png"}),
                base.content.projects[1],
            ]
        }
    )
    c_upd = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0],
                base.content.projects[1].model_copy(update={"summary": "New beta summary."}),
            ]
        }
    )
    plan = plan_three_way_changes(baseline_a=base, current_b=b_img, proposal_c=c_upd)
    assert plan.status == "ready_to_apply"
    assert plan.merged_content.projects[0].image_ref == "/images/custom.png"
    assert plan.merged_content.projects[1].summary == "New beta summary."

    repo_dir = tmp_path / "repo"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    cfile.write_text(b_img.canonical_json(), encoding="utf-8")
    curr_file_sha = f"sha256:{hashlib.sha256(cfile.read_bytes()).hexdigest()}"

    patch_plan = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=b_img.compute_digest(),
        current_source_revision="rev_head_002",
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=curr_file_sha,
    )
    assert patch_plan.status == "ready"
    # Mutate file AFTER planning -> stale write rejected (F-057)
    cfile.write_text("owner edited concurrently", encoding="utf-8")
    with pytest.raises(ValueError, match="Stale target file digest"):
        apply_patch_in_isolated_dir(
            isolated_root=repo_dir, config=cfg, patch_plan=patch_plan, change_plan=plan
        )
    assert cfile.read_text(encoding="utf-8") == "owner edited concurrently"

    # F-062: validate_portfolio_content catches unsafe image_ref, dangling skill ref, bad CV path
    bad_val_content = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_v01",
                title="P1",
                summary="Summary.",
                image_ref="../secret.png",
            )
        ],
        public_cv=PortfolioPublicCV(
            artifact_id="cvpub_bad",
            download_path="../evil.txt",
            sha256=f"sha256:{'a' * 64}",
        ),
    )
    ok_v, errs_v = validate_portfolio_content(bad_val_content)
    assert not ok_v
    assert "unsafe_project_image_ref:proj_v01" in errs_v
    assert "unsafe_public_cv_path" in errs_v

    # F-063: Oversized content file rejected cleanly in discovery & extraction
    tiny_cfg = AdapterConfig(max_content_bytes=1024)
    cfile.write_text("{" + (" " * 2048) + "}", encoding="utf-8")
    man_big = discover_portfolio_adapter(repo_dir, tiny_cfg)
    assert man_big.status == AdapterStatus.INVALID_CONTENT
    with pytest.raises(ValueError, match="byte limit"):
        extract_portfolio_content(repo_dir, tiny_cfg)

    # Reconcile fails closed when current_source_revision is missing or adapter is not ready
    cp_miss, pp_miss, errs_miss = reconcile_portfolio_candidate(
        snapshot=build_synthetic_cv_snapshot(),
        repo_root=repo_dir,
        baseline=base,
        evaluation_date=date(2026, 12, 20),
        current_source_revision=None,
        config=tiny_cfg,
    )
    assert cp_miss is None and pp_miss is None and errs_miss == ["missing_current_source_revision"]

    cp, pp, errs = reconcile_portfolio_candidate(
        snapshot=build_synthetic_cv_snapshot(),
        repo_root=repo_dir,
        baseline=base,
        evaluation_date=date(2026, 12, 20),
        current_source_revision="rev_head_002",
        config=tiny_cfg,
    )
    assert cp is None and pp is None and errs

"""Focused modular tests for Prompt 013-B (FIX-001..FIX-008 & >=90% portfolio coverage)."""

from __future__ import annotations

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
from careeros.knowledge.entities import ApprovalRecord, CertificationRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.discovery import (
    _is_react_vite_repo,
    _parse_strict_json_object,
    discover_portfolio_adapter,
    extract_portfolio_content,
)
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
from careeros.portfolio.service import (
    _derive_revoked_entity_ids,
    _is_safe_local_image_ref,
    reconcile_portfolio_candidate,
    validate_portfolio_content,
)
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline
from careeros.ranking.models import RankingResult


def _appr(
    aid: str,
    rec: StrictBaseModel,
    target_id: str,
    ts: datetime,
    *,
    decision: str = "approved",
) -> ApprovalRecord:
    return ApprovalRecord(
        id=aid,
        target_id=target_id,
        target_digest=record_content_digest(rec),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision=decision,
        approved_at=ts,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )


@pytest.mark.parametrize(
    ("confidence", "state", "expected_present", "expected_reason"),
    [
        (0.95, VerificationState.ISSUER_VERIFIED, True, None),
        (0.85, VerificationState.ISSUER_VERIFIED, True, None),
        (0.84, VerificationState.ISSUER_VERIFIED, False, "low_confidence_cert:cert_cfg01"),
        (None, VerificationState.ISSUER_VERIFIED, True, None),
        (0.50, VerificationState.OWNER_CONFIRMED, True, None),
    ],
)
def test_fix001_certificate_min_confidence_threshold(
    confidence: float | None,
    state: VerificationState,
    expected_present: bool,
    expected_reason: str | None,
) -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    cert = CertificationRecord(
        id="cert_cfg01",
        title="Threshold Test Cert",
        issuer="Guild",
        issue_date=date(2026, 6, 1),
        expiry_date=date(2028, 6, 1),
        verification_state=state,
        confidence=confidence,
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    snap2 = snap.model_copy(
        update={
            "certifications": [cert],
            "approvals": [*snap.approvals, _appr("appr_cfg01", cert, cert.id, ts)],
        }
    )
    res = compose_public_portfolio_content(snap2, evaluation_date=date(2026, 12, 20))
    assert res.status == "ready" and res.content is not None
    assert (len(res.content.certifications) == 1) is expected_present
    if expected_reason is not None:
        assert expected_reason in res.excluded_reasons


def test_fix006_ranking_incomplete_and_cert_evidence_checks() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    inc_rank = RankingResult(
        snapshot_digest=snap.compute_digest(),
        policy_digest=f"sha256:{'a' * 64}",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        evaluated_at=ts,
        incomplete=True,
    )
    r_inc = compose_public_portfolio_content(
        snap, evaluation_date=date(2026, 12, 20), ranking_result=inc_rank
    )
    assert r_inc.status == "blocked" and r_inc.blockers == ["ranking_incomplete"]

    cert_bad_ev = CertificationRecord(
        id="cert_bev01",
        title="Bad Evidence Cert",
        issuer="Guild",
        issue_date=date(2026, 6, 1),
        expiry_date=date(2028, 6, 1),
        verification_state=VerificationState.ISSUER_VERIFIED,
        evidence_ids=["ev_cvpriv01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    snap_bev = snap.model_copy(
        update={
            "certifications": [cert_bad_ev],
            "approvals": [*snap.approvals, _appr("appr_bev01", cert_bad_ev, cert_bad_ev.id, ts)],
        }
    )
    r_bev = compose_public_portfolio_content(snap_bev, evaluation_date=date(2026, 12, 20))
    assert r_bev.status == "ready" and r_bev.content is not None
    assert r_bev.content.certifications == []
    assert "invalid_cert_evidence:cert_bev01" in r_bev.excluded_reasons


def test_fix007_public_cv_requires_validation_and_safe_path() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    sha = f"sha256:{'a' * 64}"
    cv_meta = PortfolioPublicCV(artifact_id="cvpub_009", sha256=sha, version="1.0.0")

    bad_path = cv_meta.model_copy(update={"download_path": "/abs/resume.pdf"})
    r_path = compose_public_portfolio_content(
        snap, evaluation_date=date(2026, 12, 20), public_cv=bad_path
    )
    assert r_path.status == "blocked" and r_path.blockers == ["public_cv_invalid_download_path"]

    no_val_res = CVRenderResult(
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
        validation_reports=[],
        parity_ok=True,
        rendered_at=ts,
    )
    r_noval = compose_public_portfolio_content(
        snap,
        evaluation_date=date(2026, 12, 20),
        public_cv=cv_meta,
        cv_render_result=no_val_res,
        allowed_download_path=cv_meta.download_path,
    )
    assert r_noval.status == "blocked"
    assert r_noval.blockers == ["public_cv_missing_or_invalid_validation_report"]

    unver_res = no_val_res.model_copy(
        update={
            "artifacts": [
                no_val_res.artifacts[0].model_copy(update={"page_count_verified": False})
            ],
            "validation_reports": [
                CVDocumentValidationResult(valid=True, format=RenderFormat.PDF, page_count=1)
            ],
        }
    )
    r_unv = compose_public_portfolio_content(
        snap,
        evaluation_date=date(2026, 12, 20),
        public_cv=cv_meta,
        cv_render_result=unver_res,
        allowed_download_path=cv_meta.download_path,
    )
    assert r_unv.status == "blocked" and r_unv.blockers == ["public_cv_page_count_unverified"]


def test_fix003_fix004_fix005_service_revocation_and_shared_bool_blocked(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    # Build baseline containing proj_cvpub01
    base = build_synthetic_portfolio_baseline()
    base_with_pub = base.model_copy(
        update={
            "content": PortfolioContent(
                projects=[
                    PortfolioProject(
                        id="proj_cvpub01",
                        title=pub_proj.title,
                        summary="Approved summary.",
                    )
                ]
            )
        }
    )
    base_with_pub = base_with_pub.model_copy(
        update={"content_digest": base_with_pub.content.compute_digest()}
    )

    repo_dir = tmp_path / "rev_repo"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    cfile.write_text(base_with_pub.content.canonical_json(), encoding="utf-8")

    # Explicit denial in current snapshot revokes proj_cvpub01 at top-level service
    denied_snap = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                _appr("appr_rev01", pub_proj, pub_proj.id, ts, decision="rejected"),
                _appr("appr_revc1", pub_claim, pub_claim.id, ts),
            ]
        }
    )
    revoked = _derive_revoked_entity_ids(
        denied_snap, baseline=base_with_pub, current_b=base_with_pub.content
    )
    assert "proj_cvpub01" in revoked

    cp, _, errs = reconcile_portfolio_candidate(
        snapshot=denied_snap,
        repo_root=repo_dir,
        baseline=base_with_pub,
        evaluation_date=date(2026, 12, 20),
        current_source_revision="rev_head_003",
        owner_approved_shared=True,  # FIX-005: bare bool ignored
    )
    assert errs == [] and cp is not None
    assert cp.merged_content.projects == []

    # Adapter mismatch blocked cleanly
    wrong_cfg = AdapterConfig(adapter_id="adp_other_v1")
    cp_m, pp_m, errs_m = reconcile_portfolio_candidate(
        snapshot=snap,
        repo_root=repo_dir,
        baseline=base_with_pub,
        evaluation_date=date(2026, 12, 20),
        current_source_revision="rev_head_003",
        config=wrong_cfg,
    )
    assert cp_m is None and pp_m is None and errs_m == ["adapter_id_mismatch"]


def test_fix008_patching_tamper_and_discovery_edges(tmp_path: Path) -> None:
    cfg = AdapterConfig()
    base = build_synthetic_portfolio_baseline()
    c_upd = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "Updated summary."}),
                base.content.projects[1],
            ]
        }
    )
    plan = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_upd)
    tampered_plan = plan.model_copy(update={"merged_content": base.content})
    blocked_pp = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=tampered_plan,
        current_content_digest=base.content_digest,
        current_source_revision="rev_002",
        current_ownership_digest=compute_ownership_policy_digest(),
    )
    assert blocked_pp.status == "blocked"
    assert "change_plan_merged_digest_tampered" in blocked_pp.blockers

    # apply_patch_in_isolated_dir rejects tampered plan_digest and adapter mismatch
    ready_pp = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=base.content_digest,
        current_source_revision="rev_002",
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=f"sha256:{'a' * 64}",
    )
    with pytest.raises(ValueError, match="adapter identity mismatch"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=AdapterConfig(adapter_id="adp_diff_v1"),
            patch_plan=ready_pp,
            change_plan=plan,
        )
    with pytest.raises(ValueError, match="digest does not match"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=ready_pp.model_copy(update={"plan_digest": f"sha256:{'0' * 64}"}),
            change_plan=plan,
        )

    # Disappearing expected file fails closed
    with pytest.raises(ValueError, match="disappeared"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path / "empty_root",
            config=cfg,
            patch_plan=ready_pp,
            change_plan=plan,
        )

    # Discovery JSON strict errors & image ref helper
    with pytest.raises(ValueError, match="Non-finite"):
        _parse_strict_json_object('{"x": NaN}')
    with pytest.raises(ValueError, match="JSON object"):
        _parse_strict_json_object("[1, 2, 3]")
    assert _is_react_vite_repo(tmp_path, 4096) is False
    assert _is_safe_local_image_ref("/images/ok.png") is True
    assert _is_safe_local_image_ref("../bad.png") is False
    assert _is_safe_local_image_ref("https://cdn.example.com/a.png") is True

    # Missing content file & generic_json detection
    gen_dir = tmp_path / "gen"
    assert discover_portfolio_adapter(gen_dir, cfg).status == AdapterStatus.MISSING_CONTENT_FILE
    with pytest.raises(ValueError, match="missing or unsafe"):
        extract_portfolio_content(gen_dir, cfg)
    c_gen = gen_dir / DEFAULT_CONTENT_PATH
    c_gen.parent.mkdir(parents=True)
    c_gen.write_text(base.content.canonical_json(), encoding="utf-8")
    man = discover_portfolio_adapter(gen_dir, cfg)
    assert man.status == AdapterStatus.READY and man.framework_detected == "generic_json"

    # Merge new entity with PRIVATE_ONLY override is blocked; validate catches dangling skill ref
    c_priv_new = base.content.model_copy(
        update={"achievements": [PortfolioAchievement(id="ach_p01", title="Hidden", year=2026)]}
    )
    p_priv = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_priv_new,
        ownership_overrides={"achievements.title": OwnershipPolicy.PRIVATE_ONLY},
    )
    assert p_priv.status == "blocked"
    assert any(c.reason == ConflictReason.PRIVATE_ONLY_FIELD_BLOCKED for c in p_priv.conflicts)

    dangling_c = PortfolioContent(
        projects=[],
        skills=base.content.skills,
    )
    ok_d, errs_d = validate_portfolio_content(dangling_c)
    assert not ok_d and "dangling_skill_project_ref:skill_py01" in errs_d

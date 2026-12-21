"""Focused coverage closure and FIX-001..FIX-004 tests for Prompt 013-C (`MOD-06B`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, timedelta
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
    EvidenceRecord,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
    VerifiedClaim,
)
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.composition import (
    _is_safe_cv_download_path,
    compose_public_portfolio_content,
)
from careeros.portfolio.discovery import (
    _is_react_vite_repo,
    _read_bounded_bytes,
    discover_portfolio_adapter,
    extract_portfolio_content,
)
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    PORTFOLIO_SCHEMA_VERSION,
    AdapterConfig,
    AdapterStatus,
    ConflictReason,
    OwnershipPolicy,
    PortfolioAchievement,
    PortfolioCertification,
    PortfolioContent,
    PortfolioEducation,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import (
    apply_patch_in_isolated_dir,
    plan_content_patch,
    validate_safe_relative_content_path,
)
from careeros.portfolio.service import (
    _derive_revoked_entity_ids,
    reconcile_portfolio_candidate,
    validate_portfolio_content,
)
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline
from careeros.ranking.models import RankingResult

_TS = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
_EVAL = date(2026, 12, 20)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"


def _appr(
    aid: str,
    rec: StrictBaseModel,
    target_id: str,
    *,
    decision: str = "approved",
) -> ApprovalRecord:
    return ApprovalRecord(
        id=aid,
        target_id=target_id,
        target_digest=record_content_digest(rec),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision=decision,
        approved_at=_TS,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )


def _valid_render_result(
    sha: str = _SHA_A,
    *,
    status: str = "rendered",
    audience: CVAudience = CVAudience.PUBLIC,
    destination: PublicationDestination = PublicationDestination.PUBLIC_CV,
    with_pdf: bool = True,
) -> CVRenderResult:
    artifacts = (
        [
            RenderArtifactReport(
                format=RenderFormat.PDF,
                filename="cv_public.pdf",
                sha256=sha,
                byte_size=128,
                page_count=1,
                page_count_method="pypdf",
                page_count_verified=True,
                tool_name="typst",
                tool_version="0.14.2",
                font_family_used="Liberation Sans",
            )
        ]
        if with_pdf
        else []
    )
    vals = (
        [CVDocumentValidationResult(valid=True, format=RenderFormat.PDF, page_count=1)]
        if with_pdf
        else []
    )
    return CVRenderResult(
        status=status,
        audience=audience,
        destination=destination,
        template_id="tmpl_ats_neutral_v1",
        template_version="1.0.0",
        template_digest=f"sha256:{'1' * 64}",
        artifacts=artifacts,
        validation_reports=vals,
        parity_ok=True,
        rendered_at=_TS,
    )


# ---------------------------------------------------------------------------
# FIX-001..FIX-004: Portfolio authorization closure
# ---------------------------------------------------------------------------


def test_fix001_revoked_ids_cover_all_five_entity_types() -> None:
    snap = build_synthetic_cv_snapshot()
    repo_priv = RepositoryRecord(
        id="repo_priv01",
        github_node_id="R_kgDOpriv01",
        name="priv",
        default_branch="main",
        url="https://github.com/owner/priv",
        visibility="private",
        availability_status="observed",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    proj_priv_repo = ProjectRecord(
        id="proj_rpriv1",
        title="Private Repo Proj",
        repo_ids=["repo_priv01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_disp = CertificationRecord(
        id="cert_disp1",
        title="Disputed Cert",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        verification_state=VerificationState.DISPUTED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    sk_denied = SkillRecord(
        id="skill_den1",
        name="DeniedSkill",
        category="framework",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    ach_arch = AchievementRecord(
        id="ach_arch1",
        title="Archived Win",
        achieved_date=date(2025, 5, 1),
        issuer="Guild",
        archived=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    edu_priv = EducationRecord(
        id="edu_priv1",
        institution="State Univ",
        degree="B.Tech",
        start_date=date(2021, 8, 1),
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    snap2 = snap.model_copy(
        update={
            "repositories": [*snap.repositories, repo_priv],
            "projects": [*snap.projects, proj_priv_repo],
            "certifications": [*snap.certifications, cert_disp],
            "skills": [*snap.skills, sk_denied],
            "achievements": [*snap.achievements, ach_arch],
            "educations": [*snap.educations, edu_priv],
            "approvals": [
                *snap.approvals,
                _appr("appr_skd1", sk_denied, sk_denied.id, decision="rejected"),
            ],
        }
    )
    content = PortfolioContent(
        projects=[PortfolioProject(id="proj_rpriv1", title="P", summary="S")],
        certifications=[
            PortfolioCertification(id="cert_disp1", title="C", issuer="G", status="active")
        ],
        skills=[PortfolioSkill(id="skill_den1", name="DeniedSkill", category="framework")],
        achievements=[PortfolioAchievement(id="ach_arch1", title="Archived Win", year=2025)],
        educations=[
            PortfolioEducation(
                id="edu_priv1", institution="State Univ", program="B.Tech", date_range="2021–2025"
            )
        ],
    )
    base = build_synthetic_portfolio_baseline().model_copy(update={"content": content})
    base = base.model_copy(update={"content_digest": content.compute_digest()})

    revoked = _derive_revoked_entity_ids(
        snap2, baseline=base, current_b=content, evaluation_date=_EVAL
    )
    assert {"proj_rpriv1", "cert_disp1", "skill_den1", "ach_arch1", "edu_priv1"} <= revoked


def test_fix002_reconcile_blocks_if_revoked_entity_retained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = build_synthetic_cv_snapshot()
    base = build_synthetic_portfolio_baseline()
    revoked_id = base.content.projects[0].id
    repo_dir = tmp_path / "repo_rev"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    cfile.write_text(base.content.canonical_json(), encoding="utf-8")

    # Simulate a buggy/stale merge retaining a revoked ID from the real baseline fixture
    import careeros.portfolio.service as svc

    monkeypatch.setattr(svc, "_derive_revoked_entity_ids", lambda *_, **__: {revoked_id})
    monkeypatch.setattr(
        svc,
        "plan_three_way_changes",
        lambda **kwargs: plan_three_way_changes(
            baseline_a=kwargs["baseline_a"],
            current_b=kwargs["current_b"],
            proposal_c=kwargs["proposal_c"],
            revoked_entity_ids=set(),
        ),
    )
    cp, pp, errs = reconcile_portfolio_candidate(
        snapshot=snap,
        repo_root=repo_dir,
        baseline=base,
        evaluation_date=_EVAL,
        current_source_revision="rev_head_010",
    )
    assert cp is not None and pp is None
    assert f"revoked_retained:{revoked_id}" in errs


def test_fix006_real_authorization_distinguishes_revocation_vs_unverified(
    tmp_path: Path,
) -> None:
    snap = build_synthetic_cv_snapshot()
    base = build_synthetic_portfolio_baseline()
    repo_dir = tmp_path / "repo_real_auth"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)

    # 1. Missing/stale approval on project & cert -> revoked (no mock!)
    proj_unauth = ProjectRecord(
        id="proj_noap1",
        title="Unapproved",
        excluded=True,  # excluded alone is NOT revocation; missing approval IS
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    proj_excl_ok = ProjectRecord(
        id="proj_exok1",
        title="Excluded But Approved",
        excluded=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_exp = CertificationRecord(
        id="cert_exps1",
        title="Expired Cert",
        issuer="Guild",
        issue_date=date(2024, 1, 1),
        expiry_date=_EVAL - timedelta(days=1),
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    content_rev = PortfolioContent(
        projects=[
            PortfolioProject(id="proj_noap1", title="Unapproved", summary="S"),
            PortfolioProject(id="proj_exok1", title="Excluded But Approved", summary="S"),
        ],
        certifications=[PortfolioCertification(id="cert_exps1", title="Expired Cert", issuer="G")],
    )
    base_rev = base.model_copy(
        update={"content": content_rev, "content_digest": content_rev.compute_digest()}
    )
    cfile.write_text(content_rev.canonical_json(), encoding="utf-8")
    snap_rev = snap.model_copy(
        update={
            "projects": [*snap.projects, proj_unauth, proj_excl_ok],
            "certifications": [cert_exp],
            "approvals": [
                *snap.approvals,
                _appr("appr_exok1", proj_excl_ok, proj_excl_ok.id),
                _appr("appr_cexp1", cert_exp, cert_exp.id),
            ],
        }
    )
    cp_rev, pp_rev, errs_rev = reconcile_portfolio_candidate(
        snapshot=snap_rev,
        repo_root=repo_dir,
        baseline=base_rev,
        evaluation_date=_EVAL,
        current_source_revision="rev_auth_001",
    )
    assert errs_rev == [] and cp_rev is not None and pp_rev is not None
    # proj_noap1 (missing approval) & cert_exps1 (expired) removed; excluded-but-approved preserved
    assert [p.id for p in cp_rev.merged_content.projects] == ["proj_exok1"]
    assert cp_rev.merged_content.certifications == []

    # 2. Temporary unavailable repository fails closed WITHOUT destructive deletion
    proj_unav = ProjectRecord(
        id="proj_rtemp1",
        title="Temp Repo",
        repo_ids=["repo_temp1"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    repo_temp = RepositoryRecord(
        id="repo_temp1",
        github_node_id="R_kgDOtemp1",
        name="temp",
        default_branch="main",
        visibility="public",
        availability_status="unconfirmed",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    content_temp = PortfolioContent(
        projects=[PortfolioProject(id="proj_rtemp1", title="Temp Repo", summary="S")]
    )
    base_temp = base.model_copy(
        update={"content": content_temp, "content_digest": content_temp.compute_digest()}
    )
    cfile.write_text(content_temp.canonical_json(), encoding="utf-8")
    snap_temp = snap.model_copy(
        update={
            "repositories": [*snap.repositories, repo_temp],
            "projects": [*snap.projects, proj_unav],
            "approvals": [*snap.approvals, _appr("appr_rtmp1", proj_unav, proj_unav.id)],
        }
    )
    cp_t, pp_t, errs_t = reconcile_portfolio_candidate(
        snapshot=snap_temp,
        repo_root=repo_dir,
        baseline=base_temp,
        evaluation_date=_EVAL,
        current_source_revision="rev_auth_002",
    )
    assert cp_t is None and pp_t is None
    assert errs_t == ["repo_availability_unverified:proj_rtemp1"]


@pytest.mark.parametrize(
    ("dp", "allow", "expected"),
    [
        ("", DEFAULT_PUBLIC_CV_PATH, False),
        (DEFAULT_PUBLIC_CV_PATH, None, False),
        (DEFAULT_PUBLIC_CV_PATH, "", False),
        ("C:/evil.pdf", "C:/evil.pdf", False),
        ("/abs/cv.pdf", "/abs/cv.pdf", False),
        ("\\\\server\\share\\cv.pdf", "\\\\server\\share\\cv.pdf", False),
        ("assets\\cv.pdf", "assets\\cv.pdf", False),
        ("../cv.pdf", "../cv.pdf", False),
        ("assets/cv\n.pdf", "assets/cv\n.pdf", False),
        ("assets/%2e%2e/cv.pdf", "assets/%2e%2e/cv.pdf", False),
        ("assets/cv.txt", "assets/cv.txt", False),
        ("https://evil.example/cv.pdf", "https://evil.example/cv.pdf", False),
        ("assets/other.pdf", "assets/public_cv.pdf", False),
        ("assets/public_cv.pdf", "assets/public_cv.pdf", True),
    ],
)
def test_fix003_safe_cv_download_path_rules(dp: str, allow: str | None, expected: bool) -> None:
    assert _is_safe_cv_download_path(dp, allow) is expected


def test_fix004_plan_patch_requires_explicit_current_file_digest() -> None:
    cfg = AdapterConfig()
    base = build_synthetic_portfolio_baseline()
    c_upd = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "Changed."}),
                base.content.projects[1],
            ]
        }
    )
    plan = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_upd)
    blocked = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=base.content_digest,
        current_source_revision="rev_002",
        current_ownership_digest=compute_ownership_policy_digest(),
    )
    assert blocked.status == "blocked"
    assert blocked.blockers == ["missing_current_file_digest"]

    allowed_new = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=base.content_digest,
        current_source_revision="rev_002",
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=None,
        allow_create_new_file=True,
    )
    assert allowed_new.status == "ready"
    assert allowed_new.operations[0].expected_current_digest is None


# ---------------------------------------------------------------------------
# Group A: composition.py missing branches
# ---------------------------------------------------------------------------


def test_group_a_composition_ranking_and_cv_auth_blockers() -> None:
    snap = build_synthetic_cv_snapshot()
    sd = snap.compute_digest()

    for rk, expected in [
        (
            RankingResult(
                snapshot_digest=_SHA_A,
                policy_digest=_SHA_B,
                destination=PublicationDestination.PUBLIC_PORTFOLIO,
                evaluated_at=_TS,
            ),
            "stale_ranking_decision",
        ),
        (
            RankingResult(
                snapshot_digest=sd,
                policy_digest=_SHA_B,
                destination=PublicationDestination.PUBLIC_CV,
                evaluated_at=_TS,
            ),
            "invalid_ranking_destination",
        ),
        (
            RankingResult(
                snapshot_digest=sd,
                policy_digest=_SHA_B,
                destination=PublicationDestination.PUBLIC_PORTFOLIO,
                evaluated_at=_TS,
                conflict_blocked=True,
            ),
            "ranking_conflict_blocked",
        ),
        (
            RankingResult(
                snapshot_digest=sd,
                policy_digest=_SHA_B,
                destination=PublicationDestination.PUBLIC_PORTFOLIO,
                evaluated_at=_TS,
                selected_featured_ids=["proj_ghost01"],
                eligible_ranked_ids=[],
            ),
            "ranking_selected_not_in_eligible",
        ),
    ]:
        r = compose_public_portfolio_content(snap, evaluation_date=_EVAL, ranking_result=rk)
        assert r.status == "blocked" and r.blockers == [expected]

    cv_meta = PortfolioPublicCV(artifact_id="cvpub_001", sha256=_SHA_A, version="1.0.0")
    assert compose_public_portfolio_content(
        snap, evaluation_date=_EVAL, public_cv=cv_meta
    ).blockers == ["public_cv_invalid_download_path"]
    assert compose_public_portfolio_content(
        snap,
        evaluation_date=_EVAL,
        public_cv=cv_meta,
        allowed_download_path=cv_meta.download_path,
    ).blockers == ["public_cv_missing_render_authorization"]
    assert compose_public_portfolio_content(
        snap,
        evaluation_date=_EVAL,
        public_cv=cv_meta,
        cv_render_result=_valid_render_result(status="blocked"),
        allowed_download_path=cv_meta.download_path,
    ).blockers == ["public_cv_unauthorized_render_result"]
    assert compose_public_portfolio_content(
        snap,
        evaluation_date=_EVAL,
        public_cv=cv_meta,
        cv_render_result=_valid_render_result(with_pdf=False),
        allowed_download_path=cv_meta.download_path,
    ).blockers == ["public_cv_missing_pdf_artifact"]
    assert compose_public_portfolio_content(
        snap,
        evaluation_date=_EVAL,
        public_cv=cv_meta,
        cv_render_result=_valid_render_result(sha=_SHA_B),
        allowed_download_path=cv_meta.download_path,
    ).blockers == ["public_cv_digest_mismatch"]
    assert compose_public_portfolio_content(
        snap,
        evaluation_date=_EVAL,
        public_cv=cv_meta,
        cv_render_result=_valid_render_result(sha=_SHA_A),
        public_cv_bytes=b"tampered",
        allowed_download_path=cv_meta.download_path,
    ).blockers == ["public_cv_bytes_digest_mismatch"]


def test_group_a_composition_entity_exclusions_and_education_present() -> None:
    snap = build_synthetic_cv_snapshot()
    ev_pub = EvidenceRecord(
        id="ev_covp1",
        source_type=EvidenceSourceType.OWNER_RECORD,
        stable_source_id="ref:cov1",
        source_digest=_SHA_A,
        observed_at=_TS,
        extraction_method="manual",
        verification_state=VerificationState.OWNER_CONFIRMED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        excerpt="Public verified evidence.",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    repo_priv = RepositoryRecord(
        id="repo_covp1",
        github_node_id="R_kgDOcovp1",
        name="privcov",
        default_branch="main",
        url="https://github.com/owner/privcov",
        visibility="private",
        availability_status="observed",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    p_excl = ProjectRecord(
        id="proj_excl1",
        title="Excluded",
        excluded=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    p_unavail = ProjectRecord(
        id="proj_unav1",
        title="Missing Repo",
        repo_ids=["repo_missing1"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    p_privrepo = ProjectRecord(
        id="proj_prvr1",
        title="Priv Repo",
        repo_ids=["repo_covp1"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    p_noev = ProjectRecord(
        id="proj_noev1",
        title="No Evidence",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    p_leak = ProjectRecord(
        id="proj_leak1",
        title="Leak /tmp/bad",
        summary="Contains /tmp/bad",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    p_sumonly = ProjectRecord(
        id="proj_sumo1",
        title="Summary Only",
        summary="Clean summary without claim.",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    c_dis = VerifiedClaim(
        id="claim_dis1",
        entity_id="proj_sumo1",
        text="Disputed claim",
        verification_state=VerificationState.DISPUTED,
        owner_confirmed=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_sup = CertificationRecord(
        id="cert_sup1",
        title="Superseded",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        superseded_by="cert_new1",
        verification_state=VerificationState.ISSUER_VERIFIED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_unv = CertificationRecord(
        id="cert_unv1",
        title="Unverified",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        verification_state=VerificationState.UNKNOWN,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_noev = CertificationRecord(
        id="cert_nev1",
        title="No Evidence",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        verification_state=VerificationState.ISSUER_VERIFIED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_exp = CertificationRecord(
        id="cert_exp1",
        title="Expired",
        issuer="Guild",
        issue_date=date(2024, 1, 1),
        expiry_date=_EVAL - timedelta(days=5),
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_unsafe = CertificationRecord(
        id="cert_uns1",
        title="Unsafe /tmp/key",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=_EVAL + timedelta(days=365),
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_soon = CertificationRecord(
        id="cert_soon1",
        title="Expiring Soon",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=_EVAL + timedelta(days=10),
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    sk_ungr = SkillRecord(
        id="skill_ung1",
        name="Ungrounded",
        category="tool",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    ach_bad = AchievementRecord(
        id="ach_bad1",
        title="Bad /tmp/path",
        achieved_date=date(2026, 1, 1),
        issuer="Guild",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    edu_bad = EducationRecord(
        id="edu_bad1",
        institution="Univ /tmp/x",
        degree="BSc",
        start_date=date(2022, 1, 1),
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    edu_pres = EducationRecord(
        id="edu_pres1",
        institution="Tech Univ",
        degree="MSc",
        start_date=date(2025, 1, 1),
        end_date=None,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    approved_recs: list[tuple[str, StrictBaseModel]] = [
        (p_unavail.id, p_unavail),
        (p_privrepo.id, p_privrepo),
        (p_noev.id, p_noev),
        (p_leak.id, p_leak),
        (p_sumonly.id, p_sumonly),
        (c_dis.id, c_dis),
        (cert_unv.id, cert_unv),
        (cert_noev.id, cert_noev),
        (cert_exp.id, cert_exp),
        (cert_unsafe.id, cert_unsafe),
        (cert_soon.id, cert_soon),
        (sk_ungr.id, sk_ungr),
        (ach_bad.id, ach_bad),
        (edu_bad.id, edu_bad),
        (edu_pres.id, edu_pres),
    ]
    apprs = [_appr(f"appr_c{i:02d}", rec, rid) for i, (rid, rec) in enumerate(approved_recs)]
    snap2 = snap.model_copy(
        update={
            "evidence": [*snap.evidence, ev_pub],
            "repositories": [*snap.repositories, repo_priv],
            "projects": [*snap.projects, p_excl, p_unavail, p_privrepo, p_noev, p_leak, p_sumonly],
            "claims": [*snap.claims, c_dis],
            "certifications": [cert_sup, cert_unv, cert_noev, cert_exp, cert_unsafe, cert_soon],
            "skills": [*snap.skills, sk_ungr],
            "achievements": [ach_bad],
            "educations": [edu_bad, edu_pres],
            "approvals": [*snap.approvals, *apprs],
        }
    )
    res = compose_public_portfolio_content(snap2, evaluation_date=_EVAL)
    assert res.status == "ready" and res.content is not None
    assert "excluded_project:proj_excl1" in res.excluded_reasons
    assert "unavailable_repo:proj_unav1" in res.excluded_reasons
    assert "non_public_repo:proj_prvr1" in res.excluded_reasons
    assert "no_current_evidence:proj_noev1" in res.excluded_reasons
    assert "unsafe_or_empty_project:proj_leak1" in res.excluded_reasons
    assert "missing_verified_claim_evidence:proj_sumo1" in res.excluded_reasons
    assert "superseded_cert:cert_sup1" in res.excluded_reasons
    assert "unverified_cert:cert_unv1" in res.excluded_reasons
    assert "missing_cert_evidence:cert_nev1" in res.excluded_reasons
    assert "expired_cert:cert_exp1" in res.excluded_reasons
    assert "unsafe_cert_text:cert_uns1" in res.excluded_reasons
    assert "ungrounded_or_unsafe_skill:skill_ung1" in res.excluded_reasons
    assert "unsafe_achievement:ach_bad1" in res.excluded_reasons
    assert "unsafe_education:edu_bad1" in res.excluded_reasons
    assert [c.status for c in res.content.certifications] == ["expiring_soon"]
    assert res.content.educations[0].date_range == "2025–Present"


# ---------------------------------------------------------------------------
# Group B: discovery.py missing branches
# ---------------------------------------------------------------------------


def test_group_b_discovery_edges_and_errors(tmp_path: Path) -> None:
    cfg = AdapterConfig(max_content_bytes=1024)
    big = tmp_path / "big.json"
    big.write_text("x" * 100, encoding="utf-8")
    with pytest.raises(ValueError, match="byte limit"):
        _read_bounded_bytes(big, 64)

    # _is_react_vite_repo bad JSON and vite inside dependencies
    pkg = tmp_path / "package.json"
    pkg.write_text("{bad json", encoding="utf-8")
    assert _is_react_vite_repo(tmp_path, 4096) is False
    pkg.write_text('{"dependencies":{"react":"19","vite":"6"}}', encoding="utf-8")
    assert _is_react_vite_repo(tmp_path, 4096) is True

    # Missing repo root
    missing = tmp_path / "does_not_exist"
    assert discover_portfolio_adapter(missing, cfg).status == AdapterStatus.MISSING_CONTENT_FILE
    with pytest.raises(ValueError, match="missing or unsafe"):
        extract_portfolio_content(missing, cfg)

    # Symlink repo root & presentation/content symlinks
    target_dir = tmp_path / "real_dir"
    target_dir.mkdir()
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(target_dir, target_is_directory=True)
    assert discover_portfolio_adapter(sym_root, cfg).status == AdapterStatus.INVALID_CONTENT

    p_cfg = AdapterConfig(presentation_paths=["src/App.tsx"])
    app_file = target_dir / "src" / "App.tsx"
    app_file.parent.mkdir(parents=True)
    real_ext = tmp_path / "ext.tsx"
    real_ext.write_text("export default 1;", encoding="utf-8")
    app_file.symlink_to(real_ext)
    assert discover_portfolio_adapter(target_dir, p_cfg).status == AdapterStatus.INVALID_CONTENT

    # Oversized presentation file recorded as issue
    p_dir = tmp_path / "pres_over"
    p_app = p_dir / "src" / "App.tsx"
    p_app.parent.mkdir(parents=True)
    p_app.write_text("z" * 2048, encoding="utf-8")
    man_ov = discover_portfolio_adapter(
        p_dir, AdapterConfig(presentation_paths=["src/App.tsx"], max_content_bytes=1024)
    )
    assert "presentation_file_unreadable_or_oversized" in man_ov.issues

    # Hardcoded TSX
    tsx_dir = tmp_path / "tsx_only"
    tsx_f = tsx_dir / "src" / "components" / "Projects.tsx"
    tsx_f.parent.mkdir(parents=True)
    tsx_f.write_text("export const p = [];", encoding="utf-8")
    assert discover_portfolio_adapter(tsx_dir).status == AdapterStatus.UNSUPPORTED_HARDCODED_TSX

    # Moved content file
    moved_dir = tmp_path / "moved"
    m_file = moved_dir / "src" / "other" / Path(DEFAULT_CONTENT_PATH).name
    m_file.parent.mkdir(parents=True)
    m_file.write_text("{}", encoding="utf-8")
    assert discover_portfolio_adapter(moved_dir).status == AdapterStatus.MOVED_CONTENT_FILE

    # Invalid JSON / UTF-8 / schema_version / ValidationError under canonical schema
    bad_dir = tmp_path / "bad_content"
    bc = bad_dir / DEFAULT_CONTENT_PATH
    bc.parent.mkdir(parents=True)
    bc.write_bytes(b"\xff\xfe")
    assert discover_portfolio_adapter(bad_dir).status == AdapterStatus.INVALID_CONTENT
    bc.write_text('{"schema_version":"999.0"}', encoding="utf-8")
    assert discover_portfolio_adapter(bad_dir).status == AdapterStatus.CONTRACT_CHANGED
    bc.write_text(
        f'{{"schema_version":"{PORTFOLIO_SCHEMA_VERSION}","projects":"not_a_list"}}',
        encoding="utf-8",
    )
    assert discover_portfolio_adapter(bad_dir).status == AdapterStatus.INVALID_CONTENT
    assert discover_portfolio_adapter(bad_dir).issues == ["content_schema_validation_failed"]

    # Oversized content file
    big_dir = tmp_path / "big_content"
    big_c = big_dir / DEFAULT_CONTENT_PATH
    big_c.parent.mkdir(parents=True)
    big_c.write_text("{" + (" " * 2048) + "}", encoding="utf-8")
    assert discover_portfolio_adapter(big_dir, cfg).status == AdapterStatus.INVALID_CONTENT


# ---------------------------------------------------------------------------
# Group C: merge.py missing branches
# ---------------------------------------------------------------------------


def test_group_c_merge_ownership_and_conflicts() -> None:
    base = build_synthetic_portfolio_baseline()
    # New entity with IMMUTABLE / SHARED_REVIEW / OWNER_MANAGED fields
    c_new = base.content.model_copy(
        update={
            "achievements": [
                PortfolioAchievement(id="ach_new01", title="Hackathon", summary="Desc", year=2026)
            ]
        }
    )
    p_imm = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_new,
        ownership_overrides={"achievements.title": OwnershipPolicy.IMMUTABLE},
    )
    assert p_imm.status == "blocked"
    assert any(c.reason == ConflictReason.IMMUTABLE_FIELD_BLOCKED for c in p_imm.conflicts)

    p_sh = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_new,
        ownership_overrides={"achievements.title": OwnershipPolicy.SHARED_REVIEW},
        owner_approved_shared=False,
    )
    assert p_sh.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.SHARED_REVIEW_REQUIRED for c in p_sh.conflicts)

    # Scenario A: unapproved new achievement must not be added when SHARED_REVIEW fields unapproved
    p_om_unapp = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_new,
        ownership_overrides={"achievements.summary": OwnershipPolicy.OWNER_MANAGED},
    )
    assert p_om_unapp.status == "awaiting_approval"
    assert p_om_unapp.merged_content.achievements == []

    # Scenario B: authorized new achievement still keeps OWNER_MANAGED summary as None
    p_om = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_new,
        ownership_overrides={"achievements.summary": OwnershipPolicy.OWNER_MANAGED},
        owner_approved_shared=True,
    )
    assert p_om.merged_content.achievements[0].summary is None

    # Existing entity: IMMUTABLE blocked, PRIVATE_ONLY blocked, MANUAL_IMAGE_REPLACEMENT, REORDER
    b_mod = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(
                    update={"image_ref": "/images/owner.png", "display_order": 9}
                ),
                base.content.projects[1],
            ]
        }
    )
    c_mod = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(
                    update={
                        "image_ref": "/images/auto.png",
                        "display_order": 1,
                        "summary": "Proposed.",
                    }
                ),
                base.content.projects[1],
            ]
        }
    )
    p_ex = plan_three_way_changes(
        baseline_a=base,
        current_b=b_mod,
        proposal_c=c_mod,
        ownership_overrides={"projects.summary": OwnershipPolicy.IMMUTABLE},
    )
    assert p_ex.status == "blocked"
    assert any(c.reason == ConflictReason.MANUAL_IMAGE_REPLACEMENT for c in p_ex.conflicts)
    assert any(c.reason == ConflictReason.MANUAL_REORDER for c in p_ex.conflicts)

    p_priv = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_mod,
        ownership_overrides={"projects.summary": OwnershipPolicy.PRIVATE_ONLY},
    )
    assert any(c.reason == ConflictReason.PRIVATE_ONLY_FIELD_BLOCKED for c in p_priv.conflicts)

    # Revoked entity manually edited escalates UNAUTHORIZED_OR_UNKNOWN_DATA
    c_drop = base.content.model_copy(update={"projects": [base.content.projects[1]]})
    p_rev_edit = plan_three_way_changes(
        baseline_a=base,
        current_b=b_mod,
        proposal_c=c_drop,
        revoked_entity_ids={base.content.projects[0].id},
    )
    assert p_rev_edit.status == "blocked"
    assert any(
        c.reason == ConflictReason.UNAUTHORIZED_OR_UNKNOWN_DATA for c in p_rev_edit.conflicts
    )

    # Incomplete inventory refuses to drop existing entity
    p_inc = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_drop,
        complete_inventory=False,
    )
    assert p_inc.status == "blocked"

    # Presentation redesigned & public_cv ownership branches
    base_pres = base.model_copy(update={"presentation_digests": {"src/App.tsx": _SHA_A}})
    cv_a = PortfolioPublicCV(artifact_id="cvpub_00a", sha256=_SHA_A, version="1.0.0")
    cv_b = PortfolioPublicCV(artifact_id="cvpub_00b", sha256=_SHA_B, version="1.1.0")
    cv_c = PortfolioPublicCV(artifact_id="cvpub_00c", sha256=f"sha256:{'c' * 64}", version="2.0.0")
    p_pres = plan_three_way_changes(
        baseline_a=base_pres.model_copy(
            update={
                "content": base.content.model_copy(update={"public_cv": cv_a}),
                "content_digest": base.content.model_copy(
                    update={"public_cv": cv_a}
                ).compute_digest(),
            }
        ),
        current_b=base.content.model_copy(update={"public_cv": cv_b}),
        proposal_c=base.content.model_copy(update={"public_cv": cv_c}),
        current_presentation_digests={"src/App.tsx": _SHA_B},
    )
    assert p_pres.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.PRESENTATION_REDESIGNED for c in p_pres.conflicts)
    assert any(c.reason == ConflictReason.MANUAL_CV_REPLACEMENT for c in p_pres.conflicts)

    p_cv_imm = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=base.content.model_copy(update={"public_cv": cv_c}),
        ownership_overrides={"public_cv": OwnershipPolicy.IMMUTABLE},
    )
    assert p_cv_imm.status == "blocked"
    p_cv_own = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=base.content.model_copy(update={"public_cv": cv_c}),
        ownership_overrides={"public_cv": OwnershipPolicy.OWNER_MANAGED},
    )
    assert p_cv_own.merged_content.public_cv == base.content.public_cv


# ---------------------------------------------------------------------------
# Group D: patching.py missing branches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_path", "allow", "expected_err"),
    [
        ("", {"a.json"}, "invalid_patch_path"),
        ("C:/x.json", {"C:/x.json"}, "windows_drive_path_rejected"),
        ("/abs.json", {"/abs.json"}, "absolute_patch_path_rejected"),
        ("../x.json", {"../x.json"}, "path_traversal_rejected"),
        (".git/config", {".git/config"}, "forbidden_repo_metadata_path"),
        ("package.json", {"package.json"}, "immutable_manifest_path_rejected"),
        ("src/App.tsx", {"src/App.tsx"}, "immutable_presentation_extension_rejected"),
        ("src/other.json", {"src/data.json"}, "path_not_in_allowlist"),
        ("src/DATA.json", {"src/data.json"}, "path_case_collision_rejected"),
    ],
)
def test_group_d_validate_safe_relative_content_path(
    raw_path: str, allow: set[str], expected_err: str
) -> None:
    ok, err = validate_safe_relative_content_path(raw_path, allowlisted_paths=allow)
    assert not ok and err == expected_err


def test_group_d_patching_blockers_and_apply_guards(tmp_path: Path) -> None:
    cfg = AdapterConfig()
    base = build_synthetic_portfolio_baseline()
    c_upd = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "Updated."}),
                base.content.projects[1],
            ]
        }
    )
    plan_ready = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_upd)
    plan_noop = plan_three_way_changes(
        baseline_a=base, current_b=base.content, proposal_c=base.content
    )
    own_dig = compute_ownership_policy_digest()

    assert (
        plan_content_patch(
            config=AdapterConfig(adapter_id="adp_other_v1"),
            baseline=base,
            change_plan=plan_ready,
            current_content_digest=base.content_digest,
            current_source_revision="",
            current_ownership_digest=_SHA_A,
        ).status
        == "blocked"
    )
    assert (
        plan_content_patch(
            config=cfg,
            baseline=base.model_copy(update={"content_digest": _SHA_A}),
            change_plan=plan_ready.model_copy(update={"plan_digest": _SHA_B}),
            current_content_digest=base.content_digest,
            current_source_revision="rev_2",
            current_ownership_digest=own_dig,
        ).status
        == "blocked"
    )
    pp_noop = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan_noop,
        current_content_digest=base.content_digest,
        current_source_revision="rev_2",
        current_ownership_digest=own_dig,
    )
    assert pp_noop.status == "no_op"
    assert (
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path, config=cfg, patch_plan=pp_noop, change_plan=plan_noop
        )
        == {}
    )

    pp_ready = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan_ready,
        current_content_digest=base.content_digest,
        current_source_revision="rev_2",
        current_ownership_digest=own_dig,
        current_file_digest=None,
        allow_create_new_file=True,
    )
    with pytest.raises(ValueError, match="non-ready"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=pp_ready.model_copy(update={"status": "blocked"}),
            change_plan=plan_ready,
        )
    with pytest.raises(ValueError, match="ready_to_apply"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=pp_ready.model_copy(update={"plan_digest": plan_noop.plan_digest}),
            change_plan=plan_noop,
        )
    with pytest.raises(ValueError, match="exactly one"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=pp_ready.model_copy(update={"operations": []}),
            change_plan=plan_ready,
        )
    with pytest.raises(ValueError, match="byte length mismatch"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=pp_ready.model_copy(
                update={
                    "operations": [
                        pp_ready.operations[0].model_copy(update={"content_bytes_len": 1})
                    ]
                }
            ),
            change_plan=plan_ready,
        )
    with pytest.raises(ValueError, match="payload digest mismatch"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=cfg,
            patch_plan=pp_ready.model_copy(
                update={
                    "operations": [pp_ready.operations[0].model_copy(update={"new_sha256": _SHA_A})]
                }
            ),
            change_plan=plan_ready,
        )

    # Unexpected existing file when expected_current_digest is None
    ex_dir = tmp_path / "existing"
    ex_file = ex_dir / DEFAULT_CONTENT_PATH
    ex_file.parent.mkdir(parents=True)
    ex_file.write_text("already here", encoding="utf-8")
    with pytest.raises(ValueError, match="Unexpected file"):
        apply_patch_in_isolated_dir(
            isolated_root=ex_dir, config=cfg, patch_plan=pp_ready, change_plan=plan_ready
        )

    # Symlink isolated root
    sym_iso = tmp_path / "sym_iso"
    sym_iso.symlink_to(ex_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink repository root"):
        apply_patch_in_isolated_dir(
            isolated_root=sym_iso, config=cfg, patch_plan=pp_ready, change_plan=plan_ready
        )

    # Oversized current target file (> 1024-byte valid AdapterConfig limit)
    oversized_bytes = ("x" * 2048).encode("utf-8")
    ex_file.write_bytes(oversized_bytes)
    real_sha = f"sha256:{hashlib.sha256(oversized_bytes).hexdigest()}"
    small_cfg = AdapterConfig(max_content_bytes=1024)
    pp_small = pp_ready.model_copy(
        update={
            "operations": [
                pp_ready.operations[0].model_copy(update={"expected_current_digest": real_sha})
            ]
        }
    )
    with pytest.raises(ValueError, match="byte limit"):
        apply_patch_in_isolated_dir(
            isolated_root=ex_dir, config=small_cfg, patch_plan=pp_small, change_plan=plan_ready
        )
    assert ex_file.read_bytes() == oversized_bytes


# ---------------------------------------------------------------------------
# Group E: service.py missing branches
# ---------------------------------------------------------------------------


def test_group_e_service_validation_and_reconcile_guards(tmp_path: Path) -> None:
    bad_c = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_s01",
                title="Secret /tmp/leak",
                summary="S",
                github_url="http://insecure.example.com",
            )
        ],
        certifications=[
            PortfolioCertification(
                id="cert_s01",
                title="C",
                issuer="G",
                verification_url="http://insecure.example.com",
                status="active",
            )
        ],
        public_cv=PortfolioPublicCV(
            artifact_id="cvpub_0s1",
            download_path="assets/other.pdf",
            sha256=_SHA_A,
        ),
    )
    ok, errs = validate_portfolio_content(bad_c, allowed_cv_download_path="assets/public_cv.pdf")
    assert not ok
    assert "secret_or_internal_id_leak" in errs
    assert "unsafe_project_github_url:proj_s01" in errs
    assert "unsafe_cert_url:cert_s01" in errs
    assert "unsafe_public_cv_path" in errs

    snap = build_synthetic_cv_snapshot()
    base = build_synthetic_portfolio_baseline()
    assert reconcile_portfolio_candidate(
        snapshot=snap,
        repo_root=tmp_path,
        baseline=base,
        evaluation_date=_EVAL,
        current_source_revision="   ",
    )[2] == ["missing_current_source_revision"]

    cp_nr, pp_nr, errs_nr = reconcile_portfolio_candidate(
        snapshot=snap,
        repo_root=tmp_path / "missing_repo",
        baseline=base,
        evaluation_date=_EVAL,
        current_source_revision="rev_1",
    )
    assert cp_nr is None and pp_nr is None and errs_nr[0].startswith("adapter_not_ready:")

    ready_repo = tmp_path / "ready_repo"
    rf = ready_repo / DEFAULT_CONTENT_PATH
    rf.parent.mkdir(parents=True)
    rf.write_text(base.content.canonical_json(), encoding="utf-8")
    cp_b, pp_b, errs_b = reconcile_portfolio_candidate(
        snapshot=snap,
        repo_root=ready_repo,
        baseline=base,
        evaluation_date=_EVAL,
        current_source_revision="rev_1",
        public_cv=PortfolioPublicCV(artifact_id="cvpub_0x1", sha256=_SHA_A),
    )
    assert cp_b is None and pp_b is None
    assert errs_b == ["public_cv_missing_render_authorization"]


def test_group_b_c_d_extra_branch_coverage(tmp_path: Path) -> None:
    # discovery.py: content file symlink & unreadable/missing root & valid extract
    sym_dir = tmp_path / "sym_content"
    cf = sym_dir / DEFAULT_CONTENT_PATH
    cf.parent.mkdir(parents=True)
    ext = tmp_path / "outside.json"
    ext.write_text('{"schema_version":"1.0.0"}', encoding="utf-8")
    cf.symlink_to(ext)
    assert discover_portfolio_adapter(sym_dir).status == AdapterStatus.INVALID_CONTENT

    # discovery.py: moved file search inside src/ ignores symlinks & finds moved JSON
    # merge.py: new entity with display_order/image_ref OWNER_MANAGED & existing SHARED_REVIEW
    base = build_synthetic_portfolio_baseline()
    c_new_proj = base.content.model_copy(
        update={
            "projects": [
                *base.content.projects,
                PortfolioProject(
                    id="proj_new02",
                    title="New Proj",
                    summary="Fresh project summary.",
                    image_ref="/images/auto.png",
                    display_order=1,
                ),
            ]
        }
    )
    p_new_proj = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_new_proj,
        owner_approved_shared=True,
    )
    added = next(p for p in p_new_proj.merged_content.projects if p.id == "proj_new02")
    assert added.image_ref is None
    assert added.display_order == 100

    # merge.py: existing field SHARED_REVIEW_REQUIRED without approval
    c_sum = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "Proposed summary."}),
                base.content.projects[1],
            ]
        }
    )
    p_sh_ex = plan_three_way_changes(
        baseline_a=base,
        current_b=base.content,
        proposal_c=c_sum,
        ownership_overrides={"projects.summary": OwnershipPolicy.SHARED_REVIEW},
        owner_approved_shared=False,
    )
    assert p_sh_ex.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.SHARED_REVIEW_REQUIRED for c in p_sh_ex.conflicts)

    # merge.py: existing field manual deletion preserved (A had image_ref, B cleared to None)
    b_del_img = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"image_ref": None}),
                base.content.projects[1],
            ]
        }
    )
    c_img = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"image_ref": "/images/new.png"}),
                base.content.projects[1],
            ]
        }
    )
    p_del = plan_three_way_changes(baseline_a=base, current_b=b_del_img, proposal_c=c_img)
    assert p_del.merged_content.projects[0].image_ref is None

    # patching.py: symlink ancestor inside isolated root rejected
    iso_dir = tmp_path / "iso_sym"
    iso_cf = iso_dir / DEFAULT_CONTENT_PATH
    iso_cf.parent.mkdir(parents=True)
    iso_cf.symlink_to(ext)
    plan_ready = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_sum)
    pp = plan_content_patch(
        config=AdapterConfig(),
        baseline=base,
        change_plan=plan_ready,
        current_content_digest=base.content_digest,
        current_source_revision="rev_sym",
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=f"sha256:{'a' * 64}",
    )
    with pytest.raises(ValueError, match="symlink"):
        apply_patch_in_isolated_dir(
            isolated_root=iso_dir,
            config=AdapterConfig(),
            patch_plan=pp,
            change_plan=plan_ready,
        )

    # patching.py: blocked change_plan & awaiting_approval change_plan
    assert (
        plan_content_patch(
            config=AdapterConfig(),
            baseline=base,
            change_plan=p_sh_ex,
            current_content_digest=base.content_digest,
            current_source_revision="rev_aw",
            current_ownership_digest=compute_ownership_policy_digest(),
            current_file_digest=f"sha256:{'a' * 64}",
        ).status
        == "blocked"
    )
    # patching.py: apply rejects merged_content digest mismatch
    with pytest.raises(ValueError, match="merged content digest mismatch"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=AdapterConfig(),
            patch_plan=pp,
            change_plan=plan_ready.model_copy(update={"merged_content": base.content}),
        )
    # patching.py: apply rejects tampered ChangePlan.plan_digest
    with pytest.raises(ValueError, match="digest does not match"):
        apply_patch_in_isolated_dir(
            isolated_root=tmp_path,
            config=AdapterConfig(),
            patch_plan=pp,
            change_plan=plan_ready.model_copy(update={"plan_digest": _SHA_B}),
        )


def test_fix001_discovery_preserves_presentation_diagnostics(tmp_path: Path) -> None:
    base = build_synthetic_portfolio_baseline()
    valid_json = base.content.canonical_json()
    valid_size = len(valid_json.encode("utf-8"))
    byte_limit = max(1024, valid_size)
    cfg = AdapterConfig(presentation_paths=["src/App.tsx"], max_content_bytes=byte_limit)
    oversized_presentation = "z" * (byte_limit + 1)

    assert len(valid_json.encode("utf-8")) <= cfg.max_content_bytes
    assert len(oversized_presentation.encode("utf-8")) > cfg.max_content_bytes

    # A. Oversized presentation + missing content -> both diagnostics survive
    d_miss = tmp_path / "pres_miss"
    a_miss = d_miss / "src" / "App.tsx"
    a_miss.parent.mkdir(parents=True)
    a_miss.write_text(oversized_presentation, encoding="utf-8")
    m_miss = discover_portfolio_adapter(d_miss, cfg)
    assert m_miss.status == AdapterStatus.MISSING_CONTENT_FILE
    assert m_miss.issues == ["presentation_file_unreadable_or_oversized", "content_file_not_found"]

    # B. Oversized presentation + valid bounded content -> warning remains visible
    d_valid = tmp_path / "pres_valid"
    a_valid = d_valid / "src" / "App.tsx"
    a_valid.parent.mkdir(parents=True)
    a_valid.write_text(oversized_presentation, encoding="utf-8")
    c_valid = d_valid / DEFAULT_CONTENT_PATH
    c_valid.parent.mkdir(parents=True)
    c_valid.write_text(valid_json, encoding="utf-8")
    m_valid = discover_portfolio_adapter(d_valid, cfg)
    assert m_valid.status == AdapterStatus.READY
    assert "presentation_file_unreadable_or_oversized" in m_valid.issues
    assert "src/App.tsx" not in m_valid.presentation_digests

    # C. Oversized presentation + invalid content -> both diagnostics survive
    d_inv = tmp_path / "pres_invalid"
    a_inv = d_inv / "src" / "App.tsx"
    a_inv.parent.mkdir(parents=True)
    a_inv.write_text(oversized_presentation, encoding="utf-8")
    c_inv = d_inv / DEFAULT_CONTENT_PATH
    c_inv.parent.mkdir(parents=True)
    c_inv.write_text(
        f'{{"schema_version":"{PORTFOLIO_SCHEMA_VERSION}","projects":"bad"}}',
        encoding="utf-8",
    )
    m_inv = discover_portfolio_adapter(d_inv, cfg)
    assert m_inv.status == AdapterStatus.INVALID_CONTENT
    assert m_inv.issues == [
        "presentation_file_unreadable_or_oversized",
        "content_schema_validation_failed",
    ]

    # D. Normal valid content + valid presentation -> ready with presentation digest
    d_ok = tmp_path / "pres_ok"
    a_ok = d_ok / "src" / "App.tsx"
    a_ok.parent.mkdir(parents=True)
    a_ok.write_text("export default function App() { return null; }", encoding="utf-8")
    c_ok = d_ok / DEFAULT_CONTENT_PATH
    c_ok.parent.mkdir(parents=True)
    c_ok.write_text(valid_json, encoding="utf-8")
    m_ok = discover_portfolio_adapter(d_ok, cfg)
    assert m_ok.status == AdapterStatus.READY
    assert m_ok.issues == []
    assert "src/App.tsx" in m_ok.presentation_digests

    # E. Oversized valid JSON + oversized presentation -> both diagnostics preserved
    oversized_json = valid_json + (" " * (byte_limit - valid_size + 1))
    assert len(oversized_json.encode("utf-8")) > cfg.max_content_bytes
    d_big = tmp_path / "pres_big_json"
    a_big = d_big / "src" / "App.tsx"
    a_big.parent.mkdir(parents=True)
    a_big.write_text(oversized_presentation, encoding="utf-8")
    c_big = d_big / DEFAULT_CONTENT_PATH
    c_big.parent.mkdir(parents=True)
    c_big.write_text(oversized_json, encoding="utf-8")
    m_big = discover_portfolio_adapter(d_big, cfg)
    assert m_big.status == AdapterStatus.INVALID_CONTENT
    assert m_big.issues == [
        "presentation_file_unreadable_or_oversized",
        "content_json_invalid_or_oversized",
    ]

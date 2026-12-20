"""Focused branch coverage tests for CV composition & eligibility (`PROMPT 011-C`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime

from careeros.cv.eligibility import (
    evaluate_certificate_status,
    evaluate_claim_eligibility,
    evaluate_project_eligibility,
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    is_record_eligible_for_audience,
    is_safe_https_url,
)
from careeros.cv.models import (
    CVAudience,
    CVGenerationRequest,
    CVSectionKind,
    CVTemplateConfig,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.intelligence.models import (
    OUTPUT_SCHEMA_VERSION,
    PROMPT_VERSION,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceProviderMetadata,
    ProviderKind,
)
from careeros.knowledge.entities import (
    AchievementRecord,
    ApprovalRecord,
    CompetitionRecord,
    EducationRecord,
    EvidenceRecord,
    ExperienceRecord,
    ProjectFeature,
    ProjectRecord,
    ResearchPublication,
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
from careeros.ranking.models import RankingResult


def _mk_appr(
    aid: str,
    dest: PublicationDestination,
    rec: StrictBaseModel,
    tid: str,
    ts: datetime,
    *,
    decision: str = "approved",
    archived: bool = False,
) -> ApprovalRecord:
    return ApprovalRecord(
        id=aid,
        destination=dest,
        target_id=tid,
        target_digest=record_content_digest(rec),
        decision=decision,
        approved_at=ts,
        approver="owner",
        archived=archived,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )


def test_eligibility_url_evidence_repo_and_approval_edge_branches() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    d_ev = f"sha256:{hashlib.sha256(b'el_edge').hexdigest()}"

    # Malformed / unsafe URLs (ValueError from urlparse, missing host, private IP, empty)
    assert is_safe_https_url(None) is False
    assert is_safe_https_url("https://[invalid-ipv6") is False
    assert is_safe_https_url("https:///no-host") is False
    assert is_safe_https_url("https://10.0.0.5/x") is False

    # Archived approval skipped during indexing; explicit denial blocks fallback
    arch_appr = _mk_appr(
        "appr_arch01",
        PublicationDestination.PUBLIC_CV,
        snap.projects[0],
        snap.projects[0].id,
        ts,
        archived=True,
    )
    indexed = index_approvals_by_target([arch_appr])
    assert indexed == {}

    ok_arch, _, r_arch = is_record_eligible_for_audience(
        snap.projects[0].model_copy(update={"archived": True}),
        record_id=snap.projects[0].id,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        archived=True,
        audience=CVAudience.PUBLIC,
        approvals_by_target=indexed,
    )
    assert ok_arch is False and (r_arch or "").startswith("archived:")

    ok_priv_for_pub, _, r_pub = is_record_eligible_for_audience(
        snap.projects[1],
        record_id=snap.projects[1].id,
        privacy_tier=PrivacyClassification.PRIVATE,
        archived=False,
        audience=CVAudience.PUBLIC,
        approvals_by_target=indexed,
    )
    assert ok_priv_for_pub is False and (r_pub or "").startswith("non_public_tier:")

    ok_miss_priv, _, r_mp = is_record_eligible_for_audience(
        snap.projects[1],
        record_id=snap.projects[1].id,
        privacy_tier=PrivacyClassification.PRIVATE,
        archived=False,
        audience=CVAudience.PRIVATE,
        approvals_by_target={},
    )
    assert ok_miss_priv is False and (r_mp or "").startswith("missing_or_stale_private_cv")

    # Evidence validity & audience tiering
    ev_stale = snap.evidence[0].model_copy(update={"is_current": False})
    ev_priv = snap.evidence[0].model_copy(
        update={"id": "ev_elpriv01", "privacy_tier": PrivacyClassification.PRIVATE}
    )
    ev_restr = snap.evidence[0].model_copy(
        update={"id": "ev_elrest01", "privacy_tier": PrivacyClassification.RESTRICTED}
    )
    assert is_evidence_eligible_for_audience(ev_stale, audience=CVAudience.PUBLIC) is False
    assert is_evidence_eligible_for_audience(ev_priv, audience=CVAudience.PUBLIC) is False
    assert is_evidence_eligible_for_audience(ev_priv, audience=CVAudience.PRIVATE) is True
    assert is_evidence_eligible_for_audience(ev_restr, audience=CVAudience.PRIVATE) is False

    # Owner-confirmed claim with no evidence_ids passes; missing-evidence claim fails
    clm_oc = VerifiedClaim(
        id="claim_oc01",
        entity_id="proj_cvpub01",
        text="Owner confirmed engineering milestone.",
        evidence_ids=[],
        verification_state=VerificationState.OWNER_CONFIRMED,
        owner_confirmed=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    oc_apprs = index_approvals_by_target(
        [_mk_appr("appr_oc01", PublicationDestination.PUBLIC_CV, clm_oc, clm_oc.id, ts)]
    )
    ok_oc, ev_oc, _ = evaluate_claim_eligibility(
        clm_oc,
        audience=CVAudience.PUBLIC,
        approvals_by_target=oc_apprs,
        evidence_by_id={},
    )
    assert ok_oc is True and ev_oc == []

    # Project with restricted repo for PRIVATE CV & project with unavailable repo
    restr_repo = snap.repositories[1].model_copy(
        update={"id": "repo_restr01", "privacy_tier": PrivacyClassification.RESTRICTED}
    )
    proj_restr = snap.projects[1].model_copy(
        update={"id": "proj_restr01", "repo_ids": ["repo_restr01"]}
    )
    proj_unavail = snap.projects[0].model_copy(
        update={"id": "proj_unav01", "repo_ids": ["repo_missing99"]}
    )
    p_apprs = index_approvals_by_target(
        [
            _mk_appr("appr_pr01", PublicationDestination.PRIVATE_CV, proj_restr, proj_restr.id, ts),
            _mk_appr(
                "appr_pu01", PublicationDestination.PUBLIC_CV, proj_unavail, proj_unavail.id, ts
            ),
        ]
    )
    ok_pr, _, _, r_pr = evaluate_project_eligibility(
        proj_restr,
        snapshot=snap,
        audience=CVAudience.PRIVATE,
        approvals_by_target=p_apprs,
        repos_by_id={"repo_restr01": restr_repo},
        evidence_by_id={e.id: e for e in snap.evidence},
    )
    assert ok_pr is False and (r_pr or "").startswith("restricted_repository:")

    ok_pu, _, _, r_pu = evaluate_project_eligibility(
        proj_unavail,
        snapshot=snap,
        audience=CVAudience.PUBLIC,
        approvals_by_target=p_apprs,
        repos_by_id={r.id: r for r in snap.repositories},
        evidence_by_id={e.id: e for e in snap.evidence},
    )
    assert ok_pu is False and (r_pu or "").startswith("unavailable_repository:")

    # Certificate with ineligible evidence fails closed
    ev_bad = EvidenceRecord(
        id="ev_cbad01",
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="C_bad01",
        source_digest=d_ev,
        observed_at=ts,
        extraction_method="synthetic",
        verification_state=VerificationState.REVOKED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    cert_bad_ev = snap.certifications[0].model_copy(
        update={"id": "cert_bev01", "evidence_ids": ["ev_cbad01"]}
    )
    c_apprs = index_approvals_by_target(
        [_mk_appr("appr_cb01", PublicationDestination.PUBLIC_CV, cert_bad_ev, cert_bad_ev.id, ts)]
    )
    ok_cb, _, _, r_cb = evaluate_certificate_status(
        cert_bad_ev,
        audience=CVAudience.PUBLIC,
        approvals_by_target=c_apprs,
        evidence_by_id={"ev_cbad01": ev_bad},
        reference_date=ts.date(),
        allow_expired=False,
    )
    assert ok_cb is False and (r_cb or "").startswith("invalid_certificate_evidence:")


def test_composition_ranking_hidden_skills_features_and_unauthorized_sections() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    # Extra records exercising unauthorized/archived/fallback paths across all sections
    sk_arch = SkillRecord(
        id="skill_arch01",
        name="OldLang",
        category="language",
        archived=True,
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    sk_noappr = SkillRecord(
        id="skill_noap01",
        name="NoApprLang",
        category="language",
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    edu_unauth = EducationRecord(
        id="edu_unauth01",
        institution="Unauth School",
        degree="M.S.",
        start_date=date(2025, 9, 1),
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    exp_locked_unauth = ExperienceRecord(
        id="exp_lck01",
        organization="Secret Org",
        role="Engineer",
        start_date=date(2025, 1, 1),
        employment_type="internship",
        bullets=["Locked private work"],
        locked=True,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    ach_unauth = AchievementRecord(
        id="ach_un01",
        title="Private Award",
        achieved_date=date(2026, 1, 1),
        issuer="Org",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    comp_unauth = CompetitionRecord(
        id="comp_un01",
        event_name="Private Hack",
        event_date=date(2026, 2, 1),
        placement="Top 5",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    pub_unauth = ResearchPublication(
        id="pub_un01",
        title="Private Paper",
        venue="Internal",
        year=2026,
        authors=["Alex"],
        status="preprint",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    proj_nobul = ProjectRecord(
        id="proj_nobul01",
        title="No Bullet Project",
        repo_ids=["repo_cvpub01"],
        skill_ids=["skill_arch01", "skill_noap01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    feat_unver = ProjectFeature(
        id="feat_unv01",
        project_id="proj_nobul01",
        name="Unverified feature",
        evidence_ids=["ev_cvpub01"],
        verified=False,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    feat_noappr = ProjectFeature(
        id="feat_nap01",
        project_id="proj_nobul01",
        name="Unapproved feature",
        evidence_ids=["ev_cvpub01"],
        verified=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    feat_badev = ProjectFeature(
        id="feat_bev01",
        project_id="proj_nobul01",
        name="Bad evidence feature",
        evidence_ids=["ev_cvpriv01"],
        verified=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    feat_ok = ProjectFeature(
        id="feat_okp01",
        project_id="proj_nobul01",
        name="Verified approved feature",
        evidence_ids=["ev_cvpub01"],
        verified=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    extra_apprs = [
        _mk_appr("appr_pnb01", PublicationDestination.PUBLIC_CV, proj_nobul, proj_nobul.id, ts),
        _mk_appr("appr_fbev01", PublicationDestination.PUBLIC_CV, feat_badev, feat_badev.id, ts),
        _mk_appr("appr_fokp01", PublicationDestination.PUBLIC_CV, feat_ok, feat_ok.id, ts),
    ]
    snap_mix = snap.model_copy(
        update={
            "skills": [*snap.skills, sk_arch, sk_noappr],
            "educations": [*snap.educations, edu_unauth],
            "experiences": [exp_locked_unauth],
            "achievements": [ach_unauth],
            "competitions": [comp_unauth],
            "publications": [pub_unauth],
            "projects": [*snap.projects, proj_nobul],
            "project_features": [feat_unver, feat_noappr, feat_badev, feat_ok],
            "approvals": [*snap.approvals, *extra_apprs],
        }
    )

    # Ranking with unknown ID, duplicate ID, and eligible ID + locked unauth experience blocks
    rank = RankingResult(
        snapshot_digest=snap_mix.compute_digest(),
        policy_digest=f"sha256:{'a' * 64}",
        destination=PublicationDestination.PUBLIC_CV,
        evaluated_at=ts,
        selected_featured_ids=["proj_cvpub01", "proj_unknown99"],
        eligible_ranked_ids=["proj_cvpub01", "proj_nobul01"],
    )
    res_blk = generate_cv_candidate(
        snap_mix,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        ranking_result=rank,
    )
    assert res_blk.status == "blocked"
    assert "unauthorized_locked_experience:exp_lck01" in res_blk.blockers

    # Remove locked unauth exp and verify optional hidden section + partial section_order + dup fact
    snap_ok = snap_mix.model_copy(update={"experiences": []})
    rank_ok = rank.model_copy(update={"snapshot_digest": snap_ok.compute_digest()})
    g_dup = GroundedInferenceResult(
        validated_claims=[
            CandidateAssertion(
                assertion_id="asrt_no_tgt",
                kind="career_bullet",
                subject_id=None,
                target_project_id=None,
                fact_type="general_claim",
                text="No target project.",
                evidence_ids=["ev_cvpub01"],
            ),
            CandidateAssertion(
                assertion_id="asrt_dup_txt",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="Deterministic Career Pipeline",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Implemented Deterministic Career Pipeline using Python.",
                evidence_ids=["ev_cvpub01"],
                technologies=["Python"],
            ),
        ],
        metadata=InferenceProviderMetadata(
            provider=ProviderKind.DETERMINISTIC,
            model="deterministic-v1",
            prompt_version=PROMPT_VERSION,
            output_schema_version=OUTPUT_SCHEMA_VERSION,
            used_fallback=True,
        ),
        fingerprint=f"sha256:{'b' * 64}",
    )
    res_ok = generate_cv_candidate(
        snap_ok,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC,
            template=CVTemplateConfig(
                section_order=[CVSectionKind.EDUCATION],
                hidden_sections=[CVSectionKind.CERTIFICATIONS],
            ),
            generated_at=ts,
        ),
        ranking_result=rank_ok,
        grounded_results=[g_dup, g_dup],
    )
    assert res_ok.status == "ready" and res_ok.document is not None
    assert all(s.section != CVSectionKind.CERTIFICATIONS for s in res_ok.document.sections)
    # Remaining sections outside preferred section_order are appended deterministically
    assert res_ok.document.sections[0].section == CVSectionKind.EDUCATION
    assert any(s.section == CVSectionKind.PROJECTS for s in res_ok.document.sections[1:])
    excl = res_ok.document.quarantined_or_excluded_reasons
    assert "non_public_tier:edu_unauth01" in excl
    assert "non_public_tier:ach_un01" in excl
    assert "non_public_tier:comp_un01" in excl
    assert "non_public_tier:pub_un01" in excl
    assert "ineligible_feature_evidence:feat_bev01" in excl
    proj_sec = next(s for s in res_ok.document.sections if s.section == CVSectionKind.PROJECTS)
    nobul_ent = next(e for e in proj_sec.entries if e.entry_id == "ent_proj_nobul01")
    assert any(b.source_entity_id == "proj_nobul01" for b in nobul_ent.bullets)

"""Group C tests: independent claim grounding and final CV semantic validation."""

from __future__ import annotations

from datetime import UTC, date, datetime

from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.render_models import CVRenderResult
from careeros.cv.render_pdf import load_packaged_typst_template
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import strip_to_renderer_safe
from careeros.knowledge.entities import ApprovalRecord, EvidenceRecord, VerifiedClaim
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.portfolio.models import PortfolioContent, PortfolioProject, PortfolioSkill
from careeros.qa.grounding import run_claim_grounding_gate, run_final_cv_gate
from careeros.qa.models import QACandidateIntent, QAGateStatus

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"


def _build_valid_public_cv() -> tuple[object, object]:
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(include_public_emails=["public@example.dev"]),
        generated_at=_TS,
    )
    res = generate_cv_candidate(snap, req, owner_contact_policy=req.contact_policy)
    assert res.status == "ready" and res.document is not None
    return snap, res.document


def test_grounded_public_cv_and_final_cv_gate_pass() -> None:
    snap, doc = _build_valid_public_cv()
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    g_ground = run_claim_grounding_gate(snap, cv_document=doc)
    assert g_ground.status == QAGateStatus.PASS
    g_cv = run_final_cv_gate(snap, cv_document=doc, template=CVTemplateConfig())
    assert g_cv.status == QAGateStatus.PASS
    assert (
        run_final_cv_gate(snap, cv_document=None, intent=QACandidateIntent.PORTFOLIO_ONLY).status
        == QAGateStatus.PASS
    )
    assert (
        "cv_document_missing_for_release"
        in run_final_cv_gate(
            snap, cv_document=None, intent=QACandidateIntent.CV_RELEASE
        ).finding_codes
    )


def test_cv_grounding_blocks_missing_stale_disputed_and_unauthorized_claims() -> None:
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    proj_sec = next(s for s in doc.sections if s.entries and s.entries[0].bullets)
    ent = proj_sec.entries[0]
    bul = ent.bullets[0]

    # Ungrounded bullet without claim_ids
    no_claim_doc = doc.model_copy(
        update={
            "sections": [
                s.model_copy(
                    update={
                        "entries": [
                            e.model_copy(
                                update={
                                    "bullets": [
                                        b.model_copy(update={"claim_ids": []})
                                        if b.bullet_id == bul.bullet_id
                                        else b
                                        for b in e.bullets
                                    ]
                                }
                            )
                            if e.entry_id == ent.entry_id
                            else e
                            for e in s.entries
                        ]
                    }
                )
                if s.section == proj_sec.section
                else s
                for s in doc.sections
            ]
        }
    )
    assert (
        "ungrounded_cv_bullet"
        in run_claim_grounding_gate(snap, cv_document=no_claim_doc).finding_codes
    )

    # Disputed / wrong-subject / archived evidence / missing approval
    snap_bad_ev = snap.model_copy(
        update={
            "evidence": [
                EvidenceRecord(
                    **{
                        **e.model_dump(),
                        "is_current": False,
                    }
                )
                for e in snap.evidence
            ]
        }
    )
    assert (
        "invalid_claim_evidence"
        in run_claim_grounding_gate(snap_bad_ev, cv_document=doc).finding_codes
    )

    claim_dis = VerifiedClaim(
        id=snap.claims[0].id,
        entity_id="proj_other01",
        text="Unsupported metric 999%",
        verification_state=VerificationState.DISPUTED,
        owner_confirmed=True,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    snap_bad_cl = snap.model_copy(update={"claims": [claim_dis, *snap.claims[1:]]})
    codes = run_claim_grounding_gate(snap_bad_cl, cv_document=doc).finding_codes
    assert "disallowed_claim_state" in codes
    assert "unauthorized_public_cv_claim" in codes

    # Missing claim in snapshot
    snap_empty_cl = snap.model_copy(update={"claims": []})
    assert (
        "missing_or_archived_claim"
        in run_claim_grounding_gate(snap_empty_cl, cv_document=doc).finding_codes
    )


def test_portfolio_grounding_blocks_unsupported_highlights_and_skills() -> None:
    snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    snap_ok = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                ApprovalRecord(
                    id="appr_gclm1",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=_TS,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=_TS,
                    updated_at=_TS,
                ),
            ]
        }
    )
    port_bad = PortfolioContent(
        projects=[
            PortfolioProject(
                id=pub_proj.id,
                title=pub_proj.title,
                summary="Summary",
                highlights=["Fabricated 10x speedup"],
            ),
            PortfolioProject(id="proj_ghost01", title="Ghost", summary="S"),
        ],
        skills=[
            PortfolioSkill(id="skill_ghost01", name="Ghost", category="language"),
        ],
    )
    res = run_claim_grounding_gate(snap_ok, portfolio_content=port_bad)
    assert res.status == QAGateStatus.FAIL
    assert "unsupported_portfolio_highlight" in res.finding_codes
    assert "retained_project_missing_in_snapshot" in res.finding_codes
    assert "retained_skill_missing_in_snapshot" in res.finding_codes


def test_final_cv_gate_catches_stale_snapshot_and_render_mismatch() -> None:
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    stale_doc = doc.model_copy(
        update={
            "snapshot_digest": _SHA_A,
            "destination": PublicationDestination.PRIVATE_CV,
        }
    )
    bad_render = CVRenderResult(
        status="rendered",
        audience=CVAudience.PRIVATE,
        destination=PublicationDestination.PUBLIC_CV,
        template_id="tmpl_ats_neutral_v1",
        template_version="1.0.0",
        template_digest=_SHA_B,
        final_semantic_digest=_SHA_A,
        rendered_at=_TS,
    )
    res = run_final_cv_gate(
        snap,
        cv_document=stale_doc,
        template=CVTemplateConfig(),
        render_result=bad_render,
    )
    assert res.status == QAGateStatus.FAIL
    for code in (
        "cv_stale_snapshot_digest",
        "cv_destination_mismatch",
        "cv_render_audience_mismatch",
        "cv_render_destination_mismatch",
        "cv_template_config_digest_missing",
        "cv_template_resource_digest_mismatch",
        "cv_final_semantic_digest_mismatch",
    ):
        assert code in res.finding_codes
    assert date(2026, 12, 21).year == 2026
    assert EvidenceSourceType.GITHUB_REPOSITORY.value == "github_repository"
    assert ContributionScope.INDIVIDUAL_CONTRIBUTION.value == "individual_contribution"


def test_grounding_coverage_branches_and_matching_render() -> None:
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    tmpl = CVTemplateConfig()
    _, res_sha = load_packaged_typst_template()
    orig_view = strip_to_renderer_safe(doc)
    matching_render = CVRenderResult(
        status="rendered",
        audience=doc.audience,
        destination=doc.destination,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=res_sha,
        template_config_digest=tmpl.template_digest(),
        final_semantic_digest=doc.compute_semantic_digest(),
        final_content_digest=orig_view.content_digest,
        final_projection_digest=orig_view.compute_projection_digest(),
        rendered_at=_TS,
    )
    assert (
        run_final_cv_gate(
            snap,
            cv_document=doc,
            template=tmpl,
            render_result=matching_render,
            expected_template_resource_digest=res_sha,
        ).status
        == QAGateStatus.PASS
    )

    # Forged render digest AND matching forged expected digest MUST BOTH fail (FIX-004)
    forged_sha = f"sha256:{'f' * 64}"
    forged_render = matching_render.model_copy(
        update={
            "template_digest": forged_sha,
            "final_content_digest": None,
            "final_projection_digest": None,
        }
    )
    forged_codes = run_final_cv_gate(
        snap,
        cv_document=doc,
        template=tmpl,
        render_result=forged_render,
        expected_template_resource_digest=forged_sha,
    ).finding_codes
    assert "cv_template_resource_digest_mismatch" in forged_codes
    assert "cv_template_resource_constraint_mismatch" in forged_codes
    assert "cv_missing_final_content_digest" in forged_codes
    assert "cv_missing_final_projection_digest" in forged_codes

    # Group D: config/resource digest substitution, identity mismatch & missing final digest
    sub_render = matching_render.model_copy(
        update={
            "template_digest": tmpl.template_digest(),
            "template_config_digest": forged_sha,
            "template_version": "9.9.9",
            "final_semantic_digest": None,
        }
    )
    sub_codes = run_final_cv_gate(
        snap,
        cv_document=doc,
        template=tmpl,
        render_result=sub_render,
        expected_template_resource_digest=res_sha,
    ).finding_codes
    assert "cv_template_identity_mismatch" in sub_codes
    assert "cv_template_config_digest_mismatch" in sub_codes
    assert "cv_template_resource_digest_mismatch" in sub_codes
    assert "cv_missing_final_semantic_digest" in sub_codes

    # Group C: mutated cv_view bullet with unchanged content_digest MUST be rejected (QA-F09)
    mut_sections = list(orig_view.sections)
    first_sec = mut_sections[0]
    first_ent = first_sec.entries[0]
    mut_ent = first_ent.model_copy(update={"title": "Fabricated Title Override"})
    mut_sec = first_sec.model_copy(update={"entries": [mut_ent, *first_sec.entries[1:]]})
    mut_view = orig_view.model_copy(update={"sections": [mut_sec, *mut_sections[1:]]})
    assert mut_view.content_digest == orig_view.content_digest
    mut_codes = run_final_cv_gate(snap, cv_document=doc, cv_view=mut_view).finding_codes
    assert "cv_view_projection_mismatch" in mut_codes

    # Claim with empty evidence and owner_confirmed=False via model_construct
    c0 = snap.claims[0]
    unconf_claim = VerifiedClaim.model_construct(
        **{**c0.model_dump(mode="python"), "evidence_ids": [], "owner_confirmed": False}
    )
    snap_unconf = snap.model_copy(update={"claims": [unconf_claim, *snap.claims[1:]]})
    assert (
        "unconfirmed_claim_without_evidence"
        in run_claim_grounding_gate(snap_unconf, cv_document=doc).finding_codes
    )

    # Portfolio grounding: disallowed claim, private claim, unapproved claim, stale evidence,
    # and approved skill with valid public evidence vs skill without valid public evidence.
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    ev_stale = EvidenceRecord(**{**snap.evidence[0].model_dump(), "is_current": False})
    cl_dis = pub_claim.model_copy(
        update={"id": "claim_qadis1", "verification_state": VerificationState.DISPUTED}
    )
    cl_priv = pub_claim.model_copy(
        update={"id": "claim_qaprv1", "privacy_tier": PrivacyClassification.PRIVATE}
    )
    cl_noap = pub_claim.model_copy(update={"id": "claim_qanoa1"})
    cl_stale = pub_claim.model_copy(update={"id": "claim_qastl1", "evidence_ids": [ev_stale.id]})
    snap_mix = snap.model_copy(
        update={
            "evidence": [ev_stale, *snap.evidence[1:]],
            "claims": [cl_dis, cl_priv, cl_noap, cl_stale],
        }
    )
    port_mix = PortfolioContent(
        projects=[
            PortfolioProject(
                id=pub_proj.id,
                title=pub_proj.title,
                summary="Summary",
                highlights=[pub_claim.text],
            )
        ],
        skills=[PortfolioSkill(id="skill_cvpy01", name="Python", category="language")],
    )
    mix_res = run_claim_grounding_gate(snap_mix, portfolio_content=port_mix)
    assert "unsupported_portfolio_highlight" in mix_res.finding_codes
    assert "unsupported_portfolio_skill" in mix_res.finding_codes

    # Valid approved skill with current public evidence passes grounding
    assert (
        run_claim_grounding_gate(
            snap,
            portfolio_content=PortfolioContent(
                skills=[PortfolioSkill(id="skill_cvpy01", name="Python", category="language")]
            ),
        ).status
        == QAGateStatus.PASS
    )


def test_group_a_cv_bullet_text_tampering_blocked() -> None:
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    proj_sec = next(s for s in doc.sections if s.entries and s.entries[0].bullets)
    ent = proj_sec.entries[0]
    bul = ent.bullets[0]

    for tampered_text in (
        f"{bul.text} — increased revenue by 500%",
        f"Did not {bul.text.lower()}",
        "Completely unrelated fabricated claim with valid ID",
    ):
        mut_doc = doc.model_copy(
            update={
                "sections": [
                    s.model_copy(
                        update={
                            "entries": [
                                e.model_copy(
                                    update={
                                        "bullets": [
                                            b.model_copy(update={"text": tampered_text})
                                            if b.bullet_id == bul.bullet_id
                                            else b
                                            for b in e.bullets
                                        ]
                                    }
                                )
                                if e.entry_id == ent.entry_id
                                else e
                                for e in s.entries
                            ]
                        }
                    )
                    if s.section == proj_sec.section
                    else s
                    for s in doc.sections
                ]
            }
        )
        res = run_claim_grounding_gate(snap, cv_document=mut_doc)
        assert res.status == QAGateStatus.FAIL
        assert "cv_bullet_text_ungrounded" in res.finding_codes
        assert tampered_text not in res.model_dump_json()


def test_group_b_cv_entry_field_tampering_blocked() -> None:
    from careeros.cv.models import CVContentDocument, CVSectionKind
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)

    # Tamper project title, description, tag, and URL
    mut_sections = []
    for sec in doc.sections:
        if sec.section == CVSectionKind.PROJECTS:
            e0 = sec.entries[0]
            mut_e = e0.model_copy(
                update={
                    "title": "Tampered Project Title",
                    "description": "Fabricated project description",
                    "tags": [*e0.tags, "RustFabricated"],
                    "url": "https://evil.example/fake",
                }
            )
            mut_sections.append(sec.model_copy(update={"entries": [mut_e, *sec.entries[1:]]}))
        elif sec.section == CVSectionKind.EDUCATION:
            e0 = sec.entries[0]
            mut_e = e0.model_copy(
                update={"title": "PhD in Magic", "tags": [*e0.tags, "Alchemy 101"]}
            )
            mut_sections.append(sec.model_copy(update={"entries": [mut_e, *sec.entries[1:]]}))
        elif sec.section == CVSectionKind.SKILLS:
            e0 = sec.entries[0]
            mut_e = e0.model_copy(update={"title": "WrongHeading", "tags": ["UnbackedSkill"]})
            mut_sections.append(sec.model_copy(update={"entries": [mut_e, *sec.entries[1:]]}))
        else:
            mut_sections.append(sec)

    res = run_claim_grounding_gate(
        snap, cv_document=doc.model_copy(update={"sections": mut_sections})
    )
    assert res.status == QAGateStatus.FAIL
    for code in ("cv_entry_field_mismatch", "cv_entry_tag_ungrounded", "cv_entry_url_ungrounded"):
        assert code in res.finding_codes


def test_group_c_portfolio_full_entity_grounding_blocked() -> None:
    from careeros.portfolio.models import (
        PortfolioAchievement,
        PortfolioCertification,
        PortfolioEducation,
    )

    snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    snap_ok = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                ApprovalRecord(
                    id="appr_gproj1",
                    target_id=pub_proj.id,
                    target_digest=record_content_digest(pub_proj),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=_TS,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=_TS,
                    updated_at=_TS,
                ),
                ApprovalRecord(
                    id="appr_gclm2",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=_TS,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=_TS,
                    updated_at=_TS,
                ),
            ]
        }
    )
    port_tampered = PortfolioContent(
        projects=[
            PortfolioProject(
                id=pub_proj.id,
                title="Tampered Title",
                summary="Fabricated summary",
                highlights=[pub_claim.text],
                technologies=["UnapprovedTech"],
                github_url="https://evil.example/repo",
                demo_url="https://evil.example/demo",
            )
        ],
        skills=[PortfolioSkill(id="skill_cvpy01", name="WrongSkill", category="wrong")],
        certifications=[
            PortfolioCertification(
                id="cert_missing1",
                title="Fake Cert",
                issuer="Fake Issuer",
            )
        ],
        achievements=[
            PortfolioAchievement(id="ach_missing1", title="Fake Award", year=2025),
        ],
        educations=[
            PortfolioEducation(
                id="edu_missing1",
                institution="Fake U",
                program="Fake Degree",
                date_range="2020–2024",
            )
        ],
    )
    res = run_claim_grounding_gate(snap_ok, portfolio_content=port_tampered)
    assert res.status == QAGateStatus.FAIL
    for code in (
        "portfolio_project_field_mismatch",
        "unsupported_portfolio_summary",
        "unsupported_portfolio_technology",
        "unsupported_portfolio_url",
        "portfolio_skill_field_mismatch",
        "retained_certification_missing_in_snapshot",
        "retained_achievement_missing_in_snapshot",
        "retained_education_missing_in_snapshot",
    ):
        assert code in res.finding_codes

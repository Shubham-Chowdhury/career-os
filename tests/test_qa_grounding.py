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


def _build_rich_grounding_fixtures() -> dict[str, object]:
    """Build clean additive positive-control snapshot & matching CV sections (no drops)."""
    from careeros.cv.models import CVBullet, CVContentDocument, CVEntry, CVSection, CVSectionKind
    from careeros.knowledge.entities import (
        AchievementRecord,
        CertificationRecord,
        CompetitionRecord,
        ExperienceRecord,
        ResearchPublication,
    )
    from careeros.knowledge.snapshot import KnowledgeSnapshot
    from careeros.models.common import StrictBaseModel

    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)

    exp = ExperienceRecord(
        id="exp_qa01",
        organization="Acme Labs",
        role="ML Intern",
        start_date=date(2025, 6, 1),
        end_date=date(2025, 8, 31),
        employment_type="internship",
        bullets=["Built reproducible eval suite."],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert = CertificationRecord(
        id="cert_qa01",
        title="Cloud Security Cert",
        issuer="Cloud Org",
        issue_date=date(2026, 1, 15),
        verification_url="https://certs.example.org/qa01",
        verification_state=VerificationState.ISSUER_VERIFIED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    ach = AchievementRecord(
        id="ach_qa01",
        title="Dean List Award",
        achieved_date=date(2026, 5, 1),
        issuer="SIT",
        description="Top 5% academic standing.",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    comp = CompetitionRecord(
        id="comp_qa01",
        event_name="Global Hack",
        event_date=date(2026, 3, 10),
        placement="1st Place",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    pub = ResearchPublication(
        id="pub_qa01",
        title="Deterministic QA Pipelines",
        venue="Systems Workshop",
        year=2026,
        authors=["Alex Mercer"],
        doi_or_url="https://doi.example.org/10.1000/qa01",
        status="published",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    edu = snap.educations[0]

    def _appr(
        aid: str, rec: StrictBaseModel, tid: str, dest: PublicationDestination
    ) -> ApprovalRecord:
        return ApprovalRecord(
            id=aid,
            target_id=tid,
            target_digest=record_content_digest(rec),
            destination=dest,
            decision="approved",
            approved_at=_TS,
            approver="owner",
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=_TS,
            updated_at=_TS,
        )

    rich_snap = KnowledgeSnapshot.model_validate(
        {
            **snap.model_dump(mode="python"),
            "experiences": [*snap.experiences, exp],
            "certifications": [*snap.certifications, cert],
            "achievements": [*snap.achievements, ach],
            "competitions": [*snap.competitions, comp],
            "publications": [*snap.publications, pub],
            "approvals": [
                *snap.approvals,
                _appr("appr_qacvct1", cert, cert.id, PublicationDestination.PUBLIC_CV),
                _appr("appr_qaptct1", cert, cert.id, PublicationDestination.PUBLIC_PORTFOLIO),
                _appr("appr_qaptac1", ach, ach.id, PublicationDestination.PUBLIC_PORTFOLIO),
                _appr("appr_qapted1", edu, edu.id, PublicationDestination.PUBLIC_PORTFOLIO),
            ],
        }
    )

    cert_entry = CVEntry(
        entry_id="ent_crtok1",
        section=CVSectionKind.CERTIFICATIONS,
        title=cert.title,
        subtitle=cert.issuer,
        date_range="2026-01-15",
        url=cert.verification_url,
        source_entity_id=cert.id,
        selection_reason="verified_certificate",
    )
    merged_sections: list[CVSection] = []
    cert_merged = False
    for sec in doc.sections:
        if sec.section == CVSectionKind.CERTIFICATIONS:
            merged_sections.append(sec.model_copy(update={"entries": [*sec.entries, cert_entry]}))
            cert_merged = True
        else:
            merged_sections.append(sec)
    if not cert_merged:
        merged_sections.append(
            CVSection(
                section=CVSectionKind.CERTIFICATIONS,
                heading="Certifications",
                entries=[cert_entry],
            )
        )
    merged_sections.extend(
        [
            CVSection(
                section=CVSectionKind.EXPERIENCE,
                heading="Experience",
                entries=[
                    CVEntry(
                        entry_id="ent_expok1",
                        section=CVSectionKind.EXPERIENCE,
                        title=exp.role,
                        subtitle=exp.organization,
                        date_range="2025-06-01 - 2025-08-31",
                        source_entity_id=exp.id,
                        bullets=[
                            CVBullet(
                                bullet_id="bul_expok1",
                                text="Built reproducible eval suite.",
                                source_entity_id=exp.id,
                                selection_reason="verified_experience",
                            )
                        ],
                        selection_reason="verified_experience",
                    )
                ],
            ),
            CVSection(
                section=CVSectionKind.ACHIEVEMENTS,
                heading="Achievements",
                entries=[
                    CVEntry(
                        entry_id="ent_achok1",
                        section=CVSectionKind.ACHIEVEMENTS,
                        title=ach.title,
                        subtitle=ach.issuer,
                        date_range="2026-05-01",
                        description=ach.description,
                        source_entity_id=ach.id,
                        selection_reason="verified_achievement",
                    )
                ],
            ),
            CVSection(
                section=CVSectionKind.COMPETITIONS,
                heading="Competitions",
                entries=[
                    CVEntry(
                        entry_id="ent_cmpok1",
                        section=CVSectionKind.COMPETITIONS,
                        title=comp.event_name,
                        subtitle=comp.placement,
                        date_range="2026-03-10",
                        source_entity_id=comp.id,
                        selection_reason="verified_competition",
                    )
                ],
            ),
            CVSection(
                section=CVSectionKind.PUBLICATIONS,
                heading="Publications",
                entries=[
                    CVEntry(
                        entry_id="ent_pubok1",
                        section=CVSectionKind.PUBLICATIONS,
                        title=pub.title,
                        subtitle=pub.venue,
                        date_range="2026",
                        url=pub.doi_or_url,
                        source_entity_id=pub.id,
                        selection_reason="verified_publication",
                    )
                ],
            ),
        ]
    )
    rich_doc = doc.model_copy(update={"sections": merged_sections})
    return {
        "snap": snap,
        "doc": doc,
        "rich_snap": rich_snap,
        "rich_doc": rich_doc,
        "exp": exp,
        "cert": cert,
        "ach": ach,
        "comp": comp,
        "pub": pub,
        "edu": edu,
    }


def test_group_abcd_positive_controls_all_cv_sections() -> None:
    from careeros.cv.models import CVContentDocument
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    fx = _build_rich_grounding_fixtures()
    rich_snap = fx["rich_snap"]
    rich_doc = fx["rich_doc"]
    assert isinstance(rich_snap, KnowledgeSnapshot)
    assert isinstance(rich_doc, CVContentDocument)
    ok_cv = run_claim_grounding_gate(rich_snap, cv_document=rich_doc)
    assert ok_cv.status == QAGateStatus.PASS, ok_cv.finding_codes


def test_group_a_project_repo_edu_skill_negative_controls() -> None:
    from careeros.cv.models import CVBullet, CVContentDocument, CVEntry, CVSection, CVSectionKind
    from careeros.knowledge.entities import RepositoryRecord
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    fx = _build_rich_grounding_fixtures()
    rich_snap = fx["rich_snap"]
    doc = fx["doc"]
    assert isinstance(rich_snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)

    priv_repo = RepositoryRecord(
        id="repo_qapriv1",
        github_node_id="R_qapriv1",
        name="private-repo",
        visibility="private",
        default_branch="main",
        url="https://github.com/example-synth/private-repo",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    arch_repo = RepositoryRecord(
        id="repo_qaarch1",
        github_node_id="R_qaarch1",
        name="archived-repo",
        visibility="public",
        default_branch="main",
        url="https://github.com/example-synth/archived-repo",
        availability_status="archived",
        archived=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    no_url_repo = RepositoryRecord(
        id="repo_qanour1",
        github_node_id="R_qanour1",
        name="no-url-repo",
        visibility="public",
        default_branch="main",
        url=None,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=_TS,
        updated_at=_TS,
    )
    proj_pub = next(p for p in rich_snap.projects if p.id == "proj_cvpub01")
    proj_neg = proj_pub.model_copy(
        update={"repo_ids": [*proj_pub.repo_ids, priv_repo.id, arch_repo.id, no_url_repo.id]}
    )
    neg_snap = KnowledgeSnapshot.model_validate(
        {
            **rich_snap.model_dump(mode="python"),
            "repositories": [*rich_snap.repositories, priv_repo, arch_repo, no_url_repo],
            "projects": [proj_neg, *[p for p in rich_snap.projects if p.id != proj_pub.id]],
        }
    )
    bad_sections = [
        CVSection(
            section=CVSectionKind.PROJECTS,
            heading="Projects",
            entries=[
                CVEntry(
                    entry_id="ent_prjbad",
                    section=CVSectionKind.PROJECTS,
                    title="Missing Project",
                    source_entity_id="proj_missing",
                    bullets=[
                        CVBullet(
                            bullet_id="bul_wrongsub",
                            text="Some claim",
                            source_entity_id="proj_other01",
                            selection_reason="test",
                        )
                    ],
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_prjurl",
                    section=CVSectionKind.PROJECTS,
                    title=proj_pub.title,
                    description=proj_pub.summary,
                    url="https://github.com/example-synth/private-repo",
                    source_entity_id=proj_pub.id,
                    selection_reason="test",
                ),
            ],
        ),
        CVSection(
            section=CVSectionKind.SKILLS,
            heading="Skills",
            entries=[
                CVEntry(
                    entry_id="ent_skbad",
                    section=CVSectionKind.SKILLS,
                    title="Missing Cat",
                    source_entity_id="bad_source",
                    selection_reason="test",
                )
            ],
        ),
        CVSection(
            section=CVSectionKind.EDUCATION,
            heading="Education",
            entries=[
                CVEntry(
                    entry_id="ent_edubad",
                    section=CVSectionKind.EDUCATION,
                    title="Missing Edu",
                    source_entity_id="edu_missing",
                    selection_reason="test",
                )
            ],
        ),
    ]
    res = run_claim_grounding_gate(
        neg_snap, cv_document=doc.model_copy(update={"sections": bad_sections})
    )
    assert res.status == QAGateStatus.FAIL
    for code in ("cv_entry_source_missing", "cv_entry_url_ungrounded", "wrong_claim_subject"):
        assert code in res.finding_codes


def test_group_bcd_experience_cert_ach_comp_pub_negative_controls() -> None:
    from careeros.cv.models import CVBullet, CVContentDocument, CVEntry, CVSection, CVSectionKind
    from careeros.knowledge.entities import (
        AchievementRecord,
        CertificationRecord,
        CompetitionRecord,
        ExperienceRecord,
        ResearchPublication,
    )
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    fx = _build_rich_grounding_fixtures()
    rich_snap = fx["rich_snap"]
    doc = fx["doc"]
    exp = fx["exp"]
    cert = fx["cert"]
    ach = fx["ach"]
    comp = fx["comp"]
    pub = fx["pub"]
    assert isinstance(rich_snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    assert isinstance(exp, ExperienceRecord) and isinstance(cert, CertificationRecord)
    assert isinstance(ach, AchievementRecord) and isinstance(comp, CompetitionRecord)
    assert isinstance(pub, ResearchPublication)

    bad_sections = [
        CVSection(
            section=CVSectionKind.EXPERIENCE,
            heading="Experience",
            entries=[
                CVEntry(
                    entry_id="ent_expmiss",
                    section=CVSectionKind.EXPERIENCE,
                    title="Missing",
                    source_entity_id="exp_missing",
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_expbad",
                    section=CVSectionKind.EXPERIENCE,
                    title="Wrong Role",
                    subtitle="Wrong Org",
                    date_range="2020-01-01 - 2021-01-01",
                    source_entity_id=exp.id,
                    bullets=[
                        CVBullet(
                            bullet_id="bul_expbad",
                            text="Fabricated experience bullet.",
                            source_entity_id=exp.id,
                            selection_reason="test",
                        )
                    ],
                    selection_reason="test",
                ),
            ],
        ),
        CVSection(
            section=CVSectionKind.CERTIFICATIONS,
            heading="Certifications",
            entries=[
                CVEntry(
                    entry_id="ent_crtmiss",
                    section=CVSectionKind.CERTIFICATIONS,
                    title="Missing",
                    source_entity_id="cert_missing",
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_crtbad",
                    section=CVSectionKind.CERTIFICATIONS,
                    title="Wrong Cert",
                    subtitle="Wrong Issuer",
                    date_range="2020-01-01",
                    url="https://evil.example/cert",
                    source_entity_id=cert.id,
                    selection_reason="test",
                ),
            ],
        ),
        CVSection(
            section=CVSectionKind.ACHIEVEMENTS,
            heading="Achievements",
            entries=[
                CVEntry(
                    entry_id="ent_achmiss",
                    section=CVSectionKind.ACHIEVEMENTS,
                    title="Missing",
                    source_entity_id="ach_missing",
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_achbad",
                    section=CVSectionKind.ACHIEVEMENTS,
                    title="Wrong Ach",
                    subtitle="Wrong Issuer",
                    date_range="2020-01-01",
                    description="Wrong desc",
                    source_entity_id=ach.id,
                    selection_reason="test",
                ),
            ],
        ),
        CVSection(
            section=CVSectionKind.COMPETITIONS,
            heading="Competitions",
            entries=[
                CVEntry(
                    entry_id="ent_cmpmiss",
                    section=CVSectionKind.COMPETITIONS,
                    title="Missing",
                    source_entity_id="comp_missing",
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_cmpbad",
                    section=CVSectionKind.COMPETITIONS,
                    title="Wrong Comp",
                    subtitle="Last Place",
                    date_range="2020-01-01",
                    source_entity_id=comp.id,
                    selection_reason="test",
                ),
            ],
        ),
        CVSection(
            section=CVSectionKind.PUBLICATIONS,
            heading="Publications",
            entries=[
                CVEntry(
                    entry_id="ent_pubmiss",
                    section=CVSectionKind.PUBLICATIONS,
                    title="Missing",
                    source_entity_id="pub_missing",
                    selection_reason="test",
                ),
                CVEntry(
                    entry_id="ent_pubbad",
                    section=CVSectionKind.PUBLICATIONS,
                    title="Wrong Pub",
                    subtitle="Wrong Venue",
                    date_range="1999",
                    url="https://evil.example/paper",
                    source_entity_id=pub.id,
                    selection_reason="test",
                ),
            ],
        ),
    ]
    bad_res = run_claim_grounding_gate(
        rich_snap,
        cv_document=doc.model_copy(update={"sections": bad_sections}),
    )
    assert bad_res.status == QAGateStatus.FAIL
    for code in (
        "cv_entry_source_missing",
        "cv_entry_field_mismatch",
        "cv_entry_url_ungrounded",
        "cv_bullet_text_ungrounded",
    ):
        assert code in bad_res.finding_codes

    # Unapproved public CV certification fails closed
    no_cert_appr = rich_snap.model_copy(
        update={"approvals": [a for a in rich_snap.approvals if a.target_id != cert.id]}
    )
    cert_only_doc = doc.model_copy(
        update={
            "sections": [
                CVSection(
                    section=CVSectionKind.CERTIFICATIONS,
                    heading="Certifications",
                    entries=[
                        CVEntry(
                            entry_id="ent_crtnoap",
                            section=CVSectionKind.CERTIFICATIONS,
                            title=cert.title,
                            subtitle=cert.issuer,
                            date_range=cert.issue_date.isoformat(),
                            url=cert.verification_url,
                            source_entity_id=cert.id,
                            selection_reason="test",
                        )
                    ],
                )
            ]
        }
    )
    unappr = run_claim_grounding_gate(no_cert_appr, cv_document=cert_only_doc)
    assert "unauthorized_public_cv_entry" in unappr.finding_codes


def test_group_e_portfolio_positive_and_negative_controls() -> None:
    from careeros.knowledge.entities import (
        AchievementRecord,
        CertificationRecord,
        EducationRecord,
    )
    from careeros.knowledge.snapshot import KnowledgeSnapshot
    from careeros.portfolio.models import (
        PortfolioAchievement,
        PortfolioCertification,
        PortfolioEducation,
    )

    fx = _build_rich_grounding_fixtures()
    snap = fx["snap"]
    rich_snap = fx["rich_snap"]
    cert = fx["cert"]
    ach = fx["ach"]
    edu = fx["edu"]
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(rich_snap, KnowledgeSnapshot)
    assert isinstance(cert, CertificationRecord) and isinstance(ach, AchievementRecord)
    assert isinstance(edu, EducationRecord)
    assert isinstance(edu.start_date, date)
    assert edu.end_date is None or isinstance(edu.end_date, date)

    ok_port = run_claim_grounding_gate(
        rich_snap,
        portfolio_content=PortfolioContent(
            certifications=[
                PortfolioCertification(
                    id=cert.id,
                    title=cert.title,
                    issuer=cert.issuer,
                    issue_date=cert.issue_date.isoformat(),
                    verification_url=cert.verification_url,
                )
            ],
            achievements=[
                PortfolioAchievement(id=ach.id, title=ach.title, year=ach.achieved_date.year)
            ],
            educations=[
                PortfolioEducation(
                    id=edu.id,
                    institution=edu.institution,
                    program=edu.degree,
                    date_range=f"{edu.start_date.year}–{edu.end_date.year}"
                    if edu.end_date
                    else f"{edu.start_date.year}–Present",
                )
            ],
        ),
    )
    assert ok_port.status == QAGateStatus.PASS, ok_port.finding_codes

    bad_port = run_claim_grounding_gate(
        snap,
        portfolio_content=PortfolioContent(
            certifications=[
                PortfolioCertification(
                    id=cert.id,
                    title="Wrong Cert",
                    issuer="Wrong Issuer",
                    issue_date="2020-01-01",
                    verification_url="https://evil.example/cert",
                )
            ],
            achievements=[PortfolioAchievement(id=ach.id, title="Wrong Ach", year=2020)],
            educations=[
                PortfolioEducation(
                    id=edu.id,
                    institution="Wrong U",
                    program="Wrong Degree",
                    date_range="2000–2004",
                )
            ],
        ),
    )
    assert bad_port.status == QAGateStatus.FAIL
    for code in (
        "retained_certification_missing_in_snapshot",
        "retained_achievement_missing_in_snapshot",
        "portfolio_education_field_mismatch",
        "unsupported_portfolio_education",
    ):
        assert code in bad_port.finding_codes

    bad_port_present = run_claim_grounding_gate(
        rich_snap.model_copy(update={"approvals": snap.approvals}),
        portfolio_content=PortfolioContent(
            certifications=[
                PortfolioCertification(
                    id=cert.id,
                    title="Wrong Cert",
                    issuer="Wrong Issuer",
                    issue_date="2020-01-01",
                    verification_url="https://evil.example/cert",
                )
            ],
            achievements=[PortfolioAchievement(id=ach.id, title="Wrong Ach", year=2020)],
        ),
    )
    assert bad_port_present.status == QAGateStatus.FAIL
    for code in (
        "portfolio_certification_field_mismatch",
        "unsupported_portfolio_certification",
        "portfolio_achievement_field_mismatch",
        "unsupported_portfolio_achievement",
    ):
        assert code in bad_port_present.finding_codes


def test_group_f_final_cv_gate_schema_and_digest_branches(monkeypatch: object) -> None:
    import pytest

    import careeros.qa.grounding as grounding_mod
    from careeros.cv.models import CVContentDocument
    from careeros.errors import CVRenderingError
    from careeros.knowledge.snapshot import KnowledgeSnapshot

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    snap, doc = _build_valid_public_cv()
    assert isinstance(snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    orig_view = strip_to_renderer_safe(doc)

    # Unvalidated invalid CVContentDocument fails closed with cv_document_schema_invalid
    bad_doc = doc.model_copy(update={"audience": "invalid_audience"})
    assert (
        "cv_document_schema_invalid" in run_final_cv_gate(snap, cv_document=bad_doc).finding_codes
    )

    # Unvalidated invalid RendererSafeCVDocument fails closed with cv_view_schema_invalid
    bad_view = orig_view.model_copy(update={"content_digest": "not-a-sha"})
    assert (
        "cv_view_schema_invalid"
        in run_final_cv_gate(snap, cv_document=doc, cv_view=bad_view).finding_codes
    )

    # Final content and projection digest mismatches + template load failure
    _, res_sha = load_packaged_typst_template()
    rr_bad = CVRenderResult(
        status="rendered",
        audience=doc.audience,
        destination=doc.destination,
        template_id="tmpl_ats_neutral_v1",
        template_version="1.0.0",
        template_digest=res_sha,
        template_config_digest=CVTemplateConfig().template_digest(),
        final_semantic_digest=doc.compute_semantic_digest(),
        final_content_digest=_SHA_A,
        final_projection_digest=_SHA_B,
        rendered_at=_TS,
    )
    rr_res = run_final_cv_gate(snap, cv_document=doc, template=None, render_result=rr_bad)
    assert "cv_final_content_digest_mismatch" in rr_res.finding_codes
    assert "cv_final_projection_digest_mismatch" in rr_res.finding_codes

    def _boom_tmpl() -> tuple[str, str]:
        raise CVRenderingError("missing template")

    monkeypatch.setattr(grounding_mod, "load_packaged_typst_template", _boom_tmpl)
    tmpl_err = run_final_cv_gate(snap, cv_document=doc, render_result=rr_bad)
    assert "cv_template_resource_digest_mismatch" in tmpl_err.finding_codes


def test_qa_f02_nine_optional_field_grounding_rows() -> None:
    from careeros.cv.models import CVContentDocument, CVEntry, CVSection, CVSectionKind
    from careeros.knowledge.entities import (
        AchievementRecord,
        CertificationRecord,
    )
    from careeros.knowledge.snapshot import KnowledgeSnapshot
    from careeros.portfolio.models import (
        PortfolioAchievement,
        PortfolioCertification,
    )

    fx = _build_rich_grounding_fixtures()
    rich_snap = fx["rich_snap"]
    doc = fx["doc"]
    cert = fx["cert"]
    ach = fx["ach"]
    assert isinstance(rich_snap, KnowledgeSnapshot) and isinstance(doc, CVContentDocument)
    assert isinstance(cert, CertificationRecord) and isinstance(ach, AchievementRecord)

    eval_day = date(2026, 12, 21)
    # 1-4: CVEntry subtitle/date_range on PROJECTS/SKILLS, extra_urls on non-PROJECTS, status_badge
    bad_cv_opt = doc.model_copy(
        update={
            "sections": [
                CVSection(
                    section=CVSectionKind.PROJECTS,
                    heading="Projects",
                    entries=[
                        CVEntry(
                            entry_id="ent_optprj1",
                            section=CVSectionKind.PROJECTS,
                            title=rich_snap.projects[0].title,
                            subtitle="Unsupported Subtitle",
                            date_range="2020 - 2026",
                            status_badge="valid",
                            source_entity_id=rich_snap.projects[0].id,
                            selection_reason="test",
                        )
                    ],
                ),
                CVSection(
                    section=CVSectionKind.EDUCATION,
                    heading="Education",
                    entries=[
                        CVEntry(
                            entry_id="ent_optedu1",
                            section=CVSectionKind.EDUCATION,
                            title=rich_snap.educations[0].degree,
                            subtitle=rich_snap.educations[0].institution,
                            date_range="2023-09-01 - 2027-05-15",
                            extra_urls=["https://example.org/extra"],
                            source_entity_id=rich_snap.educations[0].id,
                            selection_reason="test",
                        )
                    ],
                ),
                CVSection(
                    section=CVSectionKind.CERTIFICATIONS,
                    heading="Certifications",
                    entries=[
                        CVEntry(
                            entry_id="ent_optcrt1",
                            section=CVSectionKind.CERTIFICATIONS,
                            title=cert.title,
                            subtitle=cert.issuer,
                            date_range=cert.issue_date.isoformat(),
                            url=cert.verification_url,
                            status_badge="expired",
                            source_entity_id=cert.id,
                            selection_reason="test",
                        )
                    ],
                ),
            ]
        }
    )
    res_cv_opt = run_claim_grounding_gate(
        rich_snap, cv_document=bad_cv_opt, evaluation_date=eval_day
    )
    assert "cv_entry_unexpected_field" in res_cv_opt.finding_codes
    assert "cv_entry_status_badge_invalid" in res_cv_opt.finding_codes

    # Positive certification status_badge matches lifecycle
    ok_cv_badge = doc.model_copy(
        update={
            "sections": [
                CVSection(
                    section=CVSectionKind.CERTIFICATIONS,
                    heading="Certifications",
                    entries=[
                        CVEntry(
                            entry_id="ent_optcrtok",
                            section=CVSectionKind.CERTIFICATIONS,
                            title=cert.title,
                            subtitle=cert.issuer,
                            date_range=cert.issue_date.isoformat(),
                            url=cert.verification_url,
                            status_badge="valid",
                            source_entity_id=cert.id,
                            selection_reason="test",
                        )
                    ],
                )
            ]
        }
    )
    res_badge_ok = run_claim_grounding_gate(
        rich_snap, cv_document=ok_cv_badge, evaluation_date=eval_day
    )
    assert res_badge_ok.status == QAGateStatus.PASS, res_badge_ok.finding_codes

    # 5-9: Portfolio optional fields (image_ref, public_evidence_refs, category, cert status/cat,
    # skill proficiency/project_ids, achievement issuer_or_context/summary, custom_sections)
    proj_pub = next(p for p in rich_snap.projects if p.id == "proj_cvpub01")
    bad_port_opt = PortfolioContent(
        projects=[
            PortfolioProject(
                id=proj_pub.id,
                title=proj_pub.title,
                summary=proj_pub.summary or "Summary",
                category="InvalidCategory",
                image_ref="assets/unapproved.png",
                public_evidence_refs=["ev_missing99"],
            )
        ],
        certifications=[
            PortfolioCertification(
                id=cert.id,
                title=cert.title,
                issuer=cert.issuer,
                issue_date=cert.issue_date.isoformat(),
                verification_url=cert.verification_url,
                status="expired",
                category="FakeCategory",
            )
        ],
        skills=[
            PortfolioSkill(
                id="skill_cvpy01",
                name="Python",
                category="language",
                proficiency_label="strong",
                project_ids=["proj_unlinked1"],
            )
        ],
        achievements=[
            PortfolioAchievement(
                id=ach.id,
                title=ach.title,
                year=ach.achieved_date.year,
                issuer_or_context="Wrong Issuer",
                summary="Wrong Summary",
            )
        ],
        custom_sections={"bio": "Unauthorized candidate section"},
    )
    res_port_opt = run_claim_grounding_gate(
        rich_snap, portfolio_content=bad_port_opt, evaluation_date=eval_day
    )
    for code in (
        "portfolio_project_field_mismatch",
        "unsupported_portfolio_asset_ref",
        "unsupported_portfolio_evidence_ref",
        "portfolio_certification_field_mismatch",
        "portfolio_certification_status_mismatch",
        "unsupported_portfolio_proficiency",
        "unsupported_portfolio_skill_project_link",
        "portfolio_achievement_field_mismatch",
        "unauthorized_portfolio_custom_section",
    ):
        assert code in res_port_opt.finding_codes

    # Positive control: approved asset ref, public evidence ref, achievement opt fields,
    # and authorized owner custom section all PASS
    ok_port_opt = PortfolioContent(
        projects=[
            PortfolioProject(
                id=proj_pub.id,
                title=proj_pub.title,
                summary=proj_pub.summary or "Summary",
                category="Featured",
                image_ref="assets/approved_hero.png",
                public_evidence_refs=["ev_cvpub01"],
            )
        ],
        certifications=[
            PortfolioCertification(
                id=cert.id,
                title=cert.title,
                issuer=cert.issuer,
                issue_date=cert.issue_date.isoformat(),
                verification_url=cert.verification_url,
                status="active",
                category="Certification",
            )
        ],
        skills=[PortfolioSkill(id="skill_cvpy01", name="Python", category="language")],
        achievements=[
            PortfolioAchievement(
                id=ach.id,
                title=ach.title,
                year=ach.achieved_date.year,
                issuer_or_context=ach.issuer,
                summary=ach.description,
            )
        ],
        custom_sections={"bio": "Approved owner bio."},
    )
    res_port_ok = run_claim_grounding_gate(
        rich_snap,
        portfolio_content=ok_port_opt,
        evaluation_date=eval_day,
        allowed_asset_refs={"assets/approved_hero.png"},
        authorized_custom_sections={"bio": "Approved owner bio."},
    )
    assert res_port_ok.status == QAGateStatus.PASS, res_port_ok.finding_codes

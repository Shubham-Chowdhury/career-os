"""Focused behavioral & security hardening tests for CV engine (`F-047`–`F-053`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, timedelta

import pytest

from careeros.cv.budget import apply_content_budget
from careeros.cv.comparison import compare_cv_documents
from careeros.cv.eligibility import evaluate_certificate_status, is_safe_https_url
from careeros.cv.models import (
    ContactDisclosurePolicy,
    ContactHeader,
    ContentBudgetPolicy,
    CVAudience,
    CVBullet,
    CVEntry,
    CVGenerationRequest,
    CVSection,
    CVSectionKind,
    CVTemplateConfig,
)
from careeros.cv.service import generate_cv_candidate, generate_dual_cv_candidates
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import validate_cv_document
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
    EvidenceRecord,
    ProjectFeature,
    ProjectRecord,
    ResearchPublication,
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


def _appr(
    aid: str,
    dest: PublicationDestination,
    rec: StrictBaseModel,
    tid: str,
    ts: datetime,
    *,
    decision: str = "approved",
) -> ApprovalRecord:
    return ApprovalRecord(
        id=aid,
        destination=dest,
        target_id=tid,
        target_digest=record_content_digest(rec),
        decision=decision,
        approved_at=ts,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )


def test_f048_claim_feature_evidence_and_grounded_inference_canaries() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    d_ev = f"sha256:{hashlib.sha256(b'can').hexdigest()}"

    ev_restr = EvidenceRecord(
        id="ev_restr01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_restr",
        source_digest=d_ev,
        observed_at=ts,
        extraction_method="synthetic",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    c_priv = VerifiedClaim(
        id="claim_can_priv",
        entity_id="proj_cvpub01",
        text="CANARY_PRIVATE_CLAIM",
        evidence_ids=["ev_cvpub01"],
        verification_state=VerificationState.SOURCE_SUPPORTED,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    c_conf = c_priv.model_copy(
        update={
            "id": "claim_can_conf",
            "text": "CANARY_CONFIDENTIAL_CLAIM",
            "privacy_tier": PrivacyClassification.CONFIDENTIAL,
        }
    )
    c_restr_ev = c_priv.model_copy(
        update={
            "id": "claim_can_rev",
            "text": "CANARY_RESTRICTED_EV_CLAIM",
            "evidence_ids": ["ev_restr01"],
            "privacy_tier": PrivacyClassification.PUBLIC_APPROVED,
        }
    )
    c_unk = c_priv.model_copy(
        update={
            "id": "claim_can_unk",
            "text": "CANARY_UNKNOWN_STATE",
            "verification_state": VerificationState.UNKNOWN,
            "privacy_tier": PrivacyClassification.PUBLIC_APPROVED,
        }
    )
    c_revoked = c_priv.model_copy(
        update={
            "id": "claim_can_rvk",
            "text": "CANARY_REVOKED_CLAIM",
            "verification_state": VerificationState.REVOKED,
            "privacy_tier": PrivacyClassification.PUBLIC_APPROVED,
        }
    )
    c_stale = c_priv.model_copy(
        update={
            "id": "claim_can_stale",
            "text": "CANARY_STALE_CLAIM",
            "privacy_tier": PrivacyClassification.PUBLIC_APPROVED,
        }
    )
    stale_appr = ApprovalRecord(
        id="appr_stale_c",
        destination=PublicationDestination.PUBLIC_CV,
        target_id=c_stale.id,
        target_digest=f"sha256:{'9' * 64}",
        decision="approved",
        approved_at=ts,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    apprs = [
        _appr("appr_c_priv", PublicationDestination.PUBLIC_CV, c_priv, c_priv.id, ts),
        _appr("appr_c_conf", PublicationDestination.PUBLIC_CV, c_conf, c_conf.id, ts),
        _appr("appr_c_re", PublicationDestination.PUBLIC_CV, c_restr_ev, c_restr_ev.id, ts),
        _appr("appr_c_unk", PublicationDestination.PUBLIC_CV, c_unk, c_unk.id, ts),
        _appr("appr_c_rvk", PublicationDestination.PUBLIC_CV, c_revoked, c_revoked.id, ts),
        stale_appr,
    ]
    g_res = GroundedInferenceResult(
        validated_claims=[
            CandidateAssertion(
                assertion_id="asrt_ok",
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
            CandidateAssertion(
                assertion_id="asrt_unauth_tech",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="Deterministic Career Pipeline",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Implemented Deterministic Career Pipeline using Python.",
                evidence_ids=["ev_cvpub01"],
                technologies=["UnauthorizedPrivateTech"],
            ),
            CandidateAssertion(
                assertion_id="asrt_restr_ev",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="general_claim",
                factual_value="CANARY_GROUNDED_RESTRICTED_EV",
                text="CANARY_GROUNDED_RESTRICTED_EV",
                evidence_ids=["ev_restr01"],
            ),
            CandidateAssertion(
                assertion_id="asrt_unspec",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="CANARY_UNSPECIFIED_SCOPE",
                contribution_scope=ContributionScope.UNSPECIFIED,
                text="CANARY_UNSPECIFIED_SCOPE",
                evidence_ids=["ev_cvpub01"],
            ),
        ],
        metadata=InferenceProviderMetadata(
            provider=ProviderKind.DETERMINISTIC,
            model="deterministic-v1",
            prompt_version=PROMPT_VERSION,
            output_schema_version=OUTPUT_SCHEMA_VERSION,
            used_fallback=True,
        ),
        fingerprint=d_ev,
    )
    snap2 = snap.model_copy(
        update={
            "evidence": [*snap.evidence, ev_restr],
            "claims": [*snap.claims, c_priv, c_conf, c_restr_ev, c_unk, c_revoked, c_stale],
            "approvals": [*snap.approvals, *apprs],
        }
    )
    res = generate_cv_candidate(
        snap2,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        grounded_results=[g_res],
    )
    assert res.status == "ready" and res.renderer_safe_document is not None
    raw = str(res.renderer_safe_document.model_dump(mode="json"))
    for canary in (
        "CANARY_PRIVATE_CLAIM",
        "CANARY_CONFIDENTIAL_CLAIM",
        "CANARY_RESTRICTED_EV_CLAIM",
        "CANARY_UNKNOWN_STATE",
        "CANARY_REVOKED_CLAIM",
        "CANARY_STALE_CLAIM",
        "CANARY_GROUNDED_RESTRICTED_EV",
        "CANARY_UNSPECIFIED_SCOPE",
        "UnauthorizedPrivateTech",
    ):
        assert canary not in raw
    assert "Implemented Deterministic Career Pipeline using Python." in raw


def test_f050_f051_contact_authorization_and_visible_field_validation() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    # F-050: Default-deny when owner_contact_policy is None for PUBLIC; request cannot expand
    req_expand = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["private_canary@example.invalid", "public@example.dev"],
            include_phone=True,
            allowed_link_keys=["github"],
        ),
        generated_at=ts,
    )
    res_def_deny = generate_cv_candidate(snap, req_expand)
    assert res_def_deny.status == "ready" and res_def_deny.renderer_safe_document is not None
    assert res_def_deny.renderer_safe_document.contact.emails == []
    assert res_def_deny.renderer_safe_document.contact.phone is None
    assert res_def_deny.renderer_safe_document.contact.links == {}

    # Even with owner_contact_policy authorizing public@example.dev, private_canary is blocked
    owner_pub = ContactDisclosurePolicy(
        include_public_emails=["public@example.dev"],
        include_phone=False,
        allowed_link_keys=["github"],
    )
    res_auth = generate_cv_candidate(snap, req_expand, owner_contact_policy=owner_pub)
    assert res_auth.status == "ready" and res_auth.renderer_safe_document is not None
    assert res_auth.renderer_safe_document.contact.emails == ["public@example.dev"]
    assert res_auth.renderer_safe_document.contact.phone is None

    # Stale profile approval fails closed
    stale_apprs = [
        a.model_copy(update={"target_digest": f"sha256:{'0' * 64}"})
        if a.target_id == "prof_cvsynth01"
        else a
        for a in snap.approvals
    ]
    res_stale_prof = generate_cv_candidate(
        snap.model_copy(update={"approvals": stale_apprs}),
        req_expand,
        owner_contact_policy=owner_pub,
    )
    assert res_stale_prof.status == "ready" and res_stale_prof.renderer_safe_document is not None
    safe_c = res_stale_prof.renderer_safe_document.contact
    assert safe_c.full_name == "Authorized Profile Unavailable"

    # F-051: Hardened URL validation
    for bad_url in (
        "https://user:pass@example.dev/repo",
        "https://localhost/admin",
        "https://127.0.0.1/path",
        "https://192.168.1.5/path",
        "https://intranet/path",
        "https://example.dev/%0a",
        "http://example.dev",
    ):
        assert is_safe_https_url(bad_url) is False

    # F-051: validate_cv_document scans every renderer-visible field
    assert res_auth.document is not None
    bad_contact = ContactHeader(
        full_name="ghp_12345678901234567890123456",
        headline="AIza1234567890123456789012345678901",
        emails=["certificates/raw/secret.pdf"],
        phone="+1-555-0199",
        links={"bad": "http://insecure.example"},
    )
    bad_doc = res_auth.document.model_copy(update={"contact": bad_contact})
    rep = validate_cv_document(
        bad_doc,
        expected_snapshot_digest=f"sha256:{'0' * 64}",
        budget=ContentBudgetPolicy(
            max_estimated_lines=20, max_total_entries=4, max_total_bullets=4
        ),
        ranking_result=RankingResult(
            snapshot_digest=f"sha256:{'1' * 64}",
            policy_digest=f"sha256:{'2' * 64}",
            destination=PublicationDestination.PUBLIC_CV,
            evaluated_at=ts,
            conflict_blocked=True,
        ),
        locked_bullet_digests={"bul_missing_lock": f"sha256:{'3' * 64}"},
    )
    assert rep.valid is False
    assert "unauthorized_public_phone" in rep.errors
    assert "unsafe_secret_or_path_in_contact_name" in rep.errors
    assert "unsafe_secret_or_path_in_contact_email" in rep.errors
    assert "unsafe_contact_link_url" in rep.errors
    assert "missing_expected_locked_bullet:bul_missing_lock" in rep.errors
    assert "stale_ranking_snapshot_digest" in rep.errors
    assert "ranking_conflict_blocked" in rep.errors


def test_f052_f053_certificate_policy_and_mandatory_locked_protection() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    ref = ts.date()

    cert_base = snap.certifications[0]
    cert_low_iss = cert_base.model_copy(update={"id": "cert_low_iss", "confidence": 0.80})
    cert_low_own = cert_base.model_copy(
        update={
            "id": "cert_low_own",
            "confidence": 0.80,
            "verification_state": VerificationState.OWNER_CONFIRMED,
        }
    )
    cert_today = cert_base.model_copy(update={"id": "cert_today", "expiry_date": ref})
    cert_30 = cert_base.model_copy(
        update={"id": "cert_30d", "expiry_date": ref + timedelta(days=30)}
    )
    cert_31 = cert_base.model_copy(
        update={"id": "cert_31d", "expiry_date": ref + timedelta(days=31)}
    )
    cert_sup = cert_base.model_copy(update={"id": "cert_sup", "superseded_by": "cert_cv01"})

    apprs = {
        (c.id, PublicationDestination.PUBLIC_CV): _appr(
            f"appr_{c.id}", PublicationDestination.PUBLIC_CV, c, c.id, ts
        )
        for c in (cert_low_iss, cert_low_own, cert_today, cert_30, cert_31, cert_sup)
    }
    ev_map = {e.id: e for e in snap.evidence}

    ok_iss, _, _, r_iss = evaluate_certificate_status(
        cert_low_iss,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
    )
    assert ok_iss is False and "low_confidence" in (r_iss or "")

    ok_own, _, b_own, _ = evaluate_certificate_status(
        cert_low_own,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
        allow_low_confidence_owner_confirmed=True,
    )
    assert ok_own is True and b_own == "valid"

    ok_today, _, _, _ = evaluate_certificate_status(
        cert_today,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
    )
    assert ok_today is False

    _, _, b_30, _ = evaluate_certificate_status(
        cert_30,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
    )
    _, _, b_31, _ = evaluate_certificate_status(
        cert_31,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
    )
    assert b_30 == "expiring_soon" and b_31 == "valid"

    ok_sup, _, _, _ = evaluate_certificate_status(
        cert_sup,
        audience=CVAudience.PUBLIC,
        approvals_by_target=apprs,
        evidence_by_id=ev_map,
        reference_date=ref,
        allow_expired=False,
    )
    assert ok_sup is False

    # F-053: Hidden mandatory/locked section blocks generation
    res_hidden = generate_cv_candidate(
        snap,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC,
            template=CVTemplateConfig(hidden_sections=[CVSectionKind.PROJECTS]),
            generated_at=ts,
        ),
    )
    assert res_hidden.status == "blocked"
    assert "hidden_mandatory_or_locked_section:projects" in res_hidden.blockers

    # F-053: Mandatory section's last entry preserved by budget engine
    mand_sec = CVSection(
        section=CVSectionKind.EDUCATION,
        heading="Education",
        mandatory=True,
        entries=[
            CVEntry(
                entry_id="ent_edu_m",
                section=CVSectionKind.EDUCATION,
                title="B.S.",
                mandatory=False,
                source_entity_id="edu_cv01",
                selection_reason="test",
            )
        ],
    )
    opt_ach_entries = [
        CVEntry(
            entry_id=f"ent_ach{i:03d}",
            section=CVSectionKind.ACHIEVEMENTS,
            title=f"Award {i}",
            bullets=[
                CVBullet(
                    bullet_id=f"bul_ach{i:03d}",
                    text="Won award in synthetic contest.",
                    source_entity_id=f"ach_{i:03d}",
                    selection_reason="test",
                )
            ],
            source_entity_id=f"ach_{i:03d}",
            selection_reason="test",
        )
        for i in range(4)
    ]
    opt_sec = CVSection(
        section=CVSectionKind.ACHIEVEMENTS,
        heading="Achievements",
        mandatory=False,
        entries=opt_ach_entries,
    )
    kept, trimmed, b_block = apply_content_budget(
        [mand_sec, opt_sec],
        ContentBudgetPolicy(max_total_entries=4, max_total_bullets=4, max_estimated_lines=30),
    )
    assert b_block == []
    assert any(s.section == CVSectionKind.EDUCATION for s in kept)
    assert any(t.item_id == "ent_ach000" for t in trimmed)


def test_composition_all_sections_and_comparison_branches() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    ach = AchievementRecord(
        id="ach_cv01",
        title="Dean's List",
        achieved_date=date(2026, 5, 1),
        issuer="Tech Institute",
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    comp = CompetitionRecord(
        id="comp_cv01",
        event_name="SynthHack 2026",
        event_date=date(2026, 4, 1),
        placement="1st Place",
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    pub = ResearchPublication(
        id="pub_cv01",
        title="Deterministic Profiles",
        venue="SynthConf",
        year=2026,
        authors=["Alex Mercer"],
        doi_or_url="https://doi.org/10.1000/synth",
        status="published",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    feat_fb = ProjectFeature(
        id="feat_fb01",
        project_id="proj_fb01",
        name="Deterministic CLI exporter",
        evidence_ids=["ev_cvpub01"],
        verified=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_fb = ProjectRecord(
        id="proj_fb01",
        title="CLI Exporter",
        repo_ids=["repo_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    extra_apprs = [
        _appr(f"appr_{r.id}", PublicationDestination.PUBLIC_CV, r, r.id, ts)
        for r in (ach, comp, pub, feat_fb, proj_fb)
    ]
    snap2 = snap.model_copy(
        update={
            "projects": [*snap.projects, proj_fb],
            "project_features": [feat_fb],
            "achievements": [ach],
            "competitions": [comp],
            "publications": [pub],
            "approvals": [*snap.approvals, *extra_apprs],
        }
    )
    res1 = generate_cv_candidate(
        snap2, CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    )
    assert res1.status == "ready" and res1.document is not None
    sec_kinds = {s.section for s in res1.document.sections}
    assert {
        CVSectionKind.ACHIEVEMENTS,
        CVSectionKind.COMPETITIONS,
        CVSectionKind.PUBLICATIONS,
    }.issubset(sec_kinds)

    # Dual CV ValueError guards
    with pytest.raises(ValueError):
        generate_dual_cv_candidates(
            snap2,
            public_request=CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts),
            private_request=CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts),
        )
    with pytest.raises(ValueError):
        generate_dual_cv_candidates(
            snap2,
            public_request=CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
            private_request=CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        )

    # Comparison categories: project_added, project_reordered, bullet_changed, cert_validity
    doc_a = res1.document
    proj_sec = next(s for s in doc_a.sections if s.section == CVSectionKind.PROJECTS)
    reordered_proj_sec = proj_sec.model_copy(
        update={
            "entries": [
                proj_sec.entries[1],
                proj_sec.entries[0].model_copy(
                    update={
                        "bullets": [
                            proj_sec.entries[0].bullets[0].model_copy(update={"text": "Updated."})
                        ]
                    }
                ),
            ]
        }
    )
    doc_b = doc_a.model_copy(
        update={
            "sections": [
                reordered_proj_sec if s.section == CVSectionKind.PROJECTS else s
                for s in doc_a.sections
            ]
        }
    )
    cmp_rep = compare_cv_documents(doc_a, doc_b)
    cats = {c.category for c in cmp_rep.changes}
    assert "project_reordered" in cats and "bullet_changed" in cats


def test_budget_ranking_service_and_hidden_mandatory_branches() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    # Budget Step 1 (optional bullet trim), Step 2 (mandatory project overflow), Step 3 (overflow)
    p_ent1 = CVEntry(
        entry_id="ent_proj1",
        section=CVSectionKind.PROJECTS,
        title="Proj 1",
        mandatory=True,
        source_entity_id="proj_cvpub01",
        selection_reason="test",
        bullets=[
            CVBullet(
                bullet_id="bul_proj1a",
                text="Opt bullet A.",
                priority=10,
                source_entity_id="proj_cvpub01",
                evidence_ids=["ev_cvpub01"],
                selection_reason="test",
            ),
            CVBullet(
                bullet_id="bul_proj1b",
                text="Opt bullet B.",
                priority=80,
                source_entity_id="proj_cvpub01",
                evidence_ids=["ev_cvpub01"],
                selection_reason="test",
            ),
        ],
    )
    p_ent2 = p_ent1.model_copy(update={"entry_id": "ent_proj2", "bullets": []})
    proj_sec = CVSection(
        section=CVSectionKind.PROJECTS,
        heading="Projects",
        mandatory=True,
        entries=[p_ent1, p_ent2],
    )
    kept_b, trimmed_b, block_b = apply_content_budget(
        [proj_sec],
        ContentBudgetPolicy(
            max_bullets_per_entry=1,
            max_projects=1,
            max_total_entries=4,
            max_total_bullets=4,
            max_estimated_lines=20,
        ),
    )
    assert len(kept_b[0].entries[0].bullets) == 1
    assert any(t.item_id == "bul_proj1a" and t.reason == "max_bullets_per_entry" for t in trimmed_b)
    assert "mandatory_projects_exceed_max_projects" in block_b

    # Step 3: optional bullet trim + optional entry trim + mandatory_content_exceeds_budget
    p_opt = p_ent1.model_copy(
        update={
            "entry_id": "ent_projsingle",
            "mandatory": False,
            "bullets": [p_ent1.bullets[0], p_ent1.bullets[1]],
        }
    )
    edu_mand = CVEntry(
        entry_id="ent_edum1",
        section=CVSectionKind.EDUCATION,
        title="Degree 1",
        mandatory=True,
        source_entity_id="edu_cv01",
        selection_reason="test",
    )
    edu_mand_4 = [edu_mand.model_copy(update={"entry_id": f"ent_edu{i:03d}"}) for i in range(4)]
    kept_3, trimmed_3, block_3 = apply_content_budget(
        [
            CVSection(section=CVSectionKind.PROJECTS, heading="Projects", entries=[p_opt]),
            CVSection(
                section=CVSectionKind.EDUCATION,
                heading="Education",
                mandatory=True,
                entries=edu_mand_4,
            ),
        ],
        ContentBudgetPolicy(max_total_entries=4, max_total_bullets=4, max_estimated_lines=30),
    )
    assert block_3 == []
    assert [s.section for s in kept_3] == [CVSectionKind.EDUCATION]
    assert any(t.item_id == "ent_projsingle" for t in trimmed_3)

    # 5 mandatory entries exceed max_total_entries=4 -> mandatory_content_exceeds_budget
    five_edu = [edu_mand.model_copy(update={"entry_id": f"ent_edu{i:03d}"}) for i in range(5)]
    _, _, block_five = apply_content_budget(
        [
            CVSection(
                section=CVSectionKind.EDUCATION,
                heading="Education",
                mandatory=True,
                entries=five_edu,
            )
        ],
        ContentBudgetPolicy(max_total_entries=4, max_total_bullets=4, max_estimated_lines=40),
    )
    assert "mandatory_content_exceeds_budget" in block_five

    # Valid RankingResult + conflict_blocked + empty profiles + missing locked bullet + hidden edu
    valid_rank = RankingResult(
        snapshot_digest=snap.compute_digest(),
        policy_digest=f"sha256:{'a' * 64}",
        destination=PublicationDestination.PUBLIC_CV,
        evaluated_at=ts,
        selected_featured_ids=["proj_cvpub01"],
        eligible_ranked_ids=["proj_cvpub01"],
    )
    res_ranked = generate_cv_candidate(
        snap,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        ranking_result=valid_rank,
    )
    assert res_ranked.status == "ready"

    conflict_rank = valid_rank.model_copy(update={"conflict_blocked": True})
    res_conflict = generate_cv_candidate(
        snap,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        ranking_result=conflict_rank,
    )
    assert res_conflict.status == "blocked" and "ranking_conflict_blocked" in res_conflict.blockers

    # Valid no-profile snapshot (reconciling profile approvals) succeeds with placeholder
    removed_profile_ids = {p.id for p in snap.profiles}
    snap_noprof_valid = snap.model_copy(
        update={
            "profiles": [],
            "approvals": [a for a in snap.approvals if a.target_id not in removed_profile_ids],
        }
    )
    res_noprof = generate_cv_candidate(
        snap_noprof_valid,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
    )
    assert res_noprof.status == "ready" and res_noprof.renderer_safe_document is not None
    assert res_noprof.renderer_safe_document.contact.full_name == "Authorized Profile Unavailable"

    # Dangling profile approval reference fails closed
    res_dangling = generate_cv_candidate(
        snap.model_copy(update={"profiles": []}),
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
    )
    assert res_dangling.status == "blocked"
    assert "invalid_knowledge_snapshot" in res_dangling.blockers

    res_miss_lock = generate_cv_candidate(
        snap,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC,
            locked_bullet_digests={"bul_nonexistent": f"sha256:{'0' * 64}"},
            generated_at=ts,
        ),
    )
    assert res_miss_lock.status == "blocked"
    assert "missing_expected_locked_bullet:bul_nonexistent" in res_miss_lock.blockers

    res_hide_edu = generate_cv_candidate(
        snap,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC,
            template=CVTemplateConfig(hidden_sections=[CVSectionKind.EDUCATION]),
            generated_at=ts,
        ),
    )
    assert res_hide_edu.status == "blocked"
    assert "hidden_mandatory_or_locked_section:education" in res_hide_edu.blockers


def test_comparison_all_categories_and_validation_error_branches() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    res_a = generate_cv_candidate(
        snap, CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts)
    )
    assert res_a.document is not None
    doc_a = res_a.document

    # Build doc_b with changes in project_added, authorization_changed, skill, cert, edu, exp
    proj_sec = next(s for s in doc_a.sections if s.section == CVSectionKind.PROJECTS)
    new_proj = proj_sec.entries[0].model_copy(
        update={
            "entry_id": "ent_proj_new",
            "source_entity_id": "proj_new01",
            "title": "Added Proj",
        }
    )
    mod_proj = proj_sec.entries[0].model_copy(update={"approval_id": "appr_changed"})
    skill_sec = next(s for s in doc_a.sections if s.section == CVSectionKind.SKILLS)
    mod_skill = skill_sec.model_copy(
        update={"entries": [skill_sec.entries[0].model_copy(update={"tags": ["Rust"]})]}
    )
    cert_sec = next(s for s in doc_a.sections if s.section == CVSectionKind.CERTIFICATIONS)
    mod_cert = cert_sec.model_copy(
        update={
            "entries": [
                cert_sec.entries[0].model_copy(update={"status_badge": "expiring_soon"}),
                cert_sec.entries[0].model_copy(
                    update={"entry_id": "ent_cert02", "source_entity_id": "cert_new02"}
                ),
            ]
        }
    )
    edu_sec = next(s for s in doc_a.sections if s.section == CVSectionKind.EDUCATION)
    mod_edu = edu_sec.model_copy(
        update={"entries": [edu_sec.entries[0].model_copy(update={"title": "M.S. CS"})]}
    )
    exp_sec = CVSection(
        section=CVSectionKind.EXPERIENCE,
        heading="Experience",
        entries=[
            CVEntry(
                entry_id="ent_exp001",
                section=CVSectionKind.EXPERIENCE,
                title="Intern",
                source_entity_id="exp_001",
                selection_reason="test",
            )
        ],
    )
    doc_b = doc_a.model_copy(
        update={
            "sections": [
                proj_sec.model_copy(update={"entries": [mod_proj, new_proj]}),
                mod_skill,
                mod_cert,
                mod_edu,
                exp_sec,
            ]
        }
    )
    cmp_full = compare_cv_documents(doc_a, doc_b)
    cats = {c.category for c in cmp_full.changes}
    for expected_cat in (
        "project_added",
        "authorization_changed",
        "skill_added",
        "skill_removed",
        "certificate_added",
        "certificate_validity_changed",
        "education_changed",
        "experience_changed",
    ):
        assert expected_cat in cats

    cmp_rev = compare_cv_documents(doc_b, doc_a)
    assert "certificate_removed" in {c.category for c in cmp_rev.changes}

    # Order-independent selection of public project and claim bullet (FIX-003)
    target_entry = next(e for e in proj_sec.entries if e.entry_id == "ent_proj_cvpub01")
    target_bullet = next(b for b in target_entry.bullets if b.bullet_id == "bul_claim_cvpub01")
    altered_bul = target_bullet.model_copy(
        update={"text": "Changed", "evidence_ids": [], "claim_ids": []}
    )
    bad_proj_sec = proj_sec.model_copy(
        update={
            "entries": [
                target_entry.model_copy(
                    update={
                        "url": "http://bad.example",
                        "extra_urls": ["http://extra-bad.example"],
                        "bullets": [target_bullet, altered_bul],
                    }
                ),
                target_entry,
            ]
        }
    )
    empty_sec = CVSection(section=CVSectionKind.ACHIEVEMENTS, heading="Empty", entries=[])
    bad_val_doc = doc_a.model_copy(
        update={
            "schema_version": "0.0.1",
            "destination": PublicationDestination.PUBLIC_CV,
            "sections": [bad_proj_sec, bad_proj_sec, empty_sec],
        }
    )
    v_rep = validate_cv_document(
        bad_val_doc,
        expected_snapshot_digest=doc_a.snapshot_digest,
        budget=ContentBudgetPolicy(),
        locked_bullet_digests={"bul_claim_cvpub01": f"sha256:{'1' * 64}"},
    )
    assert v_rep.valid is False
    errs = set(v_rep.errors)
    assert "unsupported_cv_schema_version" in errs
    assert "audience_destination_mismatch" in errs
    assert "duplicate_section:projects" in errs
    assert "empty_section:achievements" in errs
    assert "unsafe_entry_url:ent_proj_cvpub01" in errs
    assert "unsafe_extra_url:ent_proj_cvpub01" in errs
    assert "duplicate_entry_id:ent_proj_cvpub01" in errs
    assert "duplicate_bullet_id:bul_claim_cvpub01" in errs
    assert "ungrounded_project_bullet:bul_claim_cvpub01" in errs
    assert "locked_bullet_digest_mismatch:bul_claim_cvpub01" in errs


def test_f054_grounded_inference_current_snapshot_validation() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    d_ev = f"sha256:{hashlib.sha256(b'f054').hexdigest()}"

    # Add a second public evidence record belonging ONLY to a different project (wrong project)
    ev_other = EvidenceRecord(
        id="ev_other01",
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="R_other01",
        source_digest=d_ev,
        observed_at=ts,
        extraction_method="synthetic",
        verification_state=VerificationState.SOURCE_SUPPORTED,
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    snap2 = snap.model_copy(update={"evidence": [*snap.evidence, ev_other]})

    # Conflicting subject_id vs target_project_id, wrong-project evidence, invented metric,
    # and GEMINI_FREE without ai_disclosure_allowed are all rejected; valid deterministic accepted
    g_gem = GroundedInferenceResult(
        validated_claims=[
            CandidateAssertion(
                assertion_id="asrt_gem_denied",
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
            provider=ProviderKind.GEMINI_FREE,
            model="gemini-2.5-flash",
            prompt_version=PROMPT_VERSION,
            output_schema_version=OUTPUT_SCHEMA_VERSION,
            used_fallback=False,
        ),
        fingerprint=d_ev,
    )
    g_bad = GroundedInferenceResult(
        validated_claims=[
            CandidateAssertion(
                assertion_id="asrt_conflict",
                kind="career_bullet",
                subject_id="proj_cvpriv01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="Deterministic Career Pipeline",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Implemented Deterministic Career Pipeline using Python.",
                evidence_ids=["ev_cvpub01"],
                technologies=["Python"],
            ),
            CandidateAssertion(
                assertion_id="asrt_wrong_proj_ev",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="Deterministic Career Pipeline",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Implemented Deterministic Career Pipeline using Python.",
                evidence_ids=["ev_other01"],
                technologies=["Python"],
            ),
            CandidateAssertion(
                assertion_id="asrt_invented_metric",
                kind="career_bullet",
                subject_id="proj_cvpub01",
                target_project_id="proj_cvpub01",
                fact_type="personal_contribution",
                factual_value="Deterministic Career Pipeline",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Reduced latency by 99.9% for 100k users.",
                evidence_ids=["ev_cvpub01"],
                technologies=["Python"],
            ),
            CandidateAssertion(
                assertion_id="asrt_priv_leak",
                kind="career_bullet",
                subject_id="proj_cvpriv01",
                target_project_id="proj_cvpriv01",
                fact_type="personal_contribution",
                factual_value="Internal Grading Assistant",
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                text="Implemented Internal Grading Assistant using Python.",
                evidence_ids=["ev_cvpriv01"],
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
        fingerprint=d_ev,
    )
    res = generate_cv_candidate(
        snap2,
        CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts),
        grounded_results=[g_gem, g_bad],
    )
    assert res.status == "ready"
    assert res.document is not None
    assert res.renderer_safe_document is not None
    raw = str(res.renderer_safe_document.model_dump(mode="json"))
    assert "Reduced latency by 99.9%" not in raw
    assert "Internal Grading Assistant" not in raw
    assert "Implemented Deterministic Career Pipeline using Python." not in raw
    excl = res.document.quarantined_or_excluded_reasons
    assert "ai_disclosure_denied_assertion:asrt_gem_denied" in excl
    assert "conflicting_subject_assertion:asrt_conflict" in excl
    assert "ineligible_grounded_assertion:asrt_wrong_proj_ev" in excl
    assert "ungrounded_or_stale_assertion:asrt_invented_metric" in excl

    # GEMINI_FREE without ai_disclosure_allowed is also blocked on PRIVATE CV audience
    res_priv_gem = generate_cv_candidate(
        snap2,
        CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts),
        grounded_results=[g_gem],
    )
    assert res_priv_gem.status == "ready" and res_priv_gem.document is not None
    assert "ai_disclosure_denied_assertion:asrt_gem_denied" in (
        res_priv_gem.document.quarantined_or_excluded_reasons
    )


def test_f055_locked_bullet_flag_bypass_and_validation() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    good_digest = CVBullet(
        bullet_id="bul_claim_cvpub01",
        text=snap.claims[0].text,
        source_entity_id="proj_cvpub01",
        selection_reason="lock",
    ).compute_locked_digest()

    res_ok = generate_cv_candidate(
        snap,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC,
            locked_bullet_digests={"bul_claim_cvpub01": good_digest},
            generated_at=ts,
        ),
    )
    assert res_ok.status == "ready" and res_ok.document is not None

    # Setting locked=False on an expected locked bullet must be rejected!
    doc = res_ok.document
    proj_sec = next(s for s in doc.sections if s.section == CVSectionKind.PROJECTS)
    unlocked_bul = proj_sec.entries[0].bullets[0].model_copy(update={"locked": False})
    tampered_sec = proj_sec.model_copy(
        update={"entries": [proj_sec.entries[0].model_copy(update={"bullets": [unlocked_bul]})]}
    )
    tampered_doc = doc.model_copy(
        update={
            "sections": [
                tampered_sec if s.section == CVSectionKind.PROJECTS else s for s in doc.sections
            ]
        }
    )
    rep = validate_cv_document(
        tampered_doc,
        expected_snapshot_digest=doc.snapshot_digest,
        budget=ContentBudgetPolicy(),
        locked_bullet_digests={"bul_claim_cvpub01": good_digest},
    )
    assert rep.valid is False
    assert "unlocked_expected_locked_bullet:bul_claim_cvpub01" in rep.errors

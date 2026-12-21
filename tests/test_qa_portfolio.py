"""Group E tests: retained portfolio authorization, presentation scope & inventory proof."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime

from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import ApprovalRecord, CertificationRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    PatchFileOperation,
    PortfolioAchievement,
    PortfolioCertification,
    PortfolioContent,
    PortfolioEducation,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline
from careeros.qa.models import QAGateStatus
from careeros.qa.portfolio import (
    InventoryCompletenessProof,
    run_inventory_completeness_gate,
    run_portfolio_qa_gate,
)

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
_EVAL = date(2026, 12, 21)
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"


def test_portfolio_gate_absent_passes() -> None:
    snap = build_synthetic_cv_snapshot()
    res = run_portfolio_qa_gate(snap, portfolio_content=None, evaluation_date=_EVAL)
    assert res.status == QAGateStatus.PASS


def test_portfolio_gate_blocks_unauthorized_retained_entities_and_bad_cv() -> None:
    snap = build_synthetic_cv_snapshot()
    pdf_bytes = b"%PDF-1.4 valid synthetic cv"
    pdf_sha = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"

    cert_exp = CertificationRecord(
        id="cert_qae01",
        title="Expired Cert",
        issuer="Guild",
        issue_date=date(2023, 1, 1),
        expiry_date=date(2024, 1, 1),
        verification_state=VerificationState.ISSUER_VERIFIED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    snap2 = snap.model_copy(update={"certifications": [cert_exp]})
    content = PortfolioContent(
        projects=[PortfolioProject(id="proj_cvpub01", title="P", summary="S")],
        certifications=[PortfolioCertification(id="cert_qae01", title="Expired", issuer="Guild")],
        skills=[PortfolioSkill(id="skill_cvpy01", name="Python", category="language")],
        achievements=[PortfolioAchievement(id="ach_qae01", title="Win", year=2025)],
        educations=[PortfolioEducation(id="edu_qae01", institution="U", program="BSc")],
        public_cv=PortfolioPublicCV(artifact_id="cvpub_qa1", sha256=_SHA_A),
    )
    res = run_portfolio_qa_gate(
        snap2,
        portfolio_content=content,
        evaluation_date=_EVAL,
        public_cv_pdf_bytes=pdf_bytes,
    )
    assert res.status == QAGateStatus.FAIL
    for code in (
        "portfolio_project_approval_missing",
        "portfolio_cert_unauthorized_or_expired",
        "portfolio_cert_evidence_missing",
        "portfolio_skill_unauthorized",
        "portfolio_achievement_unauthorized",
        "portfolio_education_unauthorized",
        "portfolio_public_cv_sha256_mismatch",
    ):
        assert code in res.finding_codes
    assert pdf_sha != _SHA_A


def test_portfolio_gate_presentation_and_patch_scope_guards() -> None:
    snap = build_synthetic_cv_snapshot()
    cfg = AdapterConfig()
    base = build_synthetic_portfolio_baseline().model_copy(
        update={"presentation_digests": {"src/App.tsx": _SHA_A, "src/index.css": _SHA_A}}
    )
    manifest = AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.INVALID_CONTENT,
        presentation_digests={"src/App.tsx": _SHA_B},
        issues=["presentation_file_unreadable_or_oversized"],
    )
    from careeros.portfolio.models import CandidatePatchPlan

    bad_patch = CandidatePatchPlan(
        status="blocked",
        adapter_id=cfg.adapter_id,
        source_revision="rev_1",
        baseline_digest=_SHA_B,
        ownership_policy_digest=_SHA_A,
        plan_digest=_SHA_A,
        candidate_id="cand_bad01",
        operations=[
            PatchFileOperation(
                relative_path="src/index.css",
                operation="write_json",
                expected_current_digest=_SHA_A,
                new_sha256=_SHA_B,
                content_bytes_len=10,
            )
        ],
    )
    res = run_portfolio_qa_gate(
        snap,
        portfolio_content=PortfolioContent(),
        evaluation_date=_EVAL,
        config=cfg,
        manifest=manifest,
        baseline=base,
        patch_plan=bad_patch,
    )
    assert res.status == QAGateStatus.FAIL
    for code in (
        "portfolio_adapter_not_ready",
        "portfolio_presentation_unverified",
        "portfolio_presentation_changed",
        "portfolio_presentation_digest_missing",
        "portfolio_patch_stale_baseline",
        "portfolio_patch_not_ready",
        "portfolio_patch_path_forbidden",
    ):
        assert code in res.finding_codes

    # Valid path check succeeds
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    snap_ok = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                ApprovalRecord(
                    id="appr_portok1",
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
            ]
        }
    )
    assert DEFAULT_CONTENT_PATH == cfg.content_path
    ok_res = run_portfolio_qa_gate(
        snap_ok,
        portfolio_content=PortfolioContent(
            projects=[PortfolioProject(id="proj_cvpub01", title=pub_proj.title, summary="Ok")]
        ),
        evaluation_date=_EVAL,
    )
    assert ok_res.status == QAGateStatus.PASS


def test_inventory_completeness_gate() -> None:
    assert (
        "inventory_completeness_proof_missing"
        in run_inventory_completeness_gate(None).finding_codes
    )
    partial = InventoryCompletenessProof(
        source_revision="rev_1",
        complete=False,
        status="partial",
        collection_digest=None,
    )
    p_res = run_inventory_completeness_gate(partial, expected_source_revision="rev_2")
    assert p_res.status == QAGateStatus.FAIL
    assert "inventory_incomplete_partial" in p_res.finding_codes
    assert "inventory_collection_digest_missing" in p_res.finding_codes
    assert "inventory_source_revision_mismatch" in p_res.finding_codes

    complete = InventoryCompletenessProof(
        source_revision="rev_2",
        complete=True,
        status="complete",
        collection_digest=_SHA_A,
    )
    assert (
        run_inventory_completeness_gate(complete, expected_source_revision="rev_2").status
        == QAGateStatus.PASS
    )


def test_portfolio_gate_missing_repo_invalid_cert_ev_and_valid_full_bundle() -> None:
    snap = build_synthetic_cv_snapshot()
    cfg = AdapterConfig()
    pdf_bytes = b"%PDF-1.4 matching synthetic public cv"
    pdf_sha = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"

    # 1. Invalid portfolio content (unsafe URL) + missing project + repo unavailable + bad cert ev
    from careeros.knowledge.entities import AchievementRecord, EducationRecord, EvidenceRecord

    ev_stale = EvidenceRecord(**{**snap.evidence[0].model_dump(), "is_current": False})
    cert_bad_ev = CertificationRecord(
        id="cert_qabe1",
        title="Bad Ev Cert",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=date(2028, 1, 1),
        verification_state=VerificationState.ISSUER_VERIFIED,
        evidence_ids=[ev_stale.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    priv_repo_proj = pub_proj.model_copy(
        update={"id": "proj_qarep1", "repo_ids": ["repo_cvpriv01"]}
    )
    sk_py = next(s for s in snap.skills if s.id == "skill_cvpy01")
    ach = AchievementRecord(
        id="ach_qaok1",
        title="Award",
        achieved_date=date(2026, 1, 1),
        issuer="Guild",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    edu = EducationRecord(
        id="edu_qaok1",
        institution="Tech Univ",
        degree="BSc",
        start_date=date(2022, 1, 1),
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    cert_ok = CertificationRecord(
        id="cert_qaok1",
        title="Valid Cert",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=date(2028, 1, 1),
        verification_state=VerificationState.OWNER_CONFIRMED,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=_TS,
        updated_at=_TS,
    )
    apprs = [
        ApprovalRecord(
            id=f"appr_qap{i}",
            target_id=rid,
            target_digest=record_content_digest(rec),
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            decision="approved",
            approved_at=_TS,
            approver="owner",
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=_TS,
            updated_at=_TS,
        )
        for i, (rid, rec) in enumerate(
            [
                (pub_proj.id, pub_proj),
                (priv_repo_proj.id, priv_repo_proj),
                (cert_bad_ev.id, cert_bad_ev),
                (cert_ok.id, cert_ok),
                (sk_py.id, sk_py),
                (ach.id, ach),
                (edu.id, edu),
            ]
        )
    ]
    snap_full = snap.model_copy(
        update={
            "evidence": [ev_stale, *snap.evidence[1:]],
            "projects": [*snap.projects, priv_repo_proj],
            "certifications": [cert_bad_ev, cert_ok],
            "achievements": [ach],
            "educations": [edu],
            "approvals": [*snap.approvals, *apprs],
        }
    )

    bad_content = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_qamis1",
                title="Missing",
                summary="S",
                github_url="http://insecure.example.com",
            ),
            PortfolioProject(id=priv_repo_proj.id, title="PrivRepo", summary="S"),
        ],
        certifications=[
            PortfolioCertification(id="cert_qamis1", title="Missing", issuer="Guild"),
            PortfolioCertification(id=cert_bad_ev.id, title="BadEv", issuer="Guild"),
        ],
        public_cv=PortfolioPublicCV(artifact_id="cvpub_qam", sha256=pdf_sha),
    )
    bad_res = run_portfolio_qa_gate(
        snap_full,
        portfolio_content=bad_content,
        evaluation_date=_EVAL,
        public_cv_pdf_bytes=None,
    )
    assert "portfolio_unsafe_project_github_url" in bad_res.finding_codes
    assert "portfolio_project_unauthorized" in bad_res.finding_codes
    assert "portfolio_project_repo_ineligible" in bad_res.finding_codes
    assert "portfolio_cert_missing_or_superseded" in bad_res.finding_codes
    assert "portfolio_cert_evidence_invalid" in bad_res.finding_codes
    assert "portfolio_public_cv_bytes_missing" in bad_res.finding_codes

    # 2. Valid full approved portfolio bundle with matching manifest, baseline, patch, & CV bytes
    from careeros.portfolio.models import CandidatePatchPlan

    base = build_synthetic_portfolio_baseline().model_copy(
        update={"presentation_digests": {"src/App.tsx": _SHA_A}}
    )
    ok_manifest = AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.READY,
        presentation_digests={"src/App.tsx": _SHA_A},
        issues=[],
    )
    ok_patch = CandidatePatchPlan(
        status="ready",
        adapter_id=cfg.adapter_id,
        source_revision="rev_ok",
        baseline_digest=base.content_digest,
        ownership_policy_digest=_SHA_A,
        plan_digest=_SHA_A,
        candidate_id="cand_ok001",
        operations=[
            PatchFileOperation(
                relative_path=cfg.content_path,
                operation="write_json",
                expected_current_digest=_SHA_A,
                new_sha256=_SHA_B,
                content_bytes_len=10,
            )
        ],
    )
    ok_content = PortfolioContent(
        projects=[PortfolioProject(id=pub_proj.id, title=pub_proj.title, summary="Ok")],
        certifications=[PortfolioCertification(id=cert_ok.id, title=cert_ok.title, issuer="Guild")],
        skills=[PortfolioSkill(id=sk_py.id, name=sk_py.name, category=sk_py.category)],
        achievements=[PortfolioAchievement(id=ach.id, title=ach.title, year=2026)],
        educations=[PortfolioEducation(id=edu.id, institution=edu.institution, program=edu.degree)],
        public_cv=PortfolioPublicCV(artifact_id="cvpub_qok", sha256=pdf_sha),
    )
    ok_patch = ok_patch.model_copy(
        update={
            "ownership_policy_digest": base.ownership_policy_digest,
            "operations": [
                PatchFileOperation(
                    relative_path=cfg.content_path,
                    operation="write_json",
                    expected_current_digest=_SHA_A,
                    new_sha256=ok_content.compute_digest(),
                    content_bytes_len=len(ok_content.canonical_json().encode("utf-8")),
                )
            ],
        }
    )
    # Without public_cv_provenance, matching SHA-256 alone MUST fail closed (QA-F04)
    no_prov_res = run_portfolio_qa_gate(
        snap_full,
        portfolio_content=ok_content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=ok_patch,
        public_cv_pdf_bytes=pdf_bytes,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert no_prov_res.status == QAGateStatus.FAIL
    assert "portfolio_public_cv_provenance_missing" in no_prov_res.finding_codes

    # Without public_cv download link, full release context passes cleanly
    from careeros.portfolio.models import ChangePlan

    content_without_cv = ok_content.model_copy(update={"public_cv": None})
    cur_content = PortfolioContent()
    cp_dig = ChangePlan.compute_plan_digest(
        baseline_digest=base.content_digest,
        current_digest=cur_content.compute_digest(),
        proposal_digest=content_without_cv.compute_digest(),
        merged_digest=content_without_cv.compute_digest(),
        status="ready_to_apply",
    )
    ok_cp = ChangePlan(
        status="ready_to_apply",
        baseline_digest=base.content_digest,
        current_digest=cur_content.compute_digest(),
        proposal_digest=content_without_cv.compute_digest(),
        merged_content=content_without_cv,
        merged_digest=content_without_cv.compute_digest(),
        plan_digest=cp_dig,
    )
    ok_res = run_portfolio_qa_gate(
        snap_full,
        portfolio_content=content_without_cv,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=ok_patch.model_copy(
            update={
                "plan_digest": cp_dig,
                "candidate_id": f"cand_{cp_dig.removeprefix('sha256:')[:16]}",
                "operations": [
                    PatchFileOperation(
                        relative_path=cfg.content_path,
                        operation="write_json",
                        expected_current_digest=cur_content.compute_digest(),
                        new_sha256=content_without_cv.compute_digest(),
                        content_bytes_len=len(content_without_cv.canonical_json().encode("utf-8")),
                    )
                ],
            }
        ),
        change_plan=ok_cp,
        current_portfolio_content=cur_content,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert ok_res.status == QAGateStatus.PASS, ok_res.finding_codes


def test_qa_f04_public_cv_provenance_controls(monkeypatch: object) -> None:
    import pytest

    import careeros.qa.portfolio as qa_port
    from careeros.cv.models import (
        ContactDisclosurePolicy,
        CVAudience,
        CVGenerationRequest,
        CVTemplateConfig,
    )
    from careeros.cv.render_models import CVRenderResult
    from careeros.cv.render_pdf import load_packaged_typst_template
    from careeros.cv.service import generate_cv_candidate
    from careeros.cv.validation import strip_to_renderer_safe
    from careeros.qa.portfolio import PublicCVProvenance

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    snap = build_synthetic_cv_snapshot()
    policy = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=policy,
        generated_at=_TS,
    )
    cv_res = generate_cv_candidate(snap, req, owner_contact_policy=policy)
    assert cv_res.status == "ready" and cv_res.document is not None
    doc = cv_res.document
    view = strip_to_renderer_safe(doc)
    tmpl = CVTemplateConfig()
    _, res_sha = load_packaged_typst_template()
    pdf_bytes = b"%PDF-1.4 genuine synthetic public cv"
    docx_bytes = b"PK\x03\x04 synthetic docx"
    pdf_sha = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
    rr = CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=res_sha,
        template_config_digest=tmpl.template_digest(),
        final_semantic_digest=doc.compute_semantic_digest(),
        final_content_digest=view.content_digest,
        final_projection_digest=view.compute_projection_digest(),
        rendered_at=_TS,
    )
    prov = PublicCVProvenance(
        cv_document=doc,
        cv_view=view,
        cv_template=tmpl,
        cv_render_result=rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        source_revision="rev_cv01",
    )
    content = PortfolioContent(public_cv=PortfolioPublicCV(artifact_id="cvpub_p01", sha256=pdf_sha))

    def _fake_art_pass(**_kw: object) -> tuple[object, dict[str, str], dict[str, str]]:
        from careeros.qa.models import QAGateResult, QASeverity

        return (
            QAGateResult(
                gate_id="qa_artifact_byte_integrity",
                status=QAGateStatus.PASS,
                severity=QASeverity.CRITICAL,
            ),
            {"cv.pdf.text": "public@example.dev", "cv.docx.text": "public@example.dev"},
            {"pdf": pdf_sha},
        )

    monkeypatch.setattr(qa_port, "run_artifact_integrity_gate", _fake_art_pass)

    # Group A: Valid provenance positive control passes
    ok = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        public_cv_provenance=prov,
        public_cv_pdf_bytes=pdf_bytes,
        expected_source_revision="rev_cv01",
        owner_contact_policy=policy,
    )
    assert ok.status == QAGateStatus.PASS, ok.finding_codes

    # Group B: Forged PDF bytes conflict, stale revision, missing policy (privacy leak), empty bytes
    conflict = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        public_cv_provenance=prov,
        public_cv_pdf_bytes=b"%PDF-1.4 forged",
        expected_source_revision="rev_stale",
        owner_contact_policy=None,
    )
    assert "portfolio_public_cv_bytes_conflict" in conflict.finding_codes
    assert "portfolio_public_cv_source_revision_mismatch" in conflict.finding_codes
    assert "portfolio_public_cv_privacy_failed" in conflict.finding_codes

    empty_pdf = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        public_cv_provenance=prov.model_copy(update={"pdf_bytes": b""}),
        expected_source_revision="rev_cv01",
        owner_contact_policy=policy,
    )
    assert "portfolio_public_cv_bytes_missing" in empty_pdf.finding_codes

    # Private CV passed as public fails closed
    priv_doc = doc.model_copy(
        update={"audience": CVAudience.PRIVATE, "destination": PublicationDestination.PRIVATE_CV}
    )
    priv_res = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        public_cv_provenance=prov.model_copy(update={"cv_document": priv_doc}),
        expected_source_revision="rev_cv01",
        owner_contact_policy=policy,
    )
    assert "portfolio_public_cv_not_public" in priv_res.finding_codes

    # Tampered template/projection fails grounding & final CV checks
    bad_rr = rr.model_copy(update={"final_semantic_digest": _SHA_A})
    tampered_res = run_portfolio_qa_gate(
        snap,
        portfolio_content=content.model_copy(
            update={"public_cv": PortfolioPublicCV(artifact_id="cvpub_p02", sha256=_SHA_B)}
        ),
        evaluation_date=_EVAL,
        public_cv_provenance=prov.model_copy(update={"cv_render_result": bad_rr}),
        expected_source_revision="rev_cv01",
        owner_contact_policy=policy,
    )
    assert "portfolio_public_cv_sha256_mismatch" in tampered_res.finding_codes
    assert "portfolio_public_cv_final_cv_failed" in tampered_res.finding_codes


def test_qa_f08_mandatory_context_and_patch_consistency() -> None:
    from careeros.portfolio.models import CandidatePatchPlan

    snap = build_synthetic_cv_snapshot()
    cfg = AdapterConfig(presentation_paths=["src/App.tsx"])
    base = build_synthetic_portfolio_baseline().model_copy(
        update={"presentation_digests": {"src/App.tsx": _SHA_A}}
    )
    content = PortfolioContent()

    # Group C: Missing mandatory release context fails closed
    missing = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        require_release_context=True,
    )
    for code in (
        "portfolio_config_missing",
        "portfolio_manifest_missing",
        "portfolio_baseline_missing",
        "portfolio_patch_plan_missing",
        "portfolio_change_plan_missing",
        "portfolio_current_content_missing",
        "portfolio_source_revision_missing",
    ):
        assert code in missing.finding_codes

    # Empty presentation_digests & mismatched adapter identity & unexpected path
    empty_base = base.model_copy(
        update={
            "adapter_id": "adp_wrong01",
            "content_digest": _SHA_B,
            "presentation_digests": {},
        }
    )
    bad_manifest = AdapterManifest(
        adapter_id="adp_wrong02",
        status=AdapterStatus.READY,
        presentation_digests={"src/Extra.tsx": _SHA_A},
        issues=[],
    )
    bad_patch = CandidatePatchPlan(
        status="no_op",
        adapter_id="adp_wrong03",
        source_revision="rev_wrong",
        baseline_digest=_SHA_B,
        ownership_policy_digest=_SHA_B,
        plan_digest=_SHA_A,
        candidate_id="cand_bad02",
        operations=[
            PatchFileOperation(
                relative_path=cfg.content_path,
                operation="write_json",
                expected_current_digest=_SHA_A,
                new_sha256=_SHA_B,
                content_bytes_len=5,
            )
        ],
    )
    res_bad = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=bad_manifest,
        baseline=empty_base,
        patch_plan=bad_patch,
        expected_source_revision="rev_expected",
        require_release_context=True,
    )
    for code in (
        "portfolio_baseline_adapter_mismatch",
        "portfolio_baseline_digest_tampered",
        "portfolio_presentation_context_empty",
        "portfolio_adapter_identity_mismatch",
        "portfolio_presentation_digest_missing",
        "portfolio_patch_adapter_mismatch",
        "portfolio_patch_revision_mismatch",
        "portfolio_patch_ownership_digest_mismatch",
        "portfolio_patch_contradictory_noop",
        "portfolio_patch_content_digest_mismatch",
    ):
        assert code in res_bad.finding_codes

    # Unexpected presentation path in manifest & contradictory ready plan
    unexp_manifest = AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.READY,
        presentation_digests={"src/App.tsx": _SHA_A, "src/Rogue.tsx": _SHA_B},
        issues=[],
    )
    empty_ready = CandidatePatchPlan(
        status="ready",
        adapter_id=cfg.adapter_id,
        source_revision="rev_ok",
        baseline_digest=base.content_digest,
        ownership_policy_digest=base.ownership_policy_digest,
        plan_digest=_SHA_A,
        candidate_id="cand_empty01",
        operations=[],
    )
    res_unexp = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=unexp_manifest,
        baseline=base,
        patch_plan=empty_ready,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert "portfolio_presentation_unexpected_path" in res_unexp.finding_codes
    assert "portfolio_patch_contradictory_ready" in res_unexp.finding_codes

    # Valid no_op positive control passes
    from careeros.portfolio.models import ChangePlan

    noop_cp_dig = ChangePlan.compute_plan_digest(
        baseline_digest=base.content_digest,
        current_digest=content.compute_digest(),
        proposal_digest=content.compute_digest(),
        merged_digest=content.compute_digest(),
        status="no_op",
    )
    noop_cp = ChangePlan(
        status="no_op",
        baseline_digest=base.content_digest,
        current_digest=content.compute_digest(),
        proposal_digest=content.compute_digest(),
        merged_content=content,
        merged_digest=content.compute_digest(),
        plan_digest=noop_cp_dig,
    )
    ok_manifest = AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.READY,
        presentation_digests={"src/App.tsx": _SHA_A},
        issues=[],
    )
    ok_noop = CandidatePatchPlan(
        status="no_op",
        adapter_id=cfg.adapter_id,
        source_revision="rev_ok",
        baseline_digest=base.content_digest,
        ownership_policy_digest=base.ownership_policy_digest,
        plan_digest=noop_cp_dig,
        candidate_id=f"cand_{noop_cp_dig.removeprefix('sha256:')[:16]}",
        operations=[],
    )
    res_noop = run_portfolio_qa_gate(
        snap,
        portfolio_content=content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=ok_noop,
        change_plan=noop_cp,
        current_portfolio_content=content,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert res_noop.status == QAGateStatus.PASS, res_noop.finding_codes


def test_qa_f05_authoritative_inventory_evidence() -> None:
    import json
    from datetime import timedelta
    from typing import Literal

    from careeros.change_detection import SyncState
    from careeros.models.checkpoint import SynchronisationCheckpoint
    from careeros.models.run import ReasonCode, TriggerType
    from careeros.qa.portfolio import AuthoritativeInventoryEvidence
    from careeros.vault.models import ExecutionStateRecord, VaultRevisionHandle, VaultStateBundle
    from careeros.vault.orchestrator import CollectionCycleSummary

    def _make_handle(bundle: VaultStateBundle, rev: str) -> VaultRevisionHandle:
        m_json = json.dumps(
            bundle.manifest.model_dump(mode="json", warnings="error"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return VaultRevisionHandle(
            revision_id=rev,
            manifest_digest=f"sha256:{hashlib.sha256(m_json.encode('utf-8')).hexdigest()}",
        )

    def _make_bundle(
        *,
        status: Literal["initialized", "idle", "partial", "completed", "failed"] = "completed",
        trigger: TriggerType = TriggerType.SCHEDULE,
        last_full: datetime | None = _TS,
        pending: bool = False,
        inaccessible: tuple[str, ...] = (),
        err_code: str | None = None,
    ) -> VaultStateBundle:
        snap = build_synthetic_cv_snapshot()
        return VaultStateBundle.build_validated(
            knowledge=snap,
            sync_state=SyncState(),
            continuation=None,
            checkpoint=SynchronisationCheckpoint(
                last_attempted_execution=_TS,
                last_successful_full_reconciliation=last_full,
            ),
            execution_state=ExecutionStateRecord(
                run_id="run_qa_inv01",
                status=status,
                last_trigger=trigger,
                last_collection_completed_at=_TS if last_full else None,
                pending_continuation=pending,
                inaccessible_node_ids=inaccessible,
                last_error_code=err_code,
                updated_at=_TS,
            ),
            revision=1,
            updated_at=_TS,
        )

    proof = InventoryCompletenessProof(
        source_revision="rev_src1", complete=True, status="complete", collection_digest=_SHA_A
    )
    ok_bundle = _make_bundle()
    ok_handle = _make_handle(ok_bundle, "vault_rev_1")
    ok_summary = CollectionCycleSummary(
        run_id="run_qa_inv01",
        executed=True,
        reason=ReasonCode.INTERVAL_ELAPSED,
        status="completed",
        complete_inventory=True,
        discovery_complete=True,
        pending_continuation=False,
        observed_count=1,
        revision_id="vault_rev_1",
        last_successful_full_reconciliation=_TS,
    )
    ok_ev = AuthoritativeInventoryEvidence(
        bundle=ok_bundle,
        revision_handle=ok_handle,
        summary=ok_summary,
        max_age_hours=24,
        evaluation_time=_TS + timedelta(hours=2),
    )

    # Group A: Valid executed full collection passes
    res_ok = run_inventory_completeness_gate(
        proof,
        expected_source_revision="rev_src1",
        authoritative_evidence=ok_ev,
        expected_snapshot_digest=ok_bundle.knowledge.compute_digest(),
        expected_vault_revision="vault_rev_1",
        require_authoritative_evidence=True,
    )
    assert res_ok.status == QAGateStatus.PASS, res_ok.finding_codes

    # Missing authoritative evidence fails closed when required
    res_miss = run_inventory_completeness_gate(
        proof, expected_source_revision="rev_src1", require_authoritative_evidence=True
    )
    assert "inventory_authoritative_evidence_missing" in res_miss.finding_codes

    # Group B: Wrong vault rev, snapshot mismatch, stale age, uninitialized, manual preview,
    # pending continuation, inaccessible repo, error code, summary failure
    bad_bundle = _make_bundle(
        status="partial",
        trigger=TriggerType.MANUAL_PREVIEW,
        last_full=None,
        pending=True,
        inaccessible=("R_locked01",),
        err_code="rate_limit",
    )
    bad_handle = _make_handle(bad_bundle, "vault_rev_wrong")
    bad_summary = ok_summary.model_copy(
        update={
            "status": "partial",
            "complete_inventory": False,
            "discovery_complete": False,
            "pending_continuation": True,
            "inaccessible_node_ids": ("R_locked01",),
            "partial_failures": ("timeout",),
            "revision_id": "vault_rev_other",
        }
    )
    res_bad = run_inventory_completeness_gate(
        proof,
        expected_source_revision="rev_src1",
        authoritative_evidence=AuthoritativeInventoryEvidence(
            bundle=bad_bundle, revision_handle=bad_handle, summary=bad_summary
        ),
        expected_snapshot_digest=_SHA_B,
        expected_vault_revision="vault_rev_1",
    )
    for code in (
        "inventory_vault_revision_mismatch",
        "inventory_snapshot_digest_mismatch",
        "inventory_vault_uninitialized_or_no_full_sync",
        "inventory_manual_preview_not_authoritative",
        "inventory_continuation_pending",
        "inventory_inaccessible_repositories",
        "inventory_collection_error_recorded",
        "inventory_summary_incomplete",
        "inventory_summary_discovery_incomplete",
        "inventory_summary_failures_present",
        "inventory_summary_revision_mismatch",
    ):
        assert code in res_bad.finding_codes

    # Stale inventory exceeds max_age_hours
    stale_ev = ok_ev.model_copy(update={"evaluation_time": _TS + timedelta(hours=48)})
    res_stale = run_inventory_completeness_gate(proof, authoritative_evidence=stale_ev)
    assert "inventory_evidence_stale" in res_stale.finding_codes

    # Trusted freshness_policy overrides candidate-supplied time/age and rejects future checkpoint
    from careeros.qa.portfolio import InventoryFreshnessPolicy

    future_pol = InventoryFreshnessPolicy(
        evaluation_time=_TS - timedelta(hours=1), max_age_hours=24
    )
    res_future = run_inventory_completeness_gate(
        proof,
        authoritative_evidence=ok_ev,
        freshness_policy=future_pol,
        require_freshness_policy=True,
    )
    assert "inventory_checkpoint_in_future" in res_future.finding_codes

    # Missing required freshness_policy fails closed
    res_no_pol = run_inventory_completeness_gate(
        proof, authoritative_evidence=ok_ev, require_freshness_policy=True
    )
    assert "inventory_freshness_policy_missing" in res_no_pol.finding_codes

    # Tampered manifest_digest fails closed
    tampered_handle = ok_handle.model_copy(update={"manifest_digest": _SHA_B})
    res_tamp = run_inventory_completeness_gate(
        proof, authoritative_evidence=ok_ev.model_copy(update={"revision_handle": tampered_handle})
    )
    assert "inventory_vault_manifest_digest_mismatch" in res_tamp.finding_codes


def test_qa_f08_change_plan_noop_and_duplicate_ops() -> None:
    from careeros.portfolio.models import CandidatePatchPlan, ChangePlan

    snap = build_synthetic_cv_snapshot()
    cfg = AdapterConfig(presentation_paths=["src/App.tsx"])
    base = build_synthetic_portfolio_baseline().model_copy(
        update={"presentation_digests": {"src/App.tsx": _SHA_A}}
    )
    ok_manifest = AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.READY,
        presentation_digests={"src/App.tsx": _SHA_A},
        issues=[],
    )
    cand_content = PortfolioContent(
        projects=[PortfolioProject(id="proj_chg01", title="Changed", summary="S")]
    )
    cur_content = PortfolioContent()

    # Changed candidate declared as no_op MUST fail
    bad_noop = CandidatePatchPlan(
        status="no_op",
        adapter_id=cfg.adapter_id,
        source_revision="rev_ok",
        baseline_digest=base.content_digest,
        ownership_policy_digest=base.ownership_policy_digest,
        plan_digest=_SHA_A,
        candidate_id="cand_noopbad",
        operations=[],
    )
    res_noop = run_portfolio_qa_gate(
        snap,
        portfolio_content=cand_content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=bad_noop,
        current_portfolio_content=cur_content,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert "portfolio_patch_noop_content_changed" in res_noop.finding_codes

    # Tampered ChangePlan, blocked status, wrong candidate_id, dup op, wrong length & current digest
    bad_cp = ChangePlan(
        status="blocked",
        baseline_digest=_SHA_B,
        current_digest=_SHA_A,
        proposal_digest=_SHA_A,
        merged_content=cand_content,
        merged_digest=_SHA_B,
        plan_digest=_SHA_A,
    )
    op_bad = PatchFileOperation(
        relative_path=cfg.content_path,
        operation="write_json",
        expected_current_digest=_SHA_B,
        new_sha256=cand_content.compute_digest(),
        content_bytes_len=1,
    )
    bad_ready = CandidatePatchPlan(
        status="ready",
        adapter_id=cfg.adapter_id,
        source_revision="rev_ok",
        baseline_digest=base.content_digest,
        ownership_policy_digest=base.ownership_policy_digest,
        plan_digest=_SHA_B,
        candidate_id="cand_wrongid",
        operations=[op_bad, op_bad],
    )
    res_cp = run_portfolio_qa_gate(
        snap,
        portfolio_content=cand_content,
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=bad_ready,
        change_plan=bad_cp,
        current_portfolio_content=cur_content,
        trusted_current_file_digest=_SHA_A,
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    for code in (
        "portfolio_change_plan_digest_tampered",
        "portfolio_change_plan_merged_digest_tampered",
        "portfolio_change_plan_current_digest_mismatch",
        "portfolio_change_plan_merged_candidate_mismatch",
        "portfolio_change_plan_baseline_mismatch",
        "portfolio_change_plan_not_ready",
        "portfolio_patch_plan_digest_mismatch",
        "portfolio_patch_candidate_id_mismatch",
        "portfolio_patch_duplicate_operation",
        "portfolio_patch_content_length_mismatch",
        "portfolio_patch_current_file_digest_mismatch",
    ):
        assert code in res_cp.finding_codes

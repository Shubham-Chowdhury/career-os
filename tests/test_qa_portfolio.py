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
    ok_res = run_portfolio_qa_gate(
        snap_full,
        portfolio_content=ok_content.model_copy(update={"public_cv": None}),
        evaluation_date=_EVAL,
        config=cfg,
        manifest=ok_manifest,
        baseline=base,
        patch_plan=ok_patch.model_copy(
            update={
                "operations": [
                    PatchFileOperation(
                        relative_path=cfg.content_path,
                        operation="write_json",
                        expected_current_digest=_SHA_A,
                        new_sha256=ok_content.model_copy(
                            update={"public_cv": None}
                        ).compute_digest(),
                        content_bytes_len=10,
                    )
                ]
            }
        ),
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
        plan_digest=_SHA_A,
        candidate_id="cand_noop01",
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
        expected_source_revision="rev_ok",
        require_release_context=True,
    )
    assert res_noop.status == QAGateStatus.PASS, res_noop.finding_codes

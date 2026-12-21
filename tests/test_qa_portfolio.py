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
    assert "inventory_completeness_proof_missing" in run_inventory_completeness_gate(
        None
    ).finding_codes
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
    assert run_inventory_completeness_gate(
        complete, expected_source_revision="rev_2"
    ).status == QAGateStatus.PASS

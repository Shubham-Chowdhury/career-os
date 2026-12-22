"""Security regression tests Groups A-F for Prompt 015-B (`MOD-08`, `T-702` Part 2A)."""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import pytest

from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QAStatus,
    TrustedExecutionReceipt,
    compute_qa_report_digest,
)
from careeros.release.approval import (
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    TrustedAuthorizationContext,
    authorize_approval_transition,
    authorize_deployment_transition,
    verify_release_approval,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
    validate_asset_path_map,
    validate_safe_public_asset_path,
    verify_artifact_inventory,
    verify_manifest_integrity,
)
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    FileReleaseStorage,
    InMemoryReleaseStorage,
    build_release_store_snapshot,
    validate_release_store_snapshot,
)
from careeros.release.verification import SyntheticDeploymentVerifier

_T0 = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%%EOF\n"
_PORTFOLIO_OBJ = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO_OBJ.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_SHA = _PORTFOLIO_OBJ.compute_digest()
_SNAP_SHA = f"sha256:{'1' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-hmac-key-for-unit-tests-only-1234"
_ISSUER = "ci_verifier"


def _auth() -> HmacReceiptAuthority:
    return HmacReceiptAuthority(
        {"k1": _KEY},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset(
                    {
                        "qa_execution",
                        "release_approval",
                        "deployment_authorization",
                        "deployment_verification",
                        "recovery_verification",
                    }
                ),
            )
        },
    )


def _ctx() -> TrustedAuthorizationContext:
    return TrustedAuthorizationContext(
        evaluation_time=_T0,
        policy_version="1.0.0",
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_deployment_target="portfolio_synth",
    )


class _StubApprovalVerifier:
    def __init__(self, *, accept: bool = True, boom: bool = False) -> None:
        self._accept = accept
        self._boom = boom

    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool:
        if self._boom:
            raise RuntimeError("secret-internal-failure")
        return self._accept and approval.release_id == expected_binding.release_id


def _qa_bundle(
    *,
    classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
    release_ready: bool = False,
) -> tuple[QAReport, QAReportBindings, TrustedExecutionReceipt]:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(
            gate_id=g,
            status=QAGateStatus.PASS if release_ready else QAGateStatus.NOT_RUN,
        )
        for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=_SNAP_SHA,
        source_revision="rev_base_001",
        portfolio_content_digest=_CONTENT_SHA,
        public_cv_pdf_digest=_CV_SHA,
    )
    status = QAStatus.RELEASE_READY if release_ready else QAStatus.CORE_PASSED
    digest = compute_qa_report_digest(
        schema_version="1.0.0",
        status=status,
        core_qa_passed=True,
        release_ready=release_ready,
        evidence_classification=classification,
        bindings=bindings,
        gates=gates,
    )
    report = QAReport(
        status=status,
        core_qa_passed=True,
        release_ready=release_ready,
        evidence_classification=classification,
        bindings=bindings,
        gates=gates,
        report_digest=digest,
        evaluated_at=_T0,
    )
    receipt = TrustedExecutionReceipt(
        execution_id="exec_001",
        report_digest=report.report_digest,
        snapshot_digest=_SNAP_SHA,
        candidate_id="rel_20261222_100",
        evidence_classification=classification,
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    return report, bindings, receipt


def _binding(qa_report: QAReport) -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id="rel_20261222_100",
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision="rev_base_001",
        approved_content_digest=_CONTENT_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={
            _CV_PATH: _CV_SHA,
            _CONTENT_PATH: f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}",
        },
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_report.report_digest,
        evidence_classification="synthetic",
    )


def _approval(binding: CandidateApprovalBinding) -> ReleaseApprovalSubmission:
    return ReleaseApprovalSubmission(
        approval_id="appr_100",
        release_id=binding.release_id,
        approver="owner_real",
        decision="approved",
        input_snapshot_digest=binding.input_snapshot_digest,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        approved_content_digest=binding.approved_content_digest,
        cv_pdf_digest=binding.cv_pdf_digest,
        public_asset_digests=binding.public_asset_digests,
        qa_report_digest=binding.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )


def _manifest(binding: CandidateApprovalBinding) -> ReleaseManifestV2:
    base = ReleaseManifestV2(
        release_id=binding.release_id,
        input_snapshot_digest=binding.input_snapshot_digest,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        approved_content_digest=binding.approved_content_digest,
        cv_pdf_digest=binding.cv_pdf_digest,
        public_asset_digests=binding.public_asset_digests,
        rendering_tool_versions=binding.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    return base.model_copy(update={"manifest_digest": compute_manifest_digest(base)})


def _published_lifecycle(
    binding: CandidateApprovalBinding,
) -> tuple[ReleaseLifecycleRecord, AuthenticatedReceiptEnvelope]:
    """Build a valid synthetic PUBLISHED lifecycle + verification receipt for store fixtures."""
    auth = _auth()
    b_digest = compute_candidate_binding_digest(binding)
    rec = create_draft_release(candidate_binding=binding, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e1",
            release_id=rec.release_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="validate",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e2",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )
    appr_env = auth.issue_receipt(
        receipt_id="rcpt_pub_appr",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=b_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e3",
            release_id=rec.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=binding.release_id,
            binding_digest=b_digest,
            expected_payload_digest=b_digest,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_digest,
        trusted_evaluation_time=_T0,
    )
    dep_env = auth.issue_receipt(
        receipt_id="rcpt_pub_dep",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=b_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e4",
            release_id=rec.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_identifier="dep_store_001",
            target_commit_sha="commit_001",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=binding.release_id,
            binding_digest=b_digest,
            expected_payload_digest=b_digest,
            authority_mode="simulation",
            receipt_envelope=dep_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_digest,
        trusted_evaluation_time=_T0,
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e5",
            release_id=rec.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    dep_ev = DeploymentVerificationEvidence(
        release_id=binding.release_id,
        binding_digest=b_digest,
        expected_source_revision=binding.expected_portfolio_revision,
        deployment_target="portfolio_synth",
        target_commit_sha="commit_001",
        deployment_identifier="dep_store_001",
        expected_content_digest=binding.approved_content_digest,
        observed_content_digest=binding.approved_content_digest,
        expected_cv_sha256=binding.cv_pdf_digest,
        observed_cv_sha256=binding.cv_pdf_digest,
        observed_artifact_digests=dict(binding.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id="synth_v1",
    )
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_pub_vr",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    pub_rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="pub_e6",
            release_id=rec.release_id,
            expected_revision=5,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=_T0,
            actor="job_9",
            reason="published",
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=binding.cv_pdf_digest,
            ),
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id="synth_v1"),
        verification_receipt_envelope=vr_env,
        expected_deployment_target="portfolio_synth",
        allow_synthetic_deployment_evidence=True,
    )
    return pub_rec, vr_env


def test_group_a_b_receipt_auth_and_end_to_end_authorization() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa_bundle(classification="synthetic", release_ready=True)
    binding = _binding(qa_rep)
    approval = _approval(binding)
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
    )
    auth = _auth()
    qa_env = auth.issue_receipt(
        receipt_id="rcpt_qa_001",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=qa_rep.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )
    qa_adapter = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=qa_env,
        expected_issuer_id=_ISSUER,
        expected_release_id=binding.release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    artifacts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}
    ctx = _ctx()

    # Valid simulation approval & deployment authorization
    appr_tok, appr_errs = authorize_approval_transition(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_base_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_adapter,
        artifact_bytes=artifacts,
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        expected_lifecycle_revision=2,
        for_production=False,
    )
    assert appr_tok is not None and appr_errs == []

    # Production authorization always disabled in Part 2A
    no_prod, prod_errs = authorize_approval_transition(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_base_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_adapter,
        artifact_bytes=artifacts,
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        expected_lifecycle_revision=2,
        for_production=True,
    )
    assert no_prod is None and prod_errs == ["production_publishing_disabled"]

    dep_tok, dep_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_base_001",
        deployment_target="portfolio_synth",
        approval_envelope=appr_tok.receipt_envelope,
        original_approval=approval,
        approval_issuer_verifier=_StubApprovalVerifier(),
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_adapter,
        artifact_bytes=artifacts,
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        expected_lifecycle_revision=3,
        deployment_identifier="dep_001",
        expected_approval_payload_digest=appr_tok.expected_payload_digest,
        for_production=False,
    )
    assert dep_tok is not None and dep_errs == []

    # Unauthorized deployment target, missing original approval, verifier, artifacts
    bad_dep, bad_dep_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_changed",
        deployment_target="portfolio_prod",
        approval_envelope=None,
        original_approval=None,
        approval_issuer_verifier=None,
        qa_report=None,
        expected_qa_bindings=qa_bind,
        execution_receipt=None,
        receipt_verifier=None,
        artifact_bytes=None,
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        expected_lifecycle_revision=3,
        deployment_identifier=None,
        for_production=False,
    )
    assert bad_dep is None
    for code in (
        "portfolio_revision_changed",
        "unauthorized_deployment_target",
        "deployment_identifier_required",
        "original_approval_required",
        "artifact_bytes_required",
        "receipt_envelope_missing",
        "expected_approval_payload_digest_required",
        "qa_report_missing",
    ):
        assert code in bad_dep_errs

    # Independent negative controls for missing envelope vs missing expected digest
    _, miss_env_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_base_001",
        deployment_target="portfolio_synth",
        approval_envelope=None,
        original_approval=approval,
        approval_issuer_verifier=_StubApprovalVerifier(),
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_adapter,
        artifact_bytes=artifacts,
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        expected_lifecycle_revision=3,
        deployment_identifier="dep_001",
        expected_approval_payload_digest=appr_tok.expected_payload_digest,
        for_production=False,
    )
    assert "receipt_envelope_missing" in miss_env_errs
    assert "expected_approval_payload_digest_required" not in miss_env_errs

    _, miss_dig_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_base_001",
        deployment_target="portfolio_synth",
        approval_envelope=appr_tok.receipt_envelope,
        original_approval=approval,
        approval_issuer_verifier=_StubApprovalVerifier(),
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_adapter,
        artifact_bytes=artifacts,
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        expected_lifecycle_revision=3,
        deployment_identifier="dep_001",
        expected_approval_payload_digest=None,
        for_production=False,
    )
    assert "expected_approval_payload_digest_required" in miss_dig_errs
    assert "receipt_envelope_missing" not in miss_dig_errs

    ok_exc, errs_exc = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_base_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy.model_copy(update={"revoked_approval_ids": frozenset({"appr_100"})}),
        issuer_verifier=_StubApprovalVerifier(boom=True),
        evaluation_time=_T0,
        for_production=False,
    )
    assert not ok_exc
    assert "approval_revoked" in errs_exc
    assert "approval_issuer_verifier_error" in errs_exc

    # Receipt tampering, wrong purpose/issuer, expired, synthetic->prod
    bad_env = qa_env.model_copy(update={"signature": "0" * 64})
    ok_sig, errs_sig = auth.verify_envelope(
        bad_env,
        expected_purpose="release_approval",
        expected_issuer_id="other_issuer",
        expected_release_id="rel_other_001",
        expected_payload_digest=_SNAP_SHA,
        evaluation_time=_T0 + timedelta(hours=2),
        allow_synthetic=False,
    )
    assert not ok_sig
    for code in (
        "receipt_purpose_mismatch",
        "receipt_issuer_mismatch",
        "receipt_release_id_mismatch",
        "receipt_payload_digest_mismatch",
        "receipt_expired",
        "synthetic_receipt_not_production_authorized",
        "receipt_signature_invalid",
    ):
        assert code in errs_sig


def test_group_c_exact_artifact_inventory_and_path_hardening() -> None:
    qa_rep, _, _ = _qa_bundle()
    binding = _binding(qa_rep)
    manifest = _manifest(binding)

    for bad_path in (
        "public/cv/../secret.pdf",
        "public//cv/resume.pdf",
        "public/cv/resume%2epdf",
        "public/cv/resume.pdf:stream",
        " public/cv/resume.pdf",
        ".secrets/key",
    ):
        ok, _ = validate_safe_public_asset_path(bad_path)
        assert not ok

    ok_col, reason_col = validate_asset_path_map(
        {_CV_PATH: _CV_SHA, "public/cv/Resume.pdf": _CV_SHA}
    )
    assert not ok_col and reason_col == "asset_path_case_collision"

    ok_inv, errs_inv = verify_artifact_inventory(
        {_CV_PATH: _CV_SHA},
        {_CV_PATH: _CV_BYTES, "public/extra.txt": b"evil"},
        require_bytes=True,
    )
    assert not ok_inv and "unexpected_artifact:public/extra.txt" in errs_inv

    ok_m, errs_m = verify_manifest_integrity(
        manifest,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
        require_artifact_bytes=True,
        expected_cv_bytes=_CV_BYTES,
        designated_cv_path=_CV_PATH,
        expected_content_bytes=_CONTENT_BYTES,
    )
    assert ok_m and errs_m == []

    _, errs_m_bad = verify_manifest_integrity(
        manifest,
        expected_cv_bytes=b"wrong",
        designated_cv_path="public/missing.pdf",
        expected_content_bytes=b"wrong",
    )
    assert "cv_bytes_digest_mismatch" in errs_m_bad
    assert "designated_cv_asset_digest_mismatch" in errs_m_bad
    assert "content_bytes_digest_mismatch" in errs_m_bad


def test_group_e_durable_release_persistence_and_file_adapter(tmp_path: Path) -> None:
    qa_rep, _, _ = _qa_bundle()
    binding = _binding(qa_rep)
    manifest = _manifest(binding)
    lifecycle, vr_env = _published_lifecycle(binding)

    snap0 = build_release_store_snapshot(
        revision=0,
        updated_at=_T0,
        pending_release_id=lifecycle.release_id,
        last_verified_release_id=manifest.release_id,
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
        receipts={vr_env.receipt_id: vr_env},
    )
    mem = InMemoryReleaseStorage(snap0)
    assert mem.load_snapshot() == snap0
    assert mem.commit_snapshot(snap0, expected_revision=0) == snap0

    snap1 = build_release_store_snapshot(
        revision=1,
        updated_at=_T0 + timedelta(seconds=10),
        pending_release_id=lifecycle.release_id,
        last_verified_release_id=manifest.release_id,
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
        receipts={vr_env.receipt_id: vr_env},
    )
    with pytest.raises(StaleRevisionError):
        mem.commit_snapshot(snap1, expected_revision=99)

    snap_jump = build_release_store_snapshot(
        revision=5,
        updated_at=_T0 + timedelta(seconds=10),
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
    )
    with pytest.raises(ReleaseError) as exc_jump:
        mem.commit_snapshot(snap_jump, expected_revision=0)
    assert exc_jump.value.code == "RELEASE_STORE_REVISION_INVALID"
    assert mem.commit_snapshot(snap1, expected_revision=0).revision == 1

    with pytest.raises(ReleaseError) as exc_dig:
        validate_release_store_snapshot(snap1.model_copy(update={"snapshot_digest": _SNAP_SHA}))
    assert exc_dig.value.code == "RELEASE_STORE_DIGEST_MISMATCH"

    with pytest.raises(ReleaseError) as exc_ref:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, pending_release_id="rel_missing_001"
            )
        )
    assert exc_ref.value.code == "RELEASE_STORE_REFERENCE_MISSING"

    store_path = tmp_path / "release_store.json"
    fs = FileReleaseStorage(store_path)
    with pytest.raises(StorageError):
        fs.load_snapshot()
    fs.initialize(snap0)
    assert fs.load_snapshot() == snap0
    with pytest.raises(StorageError):
        fs.initialize(snap0)
    assert fs.commit_snapshot(snap1, expected_revision=0).revision == 1

    lock_path = store_path.with_suffix(".json.lock")
    lock_path.write_text("locked", encoding="utf-8")
    with pytest.raises(StorageError):
        fs.commit_snapshot(snap1, expected_revision=1)
    lock_path.unlink()

    store_path.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ReleaseError) as exc_cor:
        fs.load_snapshot()
    assert exc_cor.value.code == "RELEASE_STORE_CORRUPT"


def test_remaining_branch_coverage_guards() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa_bundle(classification="synthetic", release_ready=True)
    binding = _binding(qa_rep)
    approval = _approval(binding)
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
    )
    auth = _auth()

    with pytest.raises(ValueError, match="Unknown"):
        auth.issue_receipt(
            receipt_id="rcpt_bad_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="missing_key",
            release_id=binding.release_id,
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )
    with pytest.raises(ValueError, match="expires_at"):
        auth.issue_receipt(
            receipt_id="rcpt_bad_002",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k1",
            release_id=binding.release_id,
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0,
        )

    env = auth.issue_receipt(
        receipt_id="rcpt_qa_002",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=binding.release_id,
        payload_digest=qa_rep.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )
    ok_u, errs_u = auth.verify_envelope(
        env.model_copy(update={"key_id": "unknown"}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id=binding.release_id,
        expected_payload_digest=qa_rep.report_digest,
        evaluation_time=_T0 - timedelta(minutes=5),
        allow_synthetic=True,
    )
    assert not ok_u
    assert "receipt_signing_key_unknown" in errs_u
    assert "receipt_issued_in_future" in errs_u

    adapter_bad = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env.model_copy(update={"evidence_classification": "production"}),
        expected_issuer_id=_ISSUER,
        expected_release_id=binding.release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not adapter_bad.verify_receipt(
        qa_rcpt, expected_bindings=qa_bind, evidence_classification="synthetic"
    )

    ok_miss_b, errs_miss_b = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_base_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        evaluation_time=_T0,
        for_production=False,
        execution_receipt=qa_rcpt,
    )
    assert not ok_miss_b and "expected_qa_bindings_missing" in errs_miss_b

    no_prod_dep, prod_dep_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_base_001",
        deployment_target="portfolio_synth",
        approval_envelope=None,
        original_approval=approval,
        approval_issuer_verifier=_StubApprovalVerifier(),
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=None,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=_ctx(),
        expected_lifecycle_revision=3,
        deployment_identifier="dep_001",
        for_production=True,
    )
    assert no_prod_dep is None and prod_dep_errs == ["production_publishing_disabled"]

    manifest = _manifest(binding)
    lifecycle = create_draft_release(candidate_binding=binding, created_at=_T0)
    with pytest.raises(ReleaseError) as exc_mk:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, manifests={"rel_other_999": manifest}
            )
        )
    assert exc_mk.value.code == "RELEASE_STORE_CORRUPT"

    with pytest.raises(ReleaseError) as exc_lk:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, lifecycles={"rel_other_999": lifecycle}
            )
        )
    assert exc_lk.value.code == "RELEASE_STORE_CORRUPT"

    with pytest.raises(ReleaseError) as exc_lv:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, last_verified_release_id="rel_missing_999"
            )
        )
    assert exc_lv.value.code == "RELEASE_STORE_REFERENCE_MISSING"


def test_store_invalid_state_cas_and_atomic_write_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    qa_rep, _, _ = _qa_bundle()
    binding = _binding(qa_rep)
    manifest = _manifest(binding)
    lifecycle, vr_env = _published_lifecycle(binding)
    snap0 = build_release_store_snapshot(
        revision=0,
        updated_at=_T0,
        pending_release_id=lifecycle.release_id,
        last_verified_release_id=manifest.release_id,
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
        receipts={vr_env.receipt_id: vr_env},
    )

    with pytest.raises(ReleaseError) as exc_schema:
        validate_release_store_snapshot(snap0.model_copy(update={"revision": -1}))
    assert exc_schema.value.code == "RELEASE_STORE_CORRUPT"

    bad_manifest = manifest.model_copy(update={"manifest_digest": _SNAP_SHA})
    with pytest.raises(ReleaseError) as exc_man:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, manifests={manifest.release_id: bad_manifest}
            )
        )
    assert exc_man.value.code == "RELEASE_STORE_MANIFEST_INVALID"

    bad_lifecycle = lifecycle.model_copy(update={"binding_digest": _SNAP_SHA})
    with pytest.raises(ReleaseError) as exc_lc:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0, updated_at=_T0, lifecycles={lifecycle.release_id: bad_lifecycle}
            )
        )
    assert exc_lc.value.code == "CANDIDATE_BINDING_TAMPERED"

    store_path = tmp_path / "cas_store.json"
    fs = FileReleaseStorage(store_path)
    fs.initialize(snap0)
    orig_bytes = store_path.read_bytes()

    assert fs.commit_snapshot(snap0, expected_revision=0) == snap0
    assert store_path.read_bytes() == orig_bytes

    snap1 = build_release_store_snapshot(
        revision=1,
        updated_at=_T0 + timedelta(seconds=10),
        pending_release_id=lifecycle.release_id,
        last_verified_release_id=manifest.release_id,
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
        receipts={vr_env.receipt_id: vr_env},
    )
    with pytest.raises(StaleRevisionError):
        fs.commit_snapshot(snap1, expected_revision=99)
    assert store_path.read_bytes() == orig_bytes
    assert fs.load_snapshot().revision == 0

    snap_jump = build_release_store_snapshot(
        revision=3,
        updated_at=_T0 + timedelta(seconds=10),
        manifests={manifest.release_id: manifest},
        lifecycles={lifecycle.release_id: lifecycle},
    )
    with pytest.raises(ReleaseError) as exc_jump:
        fs.commit_snapshot(snap_jump, expected_revision=0)
    assert exc_jump.value.code == "RELEASE_STORE_REVISION_INVALID"
    assert store_path.read_bytes() == orig_bytes
    assert fs.load_snapshot().revision == 0

    def _fail_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError("simulated replace failure")

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", _fail_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            fs.commit_snapshot(snap1, expected_revision=0)
    assert store_path.read_bytes() == orig_bytes
    assert list(tmp_path.glob("*.tmp")) == []
    assert not store_path.with_suffix(".json.lock").exists()

    real_unlink = os.unlink

    def _fail_replace_missing_tmp(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        real_unlink(src)
        raise OSError("simulated replace failure after tmp gone")

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", _fail_replace_missing_tmp)
        with pytest.raises(OSError, match="after tmp gone"):
            fs.commit_snapshot(snap1, expected_revision=0)
    assert store_path.read_bytes() == orig_bytes
    assert list(tmp_path.glob("*.tmp")) == []
    assert not store_path.with_suffix(".json.lock").exists()

    fd = fs._acquire_lock()
    real_unlink(store_path.with_suffix(".json.lock"))
    fs._release_lock(fd)
    assert not store_path.with_suffix(".json.lock").exists()

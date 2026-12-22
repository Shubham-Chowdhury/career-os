"""Focused security tests Groups A-E for Prompt 015-B2 (`REL-F01`..`F04`, `REL-F07`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest

from careeros.errors import ReleaseError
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
    AuthorizationPayloadContext,
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    TrustedAuthorizationContext,
    authorize_approval_transition,
    authorize_deployment_transition,
    compute_approval_digest,
    compute_authorization_payload_digest,
    verify_designated_artifact_bytes,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseState,
    compute_candidate_binding_digest,
)
from careeros.release.receipts import (
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.release.state_machine import (
    ReleaseTransitionEvent,
    create_draft_release,
    transition_release_state,
)

_T0 = datetime(2026, 12, 22, 14, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%synthetic\n%%EOF\n"
_CONTENT_BYTES = b'{"projects":[{"id":"synth"}]}'
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_SNAP_SHA = f"sha256:{'2' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY_OK = b"synthetic-32-byte-signing-key-012345"
_KEY_ALT = b"synthetic-32-byte-rotated-key-987654"
_ISSUER = "synth_ci_issuer"


class _StubVerifier:
    def __init__(self, accept: bool = True) -> None:
        self._accept = accept

    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool:
        return self._accept and approval.release_id == expected_binding.release_id


def _qa(
    *,
    classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
    release_ready: bool = True,
) -> tuple[QAReport, QAReportBindings, TrustedExecutionReceipt]:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(
            gate_id=g,
            status=QAGateStatus.PASS if release_ready else QAGateStatus.NOT_RUN,
        )
        for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(snapshot_digest=_SNAP_SHA)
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
        execution_id="exec_b2_001",
        report_digest=report.report_digest,
        snapshot_digest=_SNAP_SHA,
        candidate_id="rel_20261222_b2",
        evidence_classification=classification,
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    return report, bindings, receipt


def _binding(qa_digest: str) -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id="rel_20261222_b2",
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision="rev_b2_001",
        approved_content_digest=_CONTENT_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={_CV_PATH: _CV_SHA, _CONTENT_PATH: _CONTENT_SHA},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_digest,
        evidence_classification="synthetic",
    )


def _approval(binding: CandidateApprovalBinding) -> ReleaseApprovalSubmission:
    return ReleaseApprovalSubmission(
        approval_id="appr_b2_001",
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


def _auth_with_policy() -> HmacReceiptAuthority:
    return HmacReceiptAuthority(
        {"k_main": _KEY_OK, "k_rot": _KEY_ALT},
        key_policies={
            "k_main": SigningKeyPolicy(
                key_id="k_main",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset(
                    {"qa_execution", "release_approval", "deployment_authorization"}
                ),
                not_before=_T0 - timedelta(hours=1),
                not_after=_T0 + timedelta(hours=24),
            ),
            "k_rot": SigningKeyPolicy(
                key_id="k_rot",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
                revoked=True,
            ),
        },
    )


def _qa_adapter(
    auth: HmacReceiptAuthority,
    qa_rep: QAReport,
    release_id: str,
) -> HmacReceiptVerifierAdapter:
    env = auth.issue_receipt(
        receipt_id="rcpt_qa_b2",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k_main",
        release_id=release_id,
        payload_digest=qa_rep.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )
    return HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env,
        expected_issuer_id=_ISSUER,
        expected_release_id=release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )


def _ctx(*, eval_time: datetime = _T0) -> TrustedAuthorizationContext:
    return TrustedAuthorizationContext(
        evaluation_time=eval_time,
        policy_version="2.0.0",
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_deployment_target="portfolio_synth",
    )


def _artifacts() -> dict[str, bytes]:
    return {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}


def test_group_a_exact_operation_context_binding() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa()
    binding = _binding(qa_rep.report_digest)
    approval = _approval(binding)
    auth = _auth_with_policy()
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
    )
    ctx = _ctx()
    qa_ad = _qa_adapter(auth, qa_rep, binding.release_id)

    appr_tok, appr_errs = authorize_approval_transition(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_b2_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubVerifier(),
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        authority=auth,
        key_id="k_main",
        issuer_id=_ISSUER,
        evaluation_time=_T0,
        for_production=False,
        auth_context=ctx,
        expected_lifecycle_revision=2,
    )
    assert appr_tok is not None and appr_errs == []
    assert appr_tok.expected_payload_digest != appr_tok.binding_digest

    dep_tok, dep_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_b2_001",
        deployment_target="portfolio_synth",
        approval_envelope=appr_tok.receipt_envelope,
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k_main",
        evaluation_time=_T0,
        for_production=False,
        original_approval=approval,
        approval_issuer_verifier=_StubVerifier(),
        auth_context=ctx,
        expected_lifecycle_revision=3,
        deployment_identifier="dep_b2_001",
        expected_approval_payload_digest=appr_tok.expected_payload_digest,
    )
    assert dep_tok is not None and dep_errs == []

    # Different target, revision, or deployment_id changes the signed context digest
    base_op = AuthorizationPayloadContext(
        purpose="deployment_authorization",
        release_id=binding.release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        approval_id=approval.approval_id,
        approval_digest=compute_approval_digest(approval),
        approval_receipt_id=appr_tok.receipt_envelope.receipt_id,
        qa_report_digest=qa_rep.report_digest,
        qa_receipt_execution_id=qa_rcpt.execution_id,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        expected_lifecycle_revision=3,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        deployment_target="portfolio_synth",
        deployment_identifier="dep_b2_001",
        policy_version=ctx.policy_version,
    )
    assert compute_authorization_payload_digest(base_op) != compute_authorization_payload_digest(
        base_op.model_copy(update={"deployment_target": "portfolio_other"})
    )
    assert compute_authorization_payload_digest(base_op) != compute_authorization_payload_digest(
        base_op.model_copy(update={"expected_lifecycle_revision": 4})
    )
    assert compute_authorization_payload_digest(base_op) != compute_authorization_payload_digest(
        base_op.model_copy(update={"deployment_identifier": "dep_other"})
    )


def test_group_b_deployment_revalidates_qa_digest_and_approval_revocation() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa()
    binding = _binding(f"sha256:{'9' * 64}")  # deliberately mismatched QA digest
    approval = _approval(binding)
    auth = _auth_with_policy()
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
        revoked_approval_ids=frozenset({approval.approval_id}),
    )
    qa_ad = _qa_adapter(auth, qa_rep, binding.release_id)
    bad_tok, errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_b2_001",
        deployment_target="wrong_target",
        approval_envelope=None,
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k_main",
        evaluation_time=_T0,
        for_production=False,
        original_approval=approval,
        approval_issuer_verifier=_StubVerifier(False),
        auth_context=_ctx(),
    )
    assert bad_tok is None
    assert "qa_report_digest_mismatch" in errs
    assert "approval_revoked" in errs
    assert "deployment_target_mismatch" in errs
    assert "approval_issuer_verification_failed" in errs


def test_group_c_backdated_event_cannot_bypass_trusted_evaluation_time() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa()
    binding = _binding(qa_rep.report_digest)
    approval = _approval(binding)
    auth = _auth_with_policy()
    policy = ReleaseApprovalPolicy(allowed_approvers=frozenset({"owner_real"}))
    qa_ad = _qa_adapter(auth, qa_rep, binding.release_id)

    appr_tok, errs = authorize_approval_transition(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_b2_001",
        qa_report=qa_rep,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubVerifier(),
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        authority=auth,
        key_id="k_main",
        issuer_id=_ISSUER,
        evaluation_time=_T0,
        ttl_minutes=10,
        for_production=False,
        auth_context=_ctx(),
    )
    assert appr_tok is not None and errs == []

    rec = create_draft_release(candidate_binding=binding, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="b2_e1",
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
            event_id="b2_e2",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )
    # Caller cannot reuse token for a different trusted expected_payload_digest
    with pytest.raises(ReleaseError) as exc_ctx_mis:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="b2_e3_wrong_ctx",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0,
                actor="owner",
                reason="wrong context digest",
            ),
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=_SNAP_SHA,
            trusted_evaluation_time=_T0,
        )
    assert exc_ctx_mis.value.code == "APPROVAL_AUTHORIZATION_MISMATCH"

    # Caller backdates event.occurred_at to _T0, while trusted_evaluation_time is 2h later!
    with pytest.raises(ReleaseError) as exc:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="b2_e3_backdated",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0,
                actor="owner",
                reason="backdated attempt",
            ),
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            trusted_evaluation_time=_T0 + timedelta(hours=2),
        )
    assert exc.value.code == "APPROVAL_RECEIPT_INVALID"


def test_group_d_designated_artifact_bytes_and_swapped_paths() -> None:
    qa_rep, _, _ = _qa()
    binding = _binding(qa_rep.report_digest)

    ok, errs = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=_artifacts(),
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
    )
    assert ok and errs == []

    # Swapped artifact bytes fail closed
    ok_sw, errs_sw = verify_designated_artifact_bytes(
        binding,
        artifact_bytes={_CV_PATH: _CONTENT_BYTES, _CONTENT_PATH: _CV_BYTES},
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
    )
    assert not ok_sw
    assert "designated_cv_bytes_mismatch" in errs_sw
    assert "designated_content_bytes_mismatch" in errs_sw

    # Missing artifact_bytes fails closed
    ok_none, errs_none = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=None,
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
    )
    assert not ok_none and "artifact_bytes_required" in errs_none

    # Unsafe designated paths rejected
    ok_bad_p, errs_bad_p = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=_artifacts(),
        designated_cv_path="../evil.pdf",
        designated_content_path="/etc/passwd",
    )
    assert not ok_bad_p
    assert any(e.startswith("designated_cv_path_invalid:") for e in errs_bad_p)
    assert any(e.startswith("designated_content_path_invalid:") for e in errs_bad_p)


def test_group_e_signing_key_policy_rotation_and_redaction() -> None:
    canary = b"CANARY-SECRET-DO-NOT-LEAK-0123456789"
    auth = HmacReceiptAuthority(
        {"k_short": b"too-short", "k_good": canary, "k_rev": _KEY_ALT, "k_unpol": _KEY_OK},
        key_policies={
            "k_good": SigningKeyPolicy(
                key_id="k_good",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
                not_before=_T0,
                not_after=_T0 + timedelta(hours=2),
            ),
            "k_rev": SigningKeyPolicy(
                key_id="k_rev",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
                revoked=True,
            ),
        },
        max_lifetime_seconds=3600,
    )
    # Key material is never disclosed in repr
    assert "CANARY-SECRET" not in repr(auth)

    # Short key rejected
    with pytest.raises(ValueError, match="receipt_signing_key_too_short"):
        auth.issue_receipt(
            receipt_id="rcpt_s_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_short",
            release_id="rel_20261222_b2",
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )

    # Excessive lifetime rejected
    with pytest.raises(ValueError, match="maximum"):
        auth.issue_receipt(
            receipt_id="rcpt_l_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_good",
            release_id="rel_20261222_b2",
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(hours=5),
        )

    # Valid envelope issued under k_good fails if issuer/purpose/window violated
    env = auth.issue_receipt(
        receipt_id="rcpt_g_001",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k_good",
        release_id="rel_20261222_b2",
        payload_digest=_SNAP_SHA,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=30),
    )
    ok_win, errs_win = auth.verify_envelope(
        env,
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id="rel_20261222_b2",
        expected_payload_digest=_SNAP_SHA,
        evaluation_time=_T0 - timedelta(minutes=5),
        allow_synthetic=True,
    )
    assert not ok_win
    assert "receipt_issued_in_future" in errs_win
    assert "receipt_signing_key_not_yet_valid" in errs_win

    # Revoked key & unpolicied key rejected
    ok_rev, errs_rev = auth.verify_envelope(
        env.model_copy(update={"key_id": "k_rev"}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id="rel_20261222_b2",
        expected_payload_digest=_SNAP_SHA,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_rev and "receipt_signing_key_revoked" in errs_rev

    ok_unpol, errs_unpol = auth.verify_envelope(
        env.model_copy(update={"key_id": "k_unpol"}),
        expected_purpose="qa_execution",
        expected_issuer_id=_ISSUER,
        expected_release_id="rel_20261222_b2",
        expected_payload_digest=_SNAP_SHA,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_unpol and "receipt_signing_key_unauthorized" in errs_unpol

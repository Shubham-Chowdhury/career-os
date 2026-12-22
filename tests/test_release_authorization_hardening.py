"""Independent adversarial tests Groups A-E for Prompt 015-B2a (`FIX-001`..`FIX-006`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest

from careeros.errors import ReleaseError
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
    AuthorizationPayloadContext,
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    TrustedAuthorizationContext,
    authorize_approval_transition,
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
_PORTFOLIO_OBJ = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO_OBJ.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO_OBJ.compute_digest()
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
    source_revision: str | None = "rev_b2_001",
    portfolio_content_digest: str | None = _CONTENT_CANON_SHA,
    public_cv_pdf_digest: str | None = _CV_SHA,
    candidate_id: str = "rel_20261222_b2",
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
        source_revision=source_revision,
        portfolio_content_digest=portfolio_content_digest,
        public_cv_pdf_digest=public_cv_pdf_digest,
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
        execution_id="exec_b2_001",
        report_digest=report.report_digest,
        snapshot_digest=_SNAP_SHA,
        candidate_id=candidate_id,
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
        approved_content_digest=_CONTENT_CANON_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={_CV_PATH: _CV_SHA, _CONTENT_PATH: _CONTENT_RAW_SHA},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_digest,
        evidence_classification="synthetic",
    )


def _approval(
    binding: CandidateApprovalBinding,
    *,
    approval_id: str = "appr_b2_001",
) -> ReleaseApprovalSubmission:
    return ReleaseApprovalSubmission(
        approval_id=approval_id,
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


def _awaiting_record(binding: CandidateApprovalBinding) -> object:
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
    return transition_release_state(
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


def test_group_a_mandatory_operation_context_and_binding() -> None:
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

    # Missing auth_context or lifecycle revision rejected
    tok_no_ctx, err_no_ctx = authorize_approval_transition(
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
        auth_context=None,
        expected_lifecycle_revision=2,
        for_production=False,
    )
    assert tok_no_ctx is None and err_no_ctx == ["trusted_auth_context_required"]

    tok_no_rev, err_no_rev = authorize_approval_transition(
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
        auth_context=ctx,
        expected_lifecycle_revision=None,
        for_production=False,
    )
    assert tok_no_rev is None and err_no_rev == ["expected_lifecycle_revision_required"]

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
        auth_context=ctx,
        expected_lifecycle_revision=2,
        for_production=False,
    )
    assert appr_tok is not None and appr_errs == []
    assert appr_tok.expected_payload_digest != appr_tok.binding_digest

    # Transition without independent expected_payload_digest rejected
    rec = _awaiting_record(binding)
    assert isinstance(rec, type(create_draft_release(candidate_binding=binding, created_at=_T0)))
    ev_appr = ReleaseTransitionEvent(
        event_id="b2_e3",
        release_id=rec.release_id,
        expected_revision=2,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner",
        reason="approved",
    )
    with pytest.raises(ReleaseError) as exc_no_exp:
        transition_release_state(
            rec,
            ev_appr,
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=None,
            trusted_evaluation_time=_T0,
        )
    assert exc_no_exp.value.code == "EXPECTED_PAYLOAD_DIGEST_REQUIRED"

    # Cross-context token reuse rejected
    with pytest.raises(ReleaseError) as exc_cross:
        transition_release_state(
            rec,
            ev_appr,
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=_SNAP_SHA,
            trusted_evaluation_time=_T0,
        )
    assert exc_cross.value.code == "APPROVAL_AUTHORIZATION_MISMATCH"

    rec_ok = transition_release_state(
        rec,
        ev_appr,
        approval_authorization=appr_tok,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_tok.expected_payload_digest,
        trusted_evaluation_time=_T0,
    )
    assert rec_ok.state == ReleaseState.APPROVED

    # Distinct context digests for target / revision / deployment_id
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


def test_group_b_missing_qa_bindings_and_substituted_receipt() -> None:
    qa_missing, qa_bind_missing, qa_rcpt = _qa(
        source_revision=None,
        portfolio_content_digest=None,
        public_cv_pdf_digest=None,
    )
    binding = _binding(qa_missing.report_digest)
    approval = _approval(binding)
    auth = _auth_with_policy()
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
    )
    qa_ad = _qa_adapter(auth, qa_missing, binding.release_id)
    tok, errs = authorize_approval_transition(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="rev_b2_001",
        qa_report=qa_missing,
        approval=approval,
        policy=policy,
        issuer_verifier=_StubVerifier(),
        expected_qa_bindings=qa_bind_missing,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        authority=auth,
        key_id="k_main",
        issuer_id=_ISSUER,
        auth_context=_ctx(),
        expected_lifecycle_revision=2,
        for_production=False,
    )
    assert tok is None
    assert "qa_source_revision_missing" in errs
    assert "qa_portfolio_content_digest_missing" in errs
    assert "qa_public_cv_pdf_digest_missing" in errs

    # Substituted QA receipt candidate_id rejected by HmacReceiptVerifierAdapter
    _, _, bad_rcpt = _qa(candidate_id="rel_other_candidate")
    assert not qa_ad.verify_receipt(
        bad_rcpt, expected_bindings=qa_bind_missing, evidence_classification="synthetic"
    )


def test_group_c_mandatory_trusted_clock_and_future_event_rejection() -> None:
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
        auth_context=_ctx(),
        expected_lifecycle_revision=2,
        ttl_minutes=10,
        for_production=False,
    )
    assert appr_tok is not None and errs == []
    rec = _awaiting_record(binding)
    assert isinstance(rec, type(create_draft_release(candidate_binding=binding, created_at=_T0)))

    # Missing trusted_evaluation_time rejected
    with pytest.raises(ReleaseError) as exc_no_clock:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="b2_noclock",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0,
                actor="owner",
                reason="no clock",
            ),
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=appr_tok.expected_payload_digest,
            trusted_evaluation_time=None,
        )
    assert exc_no_clock.value.code == "TRUSTED_EVALUATION_TIME_REQUIRED"

    # Unreasonably future-dated event timestamp rejected
    with pytest.raises(ReleaseError) as exc_fut:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="b2_fut",
                release_id=rec.release_id,
                expected_revision=2,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                occurred_at=_T0 + timedelta(minutes=10),
                actor="owner",
                reason="future event",
            ),
            approval_authorization=appr_tok,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            expected_payload_digest=appr_tok.expected_payload_digest,
            trusted_evaluation_time=_T0,
        )
    assert exc_fut.value.code == "RELEASE_EVENT_IN_FUTURE"

    # Backdated event cannot resurrect expired receipt
    with pytest.raises(ReleaseError) as exc_exp:
        transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="b2_backdated",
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
            expected_payload_digest=appr_tok.expected_payload_digest,
            trusted_evaluation_time=_T0 + timedelta(hours=2),
        )
    assert exc_exp.value.code == "APPROVAL_RECEIPT_INVALID"


def test_group_d_actual_artifact_bytes_never_substituted() -> None:
    qa_rep, _, _ = _qa()
    binding = _binding(qa_rep.report_digest)

    ok, errs = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=_artifacts(),
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_content_bytes=_CONTENT_BYTES,
    )
    assert ok and errs == []

    # Malicious actual portfolio bytes with valid expected_content_bytes MUST FAIL
    ok_mal, errs_mal = verify_designated_artifact_bytes(
        binding,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: b'{"bad":true}'},
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_content_bytes=_CONTENT_BYTES,
    )
    assert not ok_mal
    assert "designated_content_schema_invalid" in errs_mal
    assert "expected_content_bytes_mismatch" in errs_mal

    # Missing actual designated artifact with valid expected_content_bytes MUST FAIL
    ok_miss, errs_miss = verify_designated_artifact_bytes(
        binding,
        artifact_bytes={_CV_PATH: _CV_BYTES},
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_content_bytes=_CONTENT_BYTES,
    )
    assert not ok_miss and "designated_content_bytes_missing" in errs_miss

    # Identical designated paths rejected
    ok_same, errs_same = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=_artifacts(),
        designated_cv_path=_CV_PATH,
        designated_content_path=_CV_PATH,
    )
    assert not ok_same and "designated_paths_must_be_distinct" in errs_same


def test_group_e_mandatory_key_policy_and_bounds() -> None:
    # Negative/excessive lifetime or skew rejected at construction
    with pytest.raises(ValueError, match="max_lifetime_seconds"):
        HmacReceiptAuthority({"k": _KEY_OK}, key_policies={}, max_lifetime_seconds=0)
    with pytest.raises(ValueError, match="max_clock_skew_seconds"):
        HmacReceiptAuthority({"k": _KEY_OK}, key_policies={}, max_clock_skew_seconds=-1)

    # Empty key_policies NEVER grants authority
    no_pol_auth = HmacReceiptAuthority({"k_main": _KEY_OK}, key_policies={})
    with pytest.raises(ValueError, match="receipt_signing_key_unauthorized"):
        no_pol_auth.issue_receipt(
            receipt_id="rcpt_np_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_main",
            release_id="rel_20261222_b2",
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )

    # Mismatched policy key_id and invalid rotation window rejected
    bad_pol_auth = HmacReceiptAuthority(
        {"k_main": _KEY_OK},
        key_policies={
            "k_main": SigningKeyPolicy(
                key_id="k_wrong",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
                not_before=_T0 + timedelta(hours=2),
                not_after=_T0 + timedelta(hours=1),
            )
        },
    )
    with pytest.raises(ValueError, match="receipt_signing_key_policy_mismatch"):
        bad_pol_auth.issue_receipt(
            receipt_id="rcpt_bp_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_main",
            release_id="rel_20261222_b2",
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )

    # Receipt cannot outlive signing key not_after window
    short_win_auth = HmacReceiptAuthority(
        {"k_main": _KEY_OK},
        key_policies={
            "k_main": SigningKeyPolicy(
                key_id="k_main",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
                not_before=_T0 - timedelta(minutes=5),
                not_after=_T0 + timedelta(minutes=15),
            )
        },
    )
    with pytest.raises(ValueError, match="validity window"):
        short_win_auth.issue_receipt(
            receipt_id="rcpt_sw_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_main",
            release_id="rel_20261222_b2",
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=30),
        )

    # Secret canary never disclosed in repr
    canary_auth = HmacReceiptAuthority(
        {"k_c": b"CANARY-KEY-SECRET-0123456789ABCDEF"},
        key_policies={},
    )
    assert "CANARY-KEY-SECRET" not in repr(canary_auth)


def test_review_blocking_fixes_and_branch_guards() -> None:
    from careeros.release.approval import authorize_deployment_transition

    qa_rep, qa_bind, qa_rcpt = _qa()
    binding = _binding(qa_rep.report_digest)
    approval = _approval(binding)
    auth = _auth_with_policy()
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({"portfolio_synth"}),
    )
    qa_ad = _qa_adapter(auth, qa_rep, binding.release_id)

    # Blocking fix 1: omitting expected_approval_payload_digest fails closed
    dep_tok, dep_errs = authorize_deployment_transition(
        binding=binding,
        current_state=ReleaseState.APPROVED,
        current_portfolio_revision="rev_b2_001",
        deployment_target="portfolio_synth",
        approval_envelope=None,
        original_approval=approval,
        approval_issuer_verifier=_StubVerifier(),
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=_artifacts(),
        policy=policy,
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k_main",
        auth_context=_ctx(),
        expected_lifecycle_revision=3,
        deployment_identifier="dep_001",
        expected_approval_payload_digest=None,
        for_production=False,
    )
    assert dep_tok is None and "expected_approval_payload_digest_required" in dep_errs

    # Blocking fix 2: unbounded max_clock_skew_seconds & naive clock rejected
    rec = _awaiting_record(binding)
    assert isinstance(rec, type(create_draft_release(candidate_binding=binding, created_at=_T0)))
    ev = ReleaseTransitionEvent(
        event_id="b2_skew",
        release_id=rec.release_id,
        expected_revision=2,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner",
        reason="skew check",
    )
    with pytest.raises(ReleaseError) as exc_skew:
        transition_release_state(
            rec,
            ev,
            expected_payload_digest=_SNAP_SHA,
            trusted_evaluation_time=_T0,
            max_clock_skew_seconds=99999,
        )
    assert exc_skew.value.code == "INVALID_CLOCK_SKEW"

    with pytest.raises(ReleaseError) as exc_naive:
        transition_release_state(
            rec,
            ev,
            expected_payload_digest=_SNAP_SHA,
            trusted_evaluation_time=datetime(2026, 12, 22, 14, 0),
        )
    assert exc_naive.value.code == "TRUSTED_EVALUATION_TIME_REQUIRED"

    # Canonical content digest mismatch with valid PortfolioContent JSON
    other_cnt = PortfolioContent(custom_sections={"note": "different"}).canonical_json().encode()
    other_sha = f"sha256:{hashlib.sha256(other_cnt).hexdigest()}"
    bad_canon_bnd = binding.model_copy(
        update={"public_asset_digests": {_CV_PATH: _CV_SHA, _CONTENT_PATH: other_sha}}
    )
    ok_cd, errs_cd = verify_designated_artifact_bytes(
        bad_canon_bnd,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: other_cnt},
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
    )
    assert not ok_cd and "designated_content_canonical_digest_mismatch" in errs_cd

    # Unsafe designated paths & tampered short key
    ok_up, errs_up = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=_artifacts(),
        designated_cv_path="../cv.pdf",
        designated_content_path="/abs.json",
    )
    assert not ok_up
    assert any(e.startswith("designated_cv_path_invalid:") for e in errs_up)
    assert any(e.startswith("designated_content_path_invalid:") for e in errs_up)

    short_auth = HmacReceiptAuthority(
        {"k_s": b"short"},
        key_policies={
            "k_s": SigningKeyPolicy(
                key_id="k_s",
                authorized_issuers=frozenset({_ISSUER}),
                authorized_purposes=frozenset({"qa_execution"}),
            )
        },
    )
    with pytest.raises(ValueError, match="receipt_signing_key_too_short"):
        short_auth.issue_receipt(
            receipt_id="rcpt_sh_001",
            purpose="qa_execution",
            issuer_id=_ISSUER,
            key_id="k_s",
            release_id=binding.release_id,
            payload_digest=_SNAP_SHA,
            evidence_classification="synthetic",
            issued_at=_T0,
            expires_at=_T0 + timedelta(minutes=10),
        )

"""Focused coverage & negative-control tests for orchestrator and state_machine (`015-B3b1`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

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
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    TrustedAuthorizationContext,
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
)
from careeros.release.orchestrator import (
    _find_approval_audit_entry,
    authorize_persisted_approval_transition,
    authorize_persisted_deployment_transition,
    publish_pending_release,
    restore_from_authoritative_prior_release,
)
from careeros.release.receipts import (
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    RecoveryVerificationContext,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    InMemoryReleaseStorage,
    ReleaseStoreSnapshot,
    build_release_store_snapshot,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)

_T0 = datetime(2026, 12, 22, 19, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%cov\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'5' * 64}"
_OTHER_SHA = f"sha256:{'7' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-32-byte-signing-key-cov-123"
_ISSUER = "synth_ci_cov"
_DEP_VERIFIER = "synth_dep_cov"
_REC_VERIFIER = "synth_rec_cov"
_TARGET = "portfolio_synth"


class _StubApprVerifier:
    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool:
        return approval.release_id == expected_binding.release_id


class _StubPriorAuth:
    def __init__(self, *, allowed: bool = True, boom: bool = False) -> None:
        self._allowed = allowed
        self._boom = boom

    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        if self._boom:
            raise RuntimeError("secret-prior-auth-boom")
        return self._allowed and prior_release_id == prior_binding.release_id


class _RawSnapshotStorage:
    """Isolated malformed-storage double to exercise defensive orchestrator guards only."""

    def __init__(self, snapshot: ReleaseStoreSnapshot) -> None:
        self._snapshot = snapshot

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        return self._snapshot

    def commit_snapshot(
        self,
        snapshot: ReleaseStoreSnapshot,
        *,
        expected_revision: int,
    ) -> ReleaseStoreSnapshot:
        raise AssertionError("commit_snapshot must not be called on rejected path")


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


def _qa(release_id: str) -> tuple[QAReport, QAReportBindings, TrustedExecutionReceipt]:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=_SNAP_SHA,
        source_revision="rev_cov_001",
        portfolio_content_digest=_CONTENT_CANON_SHA,
        public_cv_pdf_digest=_CV_SHA,
    )
    digest = compute_qa_report_digest(
        schema_version="1.0.0",
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
    )
    report = QAReport(
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
        report_digest=digest,
        evaluated_at=_T0,
    )
    receipt = TrustedExecutionReceipt(
        execution_id="exec_cov_001",
        report_digest=report.report_digest,
        snapshot_digest=_SNAP_SHA,
        candidate_id=release_id,
        evidence_classification="synthetic",
        verifier_kind="independent_reexecution",
        verified_at=_T0,
    )
    return report, bindings, receipt


def _binding(release_id: str, qa_digest: str) -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id=release_id,
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision="rev_cov_001",
        approved_content_digest=_CONTENT_CANON_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={_CV_PATH: _CV_SHA, _CONTENT_PATH: _CONTENT_RAW_SHA},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_digest,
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


def _approval(binding: CandidateApprovalBinding, approval_id: str) -> ReleaseApprovalSubmission:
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


def _dep_evidence(binding: CandidateApprovalBinding) -> DeploymentVerificationEvidence:
    return DeploymentVerificationEvidence(
        release_id=binding.release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        expected_source_revision=binding.expected_portfolio_revision,
        deployment_target=_TARGET,
        target_commit_sha="commit_cov_001",
        deployment_identifier="dep_cov_001",
        expected_content_digest=binding.approved_content_digest,
        observed_content_digest=binding.approved_content_digest,
        expected_cv_sha256=binding.cv_pdf_digest,
        observed_cv_sha256=binding.cv_pdf_digest,
        observed_artifact_digests=dict(binding.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_DEP_VERIFIER,
    )


def _rec_evidence(
    failing_id: str,
    prior_bnd: CandidateApprovalBinding,
    prior_man: ReleaseManifestV2,
) -> RecoveryVerificationEvidence:
    assert prior_man.manifest_digest is not None
    return RecoveryVerificationEvidence(
        failing_release_id=failing_id,
        prior_release_id=prior_bnd.release_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
        prior_manifest_digest=prior_man.manifest_digest,
        incident_reference="inc_cov",
        deployment_target=_TARGET,
        target_commit_sha="commit_cov_001",
        deployment_identifier="dep_cov_001",
        observed_content_digest=prior_bnd.approved_content_digest,
        observed_cv_sha256=prior_bnd.cv_pdf_digest,
        observed_artifact_digests=dict(prior_bnd.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_REC_VERIFIER,
    )


def _walk_to_verifying(
    release_id: str,
    auth: HmacReceiptAuthority,
) -> tuple[ReleaseLifecycleRecord, ReleaseManifestV2, ReleaseApprovalSubmission]:
    qa_rep, _, _ = _qa(release_id)
    bnd = _binding(release_id, qa_rep.report_digest)
    man = _manifest(bnd)
    appr = _approval(bnd, f"appr_{release_id.removeprefix('rel_')}")
    b_dig = compute_candidate_binding_digest(bnd)
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e1",
            release_id=release_id,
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
            event_id=f"{release_id}_e2",
            release_id=release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )
    appr_env = auth.issue_receipt(
        receipt_id=f"rcpt_a_{release_id.removeprefix('rel_')}",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e3",
            release_id=release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=release_id,
            binding_digest=b_dig,
            expected_payload_digest=b_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_dig,
        trusted_evaluation_time=_T0,
    )
    dep_env = auth.issue_receipt(
        receipt_id=f"rcpt_d_{release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e4",
            release_id=release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_target=_TARGET,
            deployment_identifier="dep_cov_001",
            target_commit_sha="commit_cov_001",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=release_id,
            binding_digest=b_dig,
            expected_payload_digest=b_dig,
            authority_mode="simulation",
            receipt_envelope=dep_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_dig,
        trusted_evaluation_time=_T0,
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e5",
            release_id=release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    return rec, man, appr


def test_orchestrator_group_a_persisted_auth_rejection_and_lookup() -> None:
    auth = _auth()
    verifying, man, appr = _walk_to_verifying("rel_cov_oa", auth)
    # Audit lookup skips non-matching trailing entries and returns the approval entry
    found = _find_approval_audit_entry(verifying)
    assert found is not None
    assert found.from_state == ReleaseState.AWAITING_APPROVAL
    assert found.to_state == ReleaseState.APPROVED

    qa_rep, qa_bind, qa_rcpt = _qa("rel_cov_oa")
    qa_env = auth.issue_receipt(
        receipt_id="rcpt_qa_oa",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_cov_oa",
        payload_digest=qa_rep.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    qa_ad = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=qa_env,
        expected_issuer_id=_ISSUER,
        expected_release_id="rel_cov_oa",
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    policy = ReleaseApprovalPolicy(
        allowed_approvers=frozenset({"owner_real"}),
        allowed_deployment_targets=frozenset({_TARGET}),
    )
    ctx = TrustedAuthorizationContext(
        evaluation_time=_T0,
        policy_version="1.0.0",
        designated_cv_path=_CV_PATH,
        designated_content_path=_CONTENT_PATH,
        expected_deployment_target=_TARGET,
    )
    storage = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_cov_oa",
            manifests={"rel_cov_oa": man},
            lifecycles={"rel_cov_oa": verifying},
            approvals={appr.approval_id: appr},
            receipts={qa_env.receipt_id: qa_env},
        )
    )

    # Rejected persisted approval authorization propagates diagnostics
    tok_a, ev_a, errs_a = authorize_persisted_approval_transition(
        storage,
        release_id="rel_cov_oa",
        approval_id=appr.approval_id,
        event_id="oa_bad_a",
        actor="owner_real",
        reason="wrong state",
        current_portfolio_revision="rev_cov_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
        policy=policy,
        issuer_verifier=_StubApprVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=False,
    )
    assert tok_a is None and ev_a is None and "release_not_approvable_state" in errs_a

    # Rejected persisted deployment authorization propagates diagnostics
    tok_d, ev_d, errs_d = authorize_persisted_deployment_transition(
        storage,
        release_id="rel_cov_oa",
        approval_id=appr.approval_id,
        approval_receipt_id=qa_env.receipt_id,
        event_id="oa_bad_d",
        actor="job_9",
        reason="wrong state",
        current_portfolio_revision="rev_cov_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_cov_001",
        target_commit_sha="commit_cov_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes={_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES},
        policy=policy,
        approval_issuer_verifier=_StubApprVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert tok_d is None and ev_d is None and "release_not_approved_for_deploy" in errs_d


def test_orchestrator_group_b_c_publish_and_recovery_guards() -> None:
    auth = _auth()
    verifying, man, appr = _walk_to_verifying("rel_cov_pub", auth)
    dep_ev = _dep_evidence(verifying.candidate_binding)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_cov",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_cov_pub",
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    dep_verifier = SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER)

    base_storage = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id=None,
            manifests={"rel_cov_pub": man},
            lifecycles={"rel_cov_pub": verifying},
            approvals={appr.approval_id: appr},
        )
    )
    # Unknown release_id
    with pytest.raises(ReleaseError) as exc_nf:
        publish_pending_release(
            base_storage,
            release_id="rel_missing",
            event_id="p_nf",
            actor="job_9",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"

    # Not matching pending_release_id
    with pytest.raises(ReleaseError) as exc_np:
        publish_pending_release(
            base_storage,
            release_id="rel_cov_pub",
            event_id="p_np",
            actor="job_9",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_np.value.code == "RELEASE_NOT_PENDING"

    # Lifecycle not in VERIFYING
    draft = create_draft_release(candidate_binding=verifying.candidate_binding, created_at=_T0)
    draft_storage = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_cov_pub",
            manifests={"rel_cov_pub": man},
            lifecycles={"rel_cov_pub": draft},
        )
    )
    with pytest.raises(ReleaseError) as exc_nv:
        publish_pending_release(
            draft_storage,
            release_id="rel_cov_pub",
            event_id="p_nv",
            actor="job_9",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_nv.value.code == "RELEASE_NOT_VERIFYING"

    # Valid pending VERIFYING store for manifest errors
    pend_storage = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_cov_pub",
            manifests={"rel_cov_pub": man},
            lifecycles={"rel_cov_pub": verifying},
            approvals={appr.approval_id: appr},
        )
    )
    # Invalid manifest integrity
    with pytest.raises(ReleaseError) as exc_mi:
        publish_pending_release(
            pend_storage,
            release_id="rel_cov_pub",
            event_id="p_mi",
            actor="job_9",
            reason="pub",
            manifest=man.model_copy(update={"manifest_digest": _OTHER_SHA}),
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_mi.value.code == "RELEASE_STORE_MANIFEST_INVALID"

    # Valid manifest digest but mismatched with immutable candidate binding
    bad_raw = man.model_copy(update={"approved_content_digest": _OTHER_SHA})
    bad_man = bad_raw.model_copy(update={"manifest_digest": compute_manifest_digest(bad_raw)})
    with pytest.raises(ReleaseError) as exc_mm:
        publish_pending_release(
            pend_storage,
            release_id="rel_cov_pub",
            event_id="p_mm",
            actor="job_9",
            reason="pub",
            manifest=bad_man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_mm.value.code == "RELEASE_STORE_CROSS_RECORD_MISMATCH"

    # Isolated malformed-storage tests for defensive history guards in publish_pending_release
    no_appr_lc = verifying.model_copy(
        update={
            "audit_history": tuple(
                e for e in verifying.audit_history if e.to_state != ReleaseState.APPROVED
            )
        }
    )
    with pytest.raises(ReleaseError) as exc_ah:
        publish_pending_release(
            _RawSnapshotStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=_T0,
                    pending_release_id="rel_cov_pub",
                    manifests={"rel_cov_pub": man},
                    lifecycles={"rel_cov_pub": no_appr_lc},
                )
            ),
            release_id="rel_cov_pub",
            event_id="p_ah",
            actor="job_9",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_ah.value.code == "RELEASE_APPROVAL_HISTORY_MISSING"

    no_dep_lc = verifying.model_copy(
        update={
            "audit_history": tuple(
                e for e in verifying.audit_history if e.to_state != ReleaseState.DEPLOYING
            )
        }
    )
    with pytest.raises(ReleaseError) as exc_dh:
        publish_pending_release(
            _RawSnapshotStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=_T0,
                    pending_release_id="rel_cov_pub",
                    manifests={"rel_cov_pub": man},
                    lifecycles={"rel_cov_pub": no_dep_lc},
                )
            ),
            release_id="rel_cov_pub",
            event_id="p_dh",
            actor="job_9",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
        )
    assert exc_dh.value.code == "RELEASE_DEPLOYMENT_HISTORY_MISSING"

    # Isolated malformed-storage tests for defensive recovery guards
    rb_lc = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="cov_rb",
            release_id="rel_cov_pub",
            expected_revision=verifying.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="fail",
        ),
    )
    with pytest.raises(ReleaseError) as exc_pm:
        restore_from_authoritative_prior_release(
            _RawSnapshotStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=_T0,
                    last_verified_release_id="rel_missing_prior",
                    lifecycles={"rel_cov_pub": rb_lc},
                )
            ),
            failing_release_id="rel_cov_pub",
            event_id="r_pm",
            operator="owner",
            incident_reference="inc_cov",
            reason="restore",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_pm.value.code == "PRIOR_RELEASE_MISSING"

    prior_ver, prior_man, _ = _walk_to_verifying("rel_cov_prior", auth)
    with pytest.raises(ReleaseError) as exc_pnp:
        restore_from_authoritative_prior_release(
            _RawSnapshotStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=_T0,
                    last_verified_release_id="rel_cov_prior",
                    manifests={"rel_cov_prior": prior_man},
                    lifecycles={"rel_cov_pub": rb_lc, "rel_cov_prior": prior_ver},
                )
            ),
            failing_release_id="rel_cov_pub",
            event_id="r_pnp",
            operator="owner",
            incident_reference="inc_cov",
            reason="restore",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_pnp.value.code == "PRIOR_RELEASE_NOT_PUBLISHED"

    no_meta_pub = prior_ver.model_copy(
        update={
            "state": ReleaseState.PUBLISHED,
            "deployment_record": prior_ver.deployment_record.model_copy(
                update={"deployment_target": None}
            ),
        }
    )
    with pytest.raises(ReleaseError) as exc_meta:
        restore_from_authoritative_prior_release(
            _RawSnapshotStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=_T0,
                    last_verified_release_id="rel_cov_prior",
                    manifests={"rel_cov_prior": prior_man},
                    lifecycles={"rel_cov_pub": rb_lc, "rel_cov_prior": no_meta_pub},
                )
            ),
            failing_release_id="rel_cov_pub",
            event_id="r_meta",
            operator="owner",
            incident_reference="inc_cov",
            reason="restore",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_meta.value.code == "PRIOR_DEPLOYMENT_METADATA_MISSING"


def test_state_machine_invalid_record_and_metadata_controls() -> None:
    auth = _auth()
    verifying, _, _ = _walk_to_verifying("rel_cov_sm", auth)
    bnd = verifying.candidate_binding

    # Invalid lifecycle schema (valid event expected_revision reaches _revalidate_record)
    with pytest.raises(ReleaseError) as exc_sc:
        transition_release_state(
            verifying.model_copy(update={"revision": -1}),
            ReleaseTransitionEvent(
                event_id="sm_sc",
                release_id=bnd.release_id,
                expected_revision=verifying.revision,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.ROLLING_BACK,
                occurred_at=_T0,
                actor="job_11",
                reason="bad schema",
            ),
        )
    assert exc_sc.value.code == "RELEASE_RECORD_INVALID"

    with pytest.raises(ReleaseError) as exc_rid:
        transition_release_state(
            verifying.model_copy(update={"release_id": "rel_other_id"}),
            ReleaseTransitionEvent(
                event_id="sm_rid",
                release_id="rel_other_id",
                expected_revision=verifying.revision,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.ROLLING_BACK,
                occurred_at=_T0,
                actor="job_11",
                reason="bad id",
            ),
        )
    assert exc_rid.value.code == "RELEASE_ID_MISMATCH"

    # Deployment metadata immutability: identifier and commit_sha
    for bad_dep_id, bad_commit in (
        ("dep_tampered", None),
        (None, "commit_tampered"),
    ):
        with pytest.raises(ReleaseError) as exc_imm:
            transition_release_state(
                verifying,
                ReleaseTransitionEvent(
                    event_id="sm_imm",
                    release_id=bnd.release_id,
                    expected_revision=verifying.revision,
                    from_state=ReleaseState.VERIFYING,
                    to_state=ReleaseState.ROLLING_BACK,
                    occurred_at=_T0,
                    actor="job_11",
                    reason="overwrite",
                    deployment_identifier=bad_dep_id,
                    target_commit_sha=bad_commit,
                ),
            )
        assert exc_imm.value.code == "DEPLOYMENT_METADATA_IMMUTABLE"


def test_state_machine_publication_verification_controls() -> None:
    auth = _auth()
    verifying, _, _ = _walk_to_verifying("rel_cov_smpub", auth)
    bnd = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_sm_cov",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    dep_verifier = SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER)
    live_ok = LiveVerificationEvidence(
        verified_at=_T0,
        site_http_status=200,
        cv_http_status=200,
        cv_live_sha256=_CV_SHA,
    )
    pub_ev = ReleaseTransitionEvent(
        event_id="sm_pub",
        release_id=bnd.release_id,
        expected_revision=verifying.revision,
        from_state=ReleaseState.VERIFYING,
        to_state=ReleaseState.PUBLISHED,
        occurred_at=_T0,
        actor="job_9",
        reason="publish",
        live_verification_evidence=live_ok,
    )
    with pytest.raises(ReleaseError) as exc_no_ev:
        transition_release_state(verifying, pub_ev, trusted_evaluation_time=_T0)
    assert exc_no_ev.value.code == "DEPLOYMENT_VERIFICATION_REQUIRED"

    with pytest.raises(ReleaseError) as exc_bad_ev:
        transition_release_state(
            verifying,
            pub_ev,
            trusted_evaluation_time=_T0,
            deployment_verification_evidence=dep_ev.model_copy(
                update={"deployment_target": "wrong_target"}
            ),
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_bad_ev.value.code == "DEPLOYMENT_VERIFICATION_INVALID"

    with pytest.raises(ReleaseError) as exc_con:
        transition_release_state(
            verifying,
            pub_ev.model_copy(
                update={
                    "live_verification_evidence": live_ok.model_copy(
                        update={"verified_at": _T0 - timedelta(seconds=5)}
                    )
                }
            ),
            trusted_evaluation_time=_T0,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_con.value.code == "LIVE_VERIFICATION_CONTRADICTION"

    with pytest.raises(ReleaseError) as exc_no_auth:
        transition_release_state(
            verifying,
            pub_ev,
            trusted_evaluation_time=_T0,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_no_auth.value.code == "VERIFICATION_RECEIPT_VERIFIER_REQUIRED"

    with pytest.raises(ReleaseError) as exc_no_rcpt:
        transition_release_state(
            verifying,
            pub_ev,
            trusted_evaluation_time=_T0,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_no_rcpt.value.code == "VERIFICATION_RECEIPT_REQUIRED"

    with pytest.raises(ReleaseError) as exc_bad_rcpt:
        transition_release_state(
            verifying,
            pub_ev,
            trusted_evaluation_time=_T0,
            deployment_verification_evidence=dep_ev,
            deployment_verifier=dep_verifier,
            verification_receipt_envelope=vr_env.model_copy(update={"signature": "0" * 64}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_bad_rcpt.value.code == "VERIFICATION_RECEIPT_INVALID"


def test_state_machine_recovery_verification_controls() -> None:
    auth = _auth()
    verifying, man, _ = _walk_to_verifying("rel_cov_smrec", auth)
    bnd = verifying.candidate_binding
    live_ok = LiveVerificationEvidence(
        verified_at=_T0,
        site_http_status=200,
        cv_http_status=200,
        cv_live_sha256=_CV_SHA,
    )
    rb = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="sm_rb",
            release_id=bnd.release_id,
            expected_revision=verifying.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="fail",
        ),
    )
    rec_ev = _rec_evidence(rb.release_id, bnd, man)
    rest_ev = ReleaseTransitionEvent(
        event_id="sm_rest",
        release_id=rb.release_id,
        expected_revision=rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="owner",
        reason="restore",
    )
    assert man.manifest_digest is not None
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_sm_cov",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb.release_id,
        payload_digest=compute_recovery_payload_digest(
            RecoveryPayloadContext(
                failing_release_id=rb.release_id,
                prior_release_id=bnd.release_id,
                prior_binding_digest=compute_candidate_binding_digest(bnd),
                prior_manifest_digest=man.manifest_digest,
                recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
                event_digest=compute_event_payload_digest(rest_ev),
                expected_lifecycle_revision=rb.revision,
                incident_reference="inc_cov",
                deployment_target=_TARGET,
                deployment_identifier="dep_cov_001",
                target_commit_sha="commit_cov_001",
            )
        ),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    base_ctx = RecoveryVerificationContext(
        operator="owner",
        incident_reference="inc_cov",
        prior_release_id=man.release_id,
        prior_manifest=man,
        prior_binding=bnd,
        prior_content_still_public_authorized=True,
        live_verification_evidence=live_ok,
        evaluation_time=_T0,
        deployment_target=_TARGET,
        target_commit_sha="commit_cov_001",
        deployment_identifier="dep_cov_001",
        recovery_verification_evidence=rec_ev,
        recovery_receipt_envelope=rec_env,
    )
    rec_verifier = SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER)

    with pytest.raises(ReleaseError) as exc_pid:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(update={"prior_release_id": "rel_other_p"}),
        )
    assert exc_pid.value.code == "PRIOR_RELEASE_ID_MISMATCH"

    no_cv_raw = man.model_copy(update={"cv_pdf_digest": None})
    no_cv_man = no_cv_raw.model_copy(update={"manifest_digest": compute_manifest_digest(no_cv_raw)})
    with pytest.raises(ReleaseError) as exc_ncv:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(update={"prior_manifest": no_cv_man}),
        )
    assert exc_ncv.value.code == "PRIOR_CV_DIGEST_MISSING"

    with pytest.raises(ReleaseError) as exc_200:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(
                update={
                    "live_verification_evidence": live_ok.model_copy(
                        update={"site_http_status": 503}
                    )
                }
            ),
        )
    assert exc_200.value.code == "RECOVERY_VERIFICATION_FAILED"

    with pytest.raises(ReleaseError) as exc_clk:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=None,
            recovery_context=base_ctx,
        )
    assert exc_clk.value.code == "TRUSTED_EVALUATION_TIME_REQUIRED"

    with pytest.raises(ReleaseError) as exc_pb:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(update={"prior_binding": None}),
        )
    assert exc_pb.value.code == "PRIOR_BINDING_REQUIRED"

    with pytest.raises(ReleaseError) as exc_pa_none:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx,
            prior_content_auth=None,
        )
    assert exc_pa_none.value.code == "PRIOR_CONTENT_AUTH_VERIFIER_REQUIRED"

    with pytest.raises(ReleaseError) as exc_pa_boom:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx,
            prior_content_auth=_StubPriorAuth(boom=True),
        )
    assert exc_pa_boom.value.code == "PRIOR_CONTENT_AUTH_ERROR"

    with pytest.raises(ReleaseError) as exc_r_con:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(
                update={
                    "recovery_verification_evidence": rec_ev.model_copy(
                        update={"verified_at": _T0 - timedelta(seconds=5)}
                    )
                }
            ),
            recovery_verifier=rec_verifier,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_r_con.value.code == "RECOVERY_EVIDENCE_CONTRADICTION"

    with pytest.raises(ReleaseError) as exc_r_na:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx,
            recovery_verifier=rec_verifier,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_r_na.value.code == "RECOVERY_RECEIPT_VERIFIER_REQUIRED"

    with pytest.raises(ReleaseError) as exc_r_nr:
        transition_release_state(
            rb,
            rest_ev,
            trusted_evaluation_time=_T0,
            recovery_context=base_ctx.model_copy(update={"recovery_receipt_envelope": None}),
            recovery_verifier=rec_verifier,
            prior_content_auth=_StubPriorAuth(),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            allow_synthetic_deployment_evidence=True,
        )
    assert exc_r_nr.value.code == "RECOVERY_RECEIPT_REQUIRED"

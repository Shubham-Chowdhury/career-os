"""Independent regression tests Groups A-F for Prompt 015-B3 (`REL-F05`, `REL-F06`, `REL-F08`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest

from careeros.errors import ReleaseError, StaleRevisionError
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
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
)
from careeros.release.orchestrator import (
    authorize_persisted_approval_transition,
    authorize_persisted_deployment_transition,
    publish_pending_release,
    restore_from_authoritative_prior_release,
)
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    HmacReceiptVerifierAdapter,
    SigningKeyPolicy,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    ReleaseAuditEntry,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    InMemoryReleaseStorage,
    build_release_store_snapshot,
    commit_published_release,
    validate_release_audit_history,
    validate_release_store_snapshot,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
    verify_deployment_evidence,
)

_T0 = datetime(2026, 12, 22, 16, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%b3\n%%EOF\n"
_PORTFOLIO_OBJ = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO_OBJ.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO_OBJ.compute_digest()
_SNAP_SHA = f"sha256:{'3' * 64}"
_OTHER_SHA = f"sha256:{'9' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-32-byte-signing-key-b3-1234"
_ISSUER = "synth_ci_b3"
_VERIFIER_ID = "synth_dep_v1"
_TARGET = "portfolio_synth"


class _StubApprovalVerifier:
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
            raise RuntimeError("sensitive-internal-auth-error")
        return self._allowed and prior_release_id == prior_binding.release_id


class _BoomDepVerifier:
    def verify_deployment(
        self,
        evidence: DeploymentVerificationEvidence,
        *,
        expected_binding: CandidateApprovalBinding,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
        expected_deployment_target: str,
    ) -> bool:
        raise RuntimeError("secret-verifier-boom")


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
        source_revision="rev_b3_001",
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
        execution_id="exec_b3_001",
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
        expected_portfolio_revision="rev_b3_001",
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


def _approval(
    binding: CandidateApprovalBinding,
    approval_id: str,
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


def _dep_evidence(
    binding: CandidateApprovalBinding,
    *,
    deployment_id: str = "dep_b3_001",
    commit_sha: str = "commit_b3_001",
    target: str = _TARGET,
    at: datetime = _T0,
    classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
) -> DeploymentVerificationEvidence:
    return DeploymentVerificationEvidence(
        release_id=binding.release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        expected_source_revision=binding.expected_portfolio_revision,
        deployment_target=target,
        target_commit_sha=commit_sha,
        deployment_identifier=deployment_id,
        expected_content_digest=binding.approved_content_digest,
        observed_content_digest=binding.approved_content_digest,
        expected_cv_sha256=binding.cv_pdf_digest,
        observed_cv_sha256=binding.cv_pdf_digest,
        observed_artifact_digests=dict(binding.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=at,
        evidence_classification=classification,
        verifier_id=_VERIFIER_ID,
    )


def _qa_adapter(
    auth: HmacReceiptAuthority,
    qa_rep: QAReport,
    release_id: str,
) -> HmacReceiptVerifierAdapter:
    env = auth.issue_receipt(
        receipt_id=f"rcpt_qa_{release_id.removeprefix('rel_')}",
        purpose="qa_execution",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=qa_rep.report_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    return HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=env,
        expected_issuer_id=_ISSUER,
        expected_release_id=release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )


def _awaiting(binding: CandidateApprovalBinding) -> ReleaseLifecycleRecord:
    rec = create_draft_release(candidate_binding=binding, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id=f"{binding.release_id}_e1",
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
            event_id=f"{binding.release_id}_e2",
            release_id=rec.release_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await",
        ),
    )


def _publish_via_orchestrator(
    release_id: str,
    approval_id: str,
) -> tuple[InMemoryReleaseStorage, ReleaseLifecycleRecord, ReleaseManifestV2]:
    qa_rep, qa_bind, qa_rcpt = _qa(release_id)
    binding = _binding(release_id, qa_rep.report_digest)
    manifest = _manifest(binding)
    approval = _approval(binding, approval_id)
    awaiting = _awaiting(binding)
    auth = _auth()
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
    artifacts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}
    qa_ad = _qa_adapter(auth, qa_rep, release_id)

    snap0 = build_release_store_snapshot(
        revision=0,
        updated_at=_T0,
        pending_release_id=release_id,
        manifests={release_id: manifest},
        lifecycles={release_id: awaiting},
        approvals={approval_id: approval},
    )
    storage = InMemoryReleaseStorage(snap0)

    # Production always disabled
    no_tok, no_ev, no_errs = authorize_persisted_approval_transition(
        storage,
        release_id=release_id,
        approval_id=approval_id,
        event_id=f"{release_id}_e3",
        actor="owner_real",
        reason="approve",
        current_portfolio_revision="rev_b3_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=True,
    )
    assert no_tok is None and no_ev is None and no_errs == ["production_publishing_disabled"]

    appr_tok, appr_ev, appr_errs = authorize_persisted_approval_transition(
        storage,
        release_id=release_id,
        approval_id=approval_id,
        event_id=f"{release_id}_e3",
        actor="owner_real",
        reason="approve",
        current_portfolio_revision="rev_b3_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=False,
    )
    assert appr_tok is not None and appr_ev is not None and appr_errs == []

    approved = transition_release_state(
        awaiting,
        appr_ev,
        approval_authorization=appr_tok,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_tok.expected_payload_digest,
        trusted_evaluation_time=_T0,
    )
    snap1 = build_release_store_snapshot(
        revision=1,
        updated_at=_T0,
        pending_release_id=release_id,
        manifests={release_id: manifest},
        lifecycles={release_id: approved},
        approvals={approval_id: approval},
        receipts={appr_tok.receipt_envelope.receipt_id: appr_tok.receipt_envelope},
    )
    storage.commit_snapshot(snap1, expected_revision=0)

    dep_tok, dep_ev, dep_errs = authorize_persisted_deployment_transition(
        storage,
        release_id=release_id,
        approval_id=approval_id,
        approval_receipt_id=appr_tok.receipt_envelope.receipt_id,
        event_id=f"{release_id}_e4",
        actor="job_9",
        reason="deploy",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_b3_001",
        target_commit_sha="commit_b3_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert dep_tok is not None and dep_ev is not None and dep_errs == []

    deploying = transition_release_state(
        approved,
        dep_ev,
        deployment_authorization=dep_tok,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=dep_tok.expected_payload_digest,
        trusted_evaluation_time=_T0,
    )
    verifying = transition_release_state(
        deploying,
        ReleaseTransitionEvent(
            event_id=f"{release_id}_e5",
            release_id=release_id,
            expected_revision=deploying.revision,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    snap2 = storage.load_snapshot()
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=2,
            updated_at=_T0,
            pending_release_id=release_id,
            manifests={release_id: manifest},
            lifecycles={release_id: verifying},
            approvals={approval_id: approval},
            receipts={
                **snap2.receipts,
                dep_tok.receipt_envelope.receipt_id: dep_tok.receipt_envelope,
            },
        ),
        expected_revision=1,
    )
    deployment_evidence = _dep_evidence(binding)
    vr_env = auth.issue_receipt(
        receipt_id=f"rcpt_vr_{release_id.removeprefix('rel_')}",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=release_id,
        payload_digest=compute_deployment_verification_digest(deployment_evidence),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    published, _ = publish_pending_release(
        storage,
        release_id=release_id,
        event_id=f"{release_id}_e6",
        actor="job_9",
        reason="publish",
        manifest=manifest,
        deployment_verification_evidence=deployment_evidence,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    return storage, published, manifest


def _rec_bundle(
    auth: HmacReceiptAuthority,
    *,
    failing: ReleaseLifecycleRecord,
    event_id: str,
    prior_bnd: CandidateApprovalBinding,
    prior_man: ReleaseManifestV2,
    receipt_id: str = "rcpt_rec_b3",
    actor: str = "owner",
    reason: str = "verified restore",
) -> tuple[RecoveryVerificationEvidence, AuthenticatedReceiptEnvelope]:
    assert prior_man.manifest_digest is not None
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id=failing.release_id,
        prior_release_id=prior_bnd.release_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
        prior_manifest_digest=prior_man.manifest_digest,
        incident_reference="inc_b3",
        deployment_target=_TARGET,
        target_commit_sha="commit_b3_001",
        deployment_identifier="dep_b3_001",
        observed_content_digest=prior_bnd.approved_content_digest,
        observed_cv_sha256=prior_bnd.cv_pdf_digest,
        observed_artifact_digests=dict(prior_bnd.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_VERIFIER_ID,
    )
    ev = ReleaseTransitionEvent(
        event_id=event_id,
        release_id=failing.release_id,
        expected_revision=failing.revision,
        from_state=failing.state,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor=actor,
        reason=reason,
    )
    p_dig = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=failing.release_id,
            prior_release_id=prior_bnd.release_id,
            prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
            prior_manifest_digest=prior_man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(ev),
            expected_lifecycle_revision=failing.revision,
            incident_reference=rec_ev.incident_reference,
            deployment_target=rec_ev.deployment_target,
            deployment_identifier=rec_ev.deployment_identifier,
            target_commit_sha=rec_ev.target_commit_sha,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id=receipt_id,
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=failing.release_id,
        payload_digest=p_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    return rec_ev, rec_env


def test_group_a_d_f_end_to_end_orchestration_and_authoritative_recovery() -> None:
    storage, pub1, man1 = _publish_via_orchestrator("rel_b3_001", "appr_b3_001")
    snap = storage.load_snapshot()
    assert snap.last_verified_release_id == "rel_b3_001"
    assert snap.pending_release_id is None
    assert pub1.state == ReleaseState.PUBLISHED

    # Add a failing release in RECOVERY_REQUIRED
    qa2, _, _ = _qa("rel_b3_002")
    bnd2 = _binding("rel_b3_002", qa2.report_digest)
    rec2 = _awaiting(bnd2)
    auth = _auth()
    b2_dig = compute_candidate_binding_digest(bnd2)
    appr2 = auth.issue_receipt(
        receipt_id="rcpt_b3_a2",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd2.release_id,
        payload_digest=b2_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )

    rec2 = transition_release_state(
        rec2,
        ReleaseTransitionEvent(
            event_id="r2_e3",
            release_id=bnd2.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd2.release_id,
            binding_digest=b2_dig,
            expected_payload_digest=b2_dig,
            authority_mode="simulation",
            receipt_envelope=appr2,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b2_dig,
        trusted_evaluation_time=_T0,
    )
    dep2 = auth.issue_receipt(
        receipt_id="rcpt_b3_d2",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd2.release_id,
        payload_digest=b2_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rec2 = transition_release_state(
        rec2,
        ReleaseTransitionEvent(
            event_id="r2_e4",
            release_id=bnd2.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_identifier="dep_b3_002",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd2.release_id,
            binding_digest=b2_dig,
            expected_payload_digest=b2_dig,
            authority_mode="simulation",
            receipt_envelope=dep2,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b2_dig,
        trusted_evaluation_time=_T0,
    )
    rec2 = transition_release_state(
        rec2,
        ReleaseTransitionEvent(
            event_id="r2_e5",
            release_id=bnd2.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="fail",
        ),
    )
    rec2 = transition_release_state(
        rec2,
        ReleaseTransitionEvent(
            event_id="r2_e6",
            release_id=bnd2.release_id,
            expected_revision=5,
            from_state=ReleaseState.ROLLING_BACK,
            to_state=ReleaseState.RECOVERY_REQUIRED,
            occurred_at=_T0,
            actor="job_11",
            reason="rollback failed",
        ),
    )
    new_lcs = dict(snap.lifecycles)
    new_lcs[rec2.release_id] = rec2
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=_T0,
            pending_release_id=rec2.release_id,
            last_verified_release_id="rel_b3_001",
            recovery_required=True,
            recovery_reason="rollback failed",
            manifests=dict(snap.manifests),
            lifecycles=new_lcs,
            approvals=dict(snap.approvals),
            receipts=dict(snap.receipts),
        ),
        expected_revision=snap.revision,
    )

    rec_ev, rec_env = _rec_bundle(
        auth,
        failing=rec2,
        event_id="rec_ok",
        prior_bnd=pub1.candidate_binding,
        prior_man=man1,
        receipt_id="rcpt_rec_ok_b3",
    )
    rec_verifier = SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID)

    # Revoked prior content fails closed and preserves last_verified_release_id
    with pytest.raises(ReleaseError) as exc_rev:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rec2.release_id,
            event_id="rec_ok",
            operator="owner",
            incident_reference="inc_b3",
            reason="verified restore",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=rec_verifier,
            recovery_receipt_envelope=rec_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(allowed=False),
            allow_synthetic=True,
        )
    assert exc_rev.value.code == "PRIOR_CONTENT_REVOKED"
    assert storage.load_snapshot().last_verified_release_id == "rel_b3_001"

    # Verifier exception sanitized
    with pytest.raises(ReleaseError) as exc_boom:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rec2.release_id,
            event_id="rec_ok",
            operator="owner",
            incident_reference="inc_b3",
            reason="verified restore",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=rec_verifier,
            recovery_receipt_envelope=rec_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(boom=True),
            allow_synthetic=True,
        )
    assert exc_boom.value.code == "PRIOR_CONTENT_AUTH_ERROR"
    assert "sensitive-internal" not in str(exc_boom.value)

    # Synthetic rejected when allow_synthetic=False
    with pytest.raises(ReleaseError) as exc_synth:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rec2.release_id,
            event_id="rec_ok",
            operator="owner",
            incident_reference="inc_b3",
            reason="verified restore",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=rec_verifier,
            recovery_receipt_envelope=rec_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=False,
        )
    assert exc_synth.value.code == "SYNTHETIC_RECOVERY_NOT_AUTHORIZED"

    # Wrong deployment ID / commit / content / inventory rejected with exact diagnostics
    before_snap = storage.load_snapshot()
    before_failing_state = before_snap.lifecycles[rec2.release_id].state
    before_failing_audit = before_snap.lifecycles[rec2.release_id].audit_history
    mutation_matrix: tuple[tuple[RecoveryVerificationEvidence, str], ...] = (
        (
            rec_ev.model_copy(update={"deployment_identifier": "dep_wrong"}),
            "RECOVERY_EVIDENCE_INVALID",
        ),
        (
            rec_ev.model_copy(update={"target_commit_sha": "commit_wrong"}),
            "RECOVERY_EVIDENCE_INVALID",
        ),
        (
            rec_ev.model_copy(update={"observed_content_digest": _OTHER_SHA}),
            "PRIOR_CONTENT_DIGEST_MISMATCH",
        ),
        (
            rec_ev.model_copy(update={"observed_artifact_digests": {_CV_PATH: _CV_SHA}}),
            "PRIOR_ARTIFACT_INVENTORY_MISMATCH",
        ),
    )
    for bad_ev, expected_code in mutation_matrix:
        with pytest.raises(ReleaseError) as exc_bad:
            restore_from_authoritative_prior_release(
                storage,
                failing_release_id=rec2.release_id,
                event_id="rec_ok",
                operator="owner",
                incident_reference="inc_b3",
                reason="verified restore",
                recovery_verification_evidence=bad_ev,
                recovery_verifier=rec_verifier,
                recovery_receipt_envelope=rec_env,
                receipt_authority=auth,
                expected_issuer_id=_ISSUER,
                evaluation_time=_T0,
                prior_content_auth=_StubPriorAuth(),
                allow_synthetic=True,
            )
        assert exc_bad.value.code == expected_code
        after_snap = storage.load_snapshot()
        assert after_snap.last_verified_release_id == "rel_b3_001"
        assert after_snap.lifecycles[rec2.release_id].state == before_failing_state
        assert after_snap.revision == before_snap.revision
        assert after_snap.snapshot_digest == before_snap.snapshot_digest
        assert after_snap.receipts == before_snap.receipts
        assert after_snap.lifecycles[rec2.release_id].audit_history == before_failing_audit

    # Valid authoritative recovery succeeds and preserves last_verified_release_id
    restored, final_snap = restore_from_authoritative_prior_release(
        storage,
        failing_release_id=rec2.release_id,
        event_id="rec_ok",
        operator="owner",
        incident_reference="inc_b3",
        reason="verified restore",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=rec_verifier,
        recovery_receipt_envelope=rec_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_StubPriorAuth(),
        allow_synthetic=True,
    )
    assert restored.state == ReleaseState.RESTORED
    assert final_snap.last_verified_release_id == "rel_b3_001"
    assert not final_snap.recovery_required
    assert final_snap.pending_release_id is None


def test_group_b_c_audit_history_cross_record_and_atomic_publish() -> None:
    storage, pub, man = _publish_via_orchestrator("rel_b3_pub", "appr_b3_pub")
    qa_rep, _, _ = _qa("rel_b3_draft")
    bnd = _binding("rel_b3_draft", qa_rep.report_digest)
    draft = create_draft_release(candidate_binding=bnd, created_at=_T0)

    # Empty audit history on non-DRAFT or with orphaned digest
    with pytest.raises(ReleaseError):
        validate_release_audit_history(draft.model_copy(update={"state": ReleaseState.VALIDATING}))
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            draft.model_copy(update={"processed_event_digests": {"e1": _SNAP_SHA}})
        )

    # Broken audit chain / gap / duplicate / non-monotonic / digest mismatch
    e0 = pub.audit_history[0]
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            pub.model_copy(
                update={
                    "audit_history": (
                        e0.model_copy(update={"from_state": ReleaseState.VALIDATING}),
                        *pub.audit_history[1:],
                    )
                }
            )
        )
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            pub.model_copy(
                update={
                    "audit_history": (
                        e0.model_copy(update={"sequence": 9}),
                        *pub.audit_history[1:],
                    )
                }
            )
        )
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            pub.model_copy(
                update={
                    "audit_history": (
                        pub.audit_history[0],
                        ReleaseAuditEntry.model_validate(
                            {
                                **pub.audit_history[1].model_dump(),
                                "event_id": pub.audit_history[0].event_id,
                            }
                        ),
                        *pub.audit_history[2:],
                    )
                }
            )
        )
    with pytest.raises(ReleaseError):
        validate_release_audit_history(pub.model_copy(update={"revision": 99}))
    with pytest.raises(ReleaseError):
        validate_release_audit_history(pub.model_copy(update={"state": ReleaseState.ROLLING_BACK}))
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            pub.model_copy(update={"updated_at": _T0 + timedelta(seconds=5)})
        )
    with pytest.raises(ReleaseError):
        validate_release_audit_history(
            pub.model_copy(
                update={
                    "processed_event_digests": {
                        **pub.processed_event_digests,
                        "orphan": _SNAP_SHA,
                    }
                }
            )
        )

    # last_verified_release_id pointing to DRAFT fails closed
    bad_man = _manifest(bnd)
    with pytest.raises(ReleaseError) as exc_lv:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0,
                updated_at=_T0,
                last_verified_release_id=draft.release_id,
                manifests={draft.release_id: bad_man},
                lifecycles={draft.release_id: draft},
            )
        )
    assert exc_lv.value.code == "LAST_VERIFIED_RELEASE_NOT_PUBLISHED"

    # Cross-record manifest mismatch rejected
    mismatched_raw = man.model_copy(update={"approved_content_digest": _OTHER_SHA})
    mismatched_man = mismatched_raw.model_copy(
        update={"manifest_digest": compute_manifest_digest(mismatched_raw)}
    )
    with pytest.raises(ReleaseError) as exc_mm:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=0,
                updated_at=_T0,
                manifests={pub.release_id: mismatched_man},
                lifecycles={pub.release_id: pub},
            )
        )
    assert exc_mm.value.code == "RELEASE_STORE_CROSS_RECORD_MISMATCH"

    # commit_published_release rejects stale CAS and non-PUBLISHED
    snap = storage.load_snapshot()
    vr_env = snap.receipts["rcpt_vr_b3_pub"]
    with pytest.raises(StaleRevisionError):
        commit_published_release(
            storage,
            expected_store_revision=99,
            release_id=pub.release_id,
            published_lifecycle=pub,
            manifest=man,
            verification_receipt=vr_env,
            updated_at=_T0,
        )
    with pytest.raises(ReleaseError) as exc_np:
        commit_published_release(
            storage,
            expected_store_revision=snap.revision,
            release_id=draft.release_id,
            published_lifecycle=draft,
            manifest=bad_man,
            verification_receipt=vr_env,
            updated_at=_T0,
        )
    assert exc_np.value.code == "LAST_VERIFIED_RELEASE_NOT_PUBLISHED"
    assert storage.load_snapshot().last_verified_release_id == "rel_b3_pub"


def test_group_e_deployment_verification_evidence_negative_controls() -> None:
    qa_rep, _, _ = _qa("rel_b3_ver")
    bnd = _binding("rel_b3_ver", qa_rep.report_digest)
    ev = _dep_evidence(bnd)
    verifier = SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID)

    ok, errs = verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert ok and errs == []

    # Missing evidence / naive clock / invalid skew / invalid window
    assert verify_deployment_evidence(
        None,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["deployment_verification_evidence_required"])
    assert verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=datetime(2026, 12, 22, 16, 0),
        allow_synthetic=True,
    ) == (False, ["trusted_evaluation_time_required"])
    assert verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
        max_clock_skew_seconds=9999,
    ) == (False, ["invalid_clock_skew"])
    assert verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
        max_verification_age_hours=0,
    ) == (False, ["invalid_verification_age_window"])

    # Mismatches, CV-only / portfolio-only mismatch, stale/future, synthetic on prod, boom
    bad_ev = ev.model_copy(
        update={
            "release_id": "rel_other_001",
            "binding_digest": _OTHER_SHA,
            "expected_source_revision": "rev_other",
            "deployment_target": "other_target",
            "target_commit_sha": "other_commit",
            "deployment_identifier": "dep_other",
            "expected_content_digest": _OTHER_SHA,
            "observed_content_digest": _OTHER_SHA,
            "expected_cv_sha256": _OTHER_SHA,
            "observed_cv_sha256": _OTHER_SHA,
            "observed_artifact_digests": {_CV_PATH: _CV_SHA},
            "site_http_status": 503,
            "cv_http_status": 404,
            "verified_at": _T0 - timedelta(hours=48),
        }
    )
    ok_b, errs_b = verify_deployment_evidence(
        bad_ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=_BoomDepVerifier(),
        evaluation_time=_T0,
        allow_synthetic=False,
    )
    assert not ok_b
    for code in (
        "deployment_release_id_mismatch",
        "deployment_binding_digest_mismatch",
        "deployment_source_revision_mismatch",
        "deployment_target_mismatch",
        "target_commit_sha_mismatch",
        "deployment_identifier_mismatch",
        "deployment_expected_content_digest_mismatch",
        "deployment_observed_content_digest_mismatch",
        "deployment_expected_cv_digest_mismatch",
        "deployment_observed_cv_digest_mismatch",
        "deployment_artifact_inventory_mismatch",
        "deployment_http_not_200",
        "deployment_verification_stale",
        "synthetic_deployment_evidence_not_production_authorized",
        "deployment_verifier_error",
    ):
        assert code in errs_b

    # Future timestamp & verifier rejection & missing verifier
    ok_f, errs_f = verify_deployment_evidence(
        ev.model_copy(update={"verified_at": _T0 + timedelta(minutes=10)}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID, accept=False),
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_f
    assert "deployment_verification_in_future" in errs_f
    assert "deployment_verifier_rejected" in errs_f

    ok_mv, errs_mv = verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=None,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_mv and "deployment_verifier_required" in errs_mv


def test_orchestrator_guard_branches_for_coverage() -> None:
    qa_rep, qa_bind, qa_rcpt = _qa("rel_b3_grd")
    bnd = _binding("rel_b3_grd", qa_rep.report_digest)
    man = _manifest(bnd)
    appr = _approval(bnd, "appr_b3_grd")
    draft = create_draft_release(candidate_binding=bnd, created_at=_T0)
    auth = _auth()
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
    qa_ad = _qa_adapter(auth, qa_rep, bnd.release_id)
    artifacts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}
    storage = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            manifests={bnd.release_id: man},
            lifecycles={bnd.release_id: draft},
            approvals={appr.approval_id: appr},
        )
    )

    _, _, e1 = authorize_persisted_approval_transition(
        storage,
        release_id="rel_missing",
        approval_id=appr.approval_id,
        event_id="g1",
        actor="owner",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=False,
    )
    assert e1 == ["release_lifecycle_not_found"]

    _, _, e2 = authorize_persisted_approval_transition(
        storage,
        release_id=bnd.release_id,
        approval_id="appr_missing",
        event_id="g2",
        actor="owner",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=False,
    )
    assert e2 == ["persisted_approval_not_found"]

    _, _, e_prod = authorize_persisted_deployment_transition(
        storage,
        release_id=bnd.release_id,
        approval_id=appr.approval_id,
        approval_receipt_id="rcpt_missing",
        event_id="g3",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=True,
    )
    assert e_prod == ["production_publishing_disabled"]

    _, _, e_dep_lc = authorize_persisted_deployment_transition(
        storage,
        release_id="rel_missing",
        approval_id=appr.approval_id,
        approval_receipt_id="rcpt_missing",
        event_id="g4",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert e_dep_lc == ["release_lifecycle_not_found"]

    _, _, e_dep_ap = authorize_persisted_deployment_transition(
        storage,
        release_id=bnd.release_id,
        approval_id="appr_missing",
        approval_receipt_id="rcpt_missing",
        event_id="g5",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert e_dep_ap == ["persisted_approval_not_found"]

    _, _, e_dep_rc = authorize_persisted_deployment_transition(
        storage,
        release_id=bnd.release_id,
        approval_id=appr.approval_id,
        approval_receipt_id="rcpt_missing",
        event_id="g6",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert e_dep_rc == ["persisted_approval_receipt_not_found"]

    env = auth.issue_receipt(
        receipt_id="rcpt_grd_001",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=_SNAP_SHA,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=1,
            updated_at=_T0,
            manifests={bnd.release_id: man},
            lifecycles={bnd.release_id: draft},
            approvals={appr.approval_id: appr},
            receipts={env.receipt_id: env},
        ),
        expected_revision=0,
    )

    _, _, e_no_qa = authorize_persisted_deployment_transition(
        storage,
        release_id=bnd.release_id,
        approval_id=appr.approval_id,
        approval_receipt_id=env.receipt_id,
        event_id="g7",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=None,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert e_no_qa == ["qa_report_or_receipt_missing"]

    _, _, e_no_audit = authorize_persisted_deployment_transition(
        storage,
        release_id=bnd.release_id,
        approval_id=appr.approval_id,
        approval_receipt_id=env.receipt_id,
        event_id="g8",
        actor="job_9",
        reason="r",
        current_portfolio_revision="rev_b3_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_g",
        target_commit_sha="com_g",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprovalVerifier(),
        authority=auth,
        expected_issuer_id=_ISSUER,
        key_id="k1",
        auth_context=ctx,
        for_production=False,
    )
    assert e_no_audit == ["approval_audit_entry_missing"]

    with pytest.raises(ReleaseError) as exc_nf:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id="rel_missing",
            event_id="rg1",
            operator="owner",
            incident_reference="inc",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_nf.value.code == "RELEASE_LIFECYCLE_NOT_FOUND"

    with pytest.raises(ReleaseError) as exc_ill:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=bnd.release_id,
            event_id="rg2",
            operator="owner",
            incident_reference="inc",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_ill.value.code == "ILLEGAL_RELEASE_TRANSITION"

    # Build a ROLLING_BACK release with no last_verified_release_id -> PRIOR_RELEASE_MISSING
    rb_rec = _awaiting(bnd)
    b_dig = compute_candidate_binding_digest(bnd)
    rb_appr = auth.issue_receipt(
        receipt_id="rcpt_rb_a",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rb_rec = transition_release_state(
        rb_rec,
        ReleaseTransitionEvent(
            event_id="rb_e3",
            release_id=bnd.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="a",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            expected_payload_digest=b_dig,
            authority_mode="simulation",
            receipt_envelope=rb_appr,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_dig,
        trusted_evaluation_time=_T0,
    )
    rb_dep = auth.issue_receipt(
        receipt_id="rcpt_rb_d",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rb_rec = transition_release_state(
        rb_rec,
        ReleaseTransitionEvent(
            event_id="rb_e4",
            release_id=bnd.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="d",
            deployment_identifier="dep_rb",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            expected_payload_digest=b_dig,
            authority_mode="simulation",
            receipt_envelope=rb_dep,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_dig,
        trusted_evaluation_time=_T0,
    )
    rb_rec = transition_release_state(
        rb_rec,
        ReleaseTransitionEvent(
            event_id="rb_e5",
            release_id=bnd.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="rb",
        ),
    )
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=2,
            updated_at=_T0,
            manifests={bnd.release_id: man},
            lifecycles={bnd.release_id: rb_rec},
            approvals={appr.approval_id: appr},
            receipts={env.receipt_id: env},
        ),
        expected_revision=1,
    )
    with pytest.raises(ReleaseError) as exc_mp:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=bnd.release_id,
            event_id="rg3",
            operator="owner",
            incident_reference="inc",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_mp.value.code == "PRIOR_RELEASE_MISSING"

    # With a published prior release, missing recovery_verification_evidence fails closed
    pub_storage, pub_p2, pub_man = _publish_via_orchestrator("rel_b3_p2", "appr_b3_p2")
    p2_snap = pub_storage.load_snapshot()
    rb2_qa, _, _ = _qa("rel_b3_rb2")
    rb2_bnd = _binding("rel_b3_rb2", rb2_qa.report_digest)
    rb2_rec = _awaiting(rb2_bnd)
    rb2_dig = compute_candidate_binding_digest(rb2_bnd)
    rb2_a = auth.issue_receipt(
        receipt_id="rcpt_rb2_a",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb2_bnd.release_id,
        payload_digest=rb2_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rb2_rec = transition_release_state(
        rb2_rec,
        ReleaseTransitionEvent(
            event_id="rb2_e3",
            release_id=rb2_bnd.release_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="a",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=rb2_bnd.release_id,
            binding_digest=rb2_dig,
            expected_payload_digest=rb2_dig,
            authority_mode="simulation",
            receipt_envelope=rb2_a,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rb2_dig,
        trusted_evaluation_time=_T0,
    )
    rb2_d = auth.issue_receipt(
        receipt_id="rcpt_rb2_d",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb2_bnd.release_id,
        payload_digest=rb2_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    rb2_rec = transition_release_state(
        rb2_rec,
        ReleaseTransitionEvent(
            event_id="rb2_e4",
            release_id=rb2_bnd.release_id,
            expected_revision=3,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="d",
            deployment_identifier="dep_rb2",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=rb2_bnd.release_id,
            binding_digest=rb2_dig,
            expected_payload_digest=rb2_dig,
            authority_mode="simulation",
            receipt_envelope=rb2_d,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=rb2_dig,
        trusted_evaluation_time=_T0,
    )
    rb2_rec = transition_release_state(
        rb2_rec,
        ReleaseTransitionEvent(
            event_id="rb2_e5",
            release_id=rb2_bnd.release_id,
            expected_revision=4,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="rb",
        ),
    )
    p2_lcs = dict(p2_snap.lifecycles)
    p2_lcs[rb2_rec.release_id] = rb2_rec
    pub_storage.commit_snapshot(
        build_release_store_snapshot(
            revision=p2_snap.revision + 1,
            updated_at=_T0,
            last_verified_release_id="rel_b3_p2",
            manifests=dict(p2_snap.manifests),
            lifecycles=p2_lcs,
            approvals=dict(p2_snap.approvals),
            receipts=dict(p2_snap.receipts),
        ),
        expected_revision=p2_snap.revision,
    )
    with pytest.raises(ReleaseError) as exc_ev_req:
        restore_from_authoritative_prior_release(
            pub_storage,
            failing_release_id=rb2_rec.release_id,
            event_id="rg4",
            operator="owner",
            incident_reference="inc",
            reason="r",
            recovery_verification_evidence=None,
            recovery_verifier=None,
            recovery_receipt_envelope=None,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=None,
            allow_synthetic=True,
        )
    assert exc_ev_req.value.code == "RECOVERY_EVIDENCE_REQUIRED"

    rb2_ev, rb2_env = _rec_bundle(
        auth,
        failing=rb2_rec,
        event_id="rg4",
        prior_bnd=pub_p2.candidate_binding,
        prior_man=pub_man,
        receipt_id="rcpt_rb2_rec",
    )
    with pytest.raises(ReleaseError) as exc_nv:
        restore_from_authoritative_prior_release(
            pub_storage,
            failing_release_id=rb2_rec.release_id,
            event_id="rg4",
            operator="owner",
            incident_reference="inc",
            reason="r",
            recovery_verification_evidence=rb2_ev,
            recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_VERIFIER_ID),
            recovery_receipt_envelope=rb2_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=None,
            allow_synthetic=True,
        )
    assert exc_nv.value.code == "PRIOR_CONTENT_AUTH_VERIFIER_REQUIRED"


def test_verification_coverage_groups_a_to_d() -> None:
    qa_rep, _, _ = _qa("rel_b3_vcov")
    bnd = _binding("rel_b3_vcov", qa_rep.report_digest)
    ev = _dep_evidence(bnd)
    verifier = SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID)

    # Group A: Direct SyntheticDeploymentVerifier.verify_deployment() cases (9/9)
    assert verifier.verify_deployment(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not SyntheticDeploymentVerifier(
        verifier_id=_VERIFIER_ID, accept=False
    ).verify_deployment(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"evidence_classification": "production"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"verifier_id": "other_verifier"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"release_id": "rel_other_999"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"binding_digest": _OTHER_SHA}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"deployment_identifier": "dep_wrong"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"target_commit_sha": "commit_wrong"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )
    assert not verifier.verify_deployment(
        ev.model_copy(update={"deployment_target": "target_wrong"}),
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
    )

    # Group B: Schema revalidation failure (lines 125-126)
    bad_schema_ev = ev.model_copy(update={"site_http_status": 999})
    ok_schema, errs_schema = verify_deployment_evidence(
        bad_schema_ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_schema
    assert errs_schema == ["deployment_verification_schema_invalid"]

    # Group C: Missing expected deployment context (lines 129, 134, 139, branch 183->200)
    class _SpyVerifier:
        def __init__(self) -> None:
            self.called = False

        def verify_deployment(
            self,
            evidence: DeploymentVerificationEvidence,
            *,
            expected_binding: CandidateApprovalBinding,
            expected_deployment_identifier: str,
            expected_target_commit_sha: str,
            expected_deployment_target: str,
        ) -> bool:
            self.called = True
            return True

    spy = _SpyVerifier()
    ok_miss, errs_miss = verify_deployment_evidence(
        ev,
        expected_binding=bnd,
        expected_deployment_identifier=None,
        expected_target_commit_sha="",
        expected_deployment_target=None,
        verifier=spy,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_miss
    assert not spy.called
    assert "expected_deployment_identifier_required" in errs_miss
    assert "expected_target_commit_sha_required" in errs_miss
    assert "expected_deployment_target_required" in errs_miss

    # Group D: Unsafe observed artifact path (line 166)
    bad_path_ev = ev.model_copy(update={"observed_artifact_digests": {"public/../x.pdf": _CV_SHA}})
    ok_path, errs_path = verify_deployment_evidence(
        bad_path_ev,
        expected_binding=bnd,
        expected_deployment_identifier="dep_b3_001",
        expected_target_commit_sha="commit_b3_001",
        expected_deployment_target=_TARGET,
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_path
    assert any(err.startswith("observed_artifact_path_invalid:") for err in errs_path)

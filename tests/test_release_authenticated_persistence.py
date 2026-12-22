"""Adversarial tests for authoritative context reconstruction in persistence (`015-C1a`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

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
    compute_qa_report_digest,
)
from careeros.release.approval import (
    AuthorizationPayloadContext,
    ReleaseApprovalSubmission,
    compute_approval_digest,
    compute_authorization_payload_digest,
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
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.receipts import (
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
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

_T0 = datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%c1a\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'6' * 64}"
_OTHER_SHA = f"sha256:{'a' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-32-byte-signing-key-c1a-999"
_ISSUER = "synth_ci_c1a"
_DEP_VERIFIER = "synth_dep_c1a"
_REC_VERIFIER = "synth_rec_c1a"
_TARGET = "portfolio_synth"
_DEP_ID = "dep_c1a_001"
_COMMIT = "commit_c1a_001"
_QA_EXEC_ID = "exec_c1a_001"
_POLICY_VER = "2.0.0"


class _AllowPriorAuth:
    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        return prior_release_id == prior_binding.release_id


class _FailingCommitStorage:
    def __init__(self, initial: ReleaseStoreSnapshot) -> None:
        self._inner = InMemoryReleaseStorage(initial)

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        return self._inner.load_snapshot()

    def commit_snapshot(
        self,
        snapshot: ReleaseStoreSnapshot,
        *,
        expected_revision: int,
    ) -> ReleaseStoreSnapshot:
        raise StorageError("simulated atomic write failure")


def _auth(*, revoked: bool = False) -> HmacReceiptAuthority:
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
                revoked=revoked,
            )
        },
    )


def _qa_digest() -> str:
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=_SNAP_SHA,
        source_revision="rev_c1a_001",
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
    return QAReport(
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
        report_digest=digest,
        evaluated_at=_T0,
    ).report_digest


def _binding(release_id: str) -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id=release_id,
        input_snapshot_digest=_SNAP_SHA,
        expected_portfolio_revision="rev_c1a_001",
        approved_content_digest=_CONTENT_CANON_SHA,
        cv_pdf_digest=_CV_SHA,
        public_asset_digests={_CV_PATH: _CV_SHA, _CONTENT_PATH: _CONTENT_RAW_SHA},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=_qa_digest(),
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
        target_commit_sha=_COMMIT,
        deployment_identifier=_DEP_ID,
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


def _awaiting(
    release_id: str,
) -> tuple[ReleaseLifecycleRecord, ReleaseManifestV2, ReleaseApprovalSubmission]:
    bnd = _binding(release_id)
    man = _manifest(bnd)
    appr = _approval(bnd, f"appr_{release_id.removeprefix('rel_')}")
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
    return rec, man, appr


def _build_approval_step(
    auth: HmacReceiptAuthority,
    awaiting: ReleaseLifecycleRecord,
    appr: ReleaseApprovalSubmission,
    *,
    reason: str = "approve",
    receipt_suffix: str = "",
) -> tuple[
    ReleaseLifecycleRecord,
    AuthenticatedReceiptEnvelope,
    PersistenceAuthorizationContext,
    str,
]:
    bnd = awaiting.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    ev = ReleaseTransitionEvent(
        event_id=f"{bnd.release_id}_e3{receipt_suffix}",
        release_id=bnd.release_id,
        expected_revision=awaiting.revision,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner",
        reason=reason,
    )
    appr_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="release_approval",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            qa_report_digest=bnd.qa_report_digest,
            qa_receipt_execution_id=_QA_EXEC_ID,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            expected_lifecycle_revision=awaiting.revision,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            event_digest=compute_event_payload_digest(ev),
            policy_version=_POLICY_VER,
        )
    )
    appr_env = auth.issue_receipt(
        receipt_id=f"rcpt_a_{bnd.release_id.removeprefix('rel_')}{receipt_suffix}",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=appr_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    approved = transition_release_state(
        awaiting,
        ev,
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            expected_payload_digest=appr_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_dig,
        trusted_evaluation_time=_T0,
    )
    ctx = PersistenceAuthorizationContext(
        approval_id=appr.approval_id,
        qa_report_digest=bnd.qa_report_digest,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
    )
    return approved, appr_env, ctx, appr_dig


def _build_deploy_step(
    auth: HmacReceiptAuthority,
    approved: ReleaseLifecycleRecord,
    appr: ReleaseApprovalSubmission,
    appr_env: AuthenticatedReceiptEnvelope,
) -> tuple[
    ReleaseLifecycleRecord,
    ReleaseLifecycleRecord,
    AuthenticatedReceiptEnvelope,
    PersistenceAuthorizationContext,
    str,
]:
    bnd = approved.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    ev = ReleaseTransitionEvent(
        event_id=f"{bnd.release_id}_e4",
        release_id=bnd.release_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason="deploy",
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
        target_commit_sha=_COMMIT,
    )
    dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            approval_receipt_id=appr_env.receipt_id,
            qa_report_digest=bnd.qa_report_digest,
            qa_receipt_execution_id=_QA_EXEC_ID,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            expected_lifecycle_revision=approved.revision,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            deployment_target=_TARGET,
            deployment_identifier=_DEP_ID,
            event_digest=compute_event_payload_digest(ev),
            policy_version=_POLICY_VER,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id=f"rcpt_d_{bnd.release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    deploying = transition_release_state(
        approved,
        ev,
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            expected_payload_digest=dep_dig,
            authority_mode="simulation",
            receipt_envelope=dep_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=dep_dig,
        trusted_evaluation_time=_T0,
    )
    verifying = transition_release_state(
        deploying,
        ReleaseTransitionEvent(
            event_id=f"{bnd.release_id}_e5",
            release_id=bnd.release_id,
            expected_revision=deploying.revision,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    ctx = PersistenceAuthorizationContext(
        approval_id=appr.approval_id,
        approval_receipt_id=appr_env.receipt_id,
        qa_report_digest=bnd.qa_report_digest,
        qa_receipt_execution_id=_QA_EXEC_ID,
        policy_version=_POLICY_VER,
        deployment_target=_TARGET,
        deployment_identifier=_DEP_ID,
    )
    return deploying, verifying, dep_env, ctx, dep_dig


def _approve_and_deploy(
    persistence: AuthenticatedReleasePersistence,
    auth: HmacReceiptAuthority,
    awaiting: ReleaseLifecycleRecord,
    man: ReleaseManifestV2,
    appr: ReleaseApprovalSubmission,
) -> tuple[
    ReleaseLifecycleRecord,
    ReleaseLifecycleRecord,
    AuthenticatedReceiptEnvelope,
    AuthenticatedReceiptEnvelope,
]:
    bnd = awaiting.candidate_binding
    approved, appr_env, appr_ctx, appr_dig = _build_approval_step(auth, awaiting, appr)
    snap0 = persistence.load_snapshot()
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap0.revision + 1,
            updated_at=_T0,
            pending_release_id=bnd.release_id,
            last_verified_release_id=snap0.last_verified_release_id,
            manifests={**snap0.manifests, bnd.release_id: man},
            lifecycles={**snap0.lifecycles, bnd.release_id: approved},
            approvals={**snap0.approvals, appr.approval_id: appr},
            receipts={**snap0.receipts, appr_env.receipt_id: appr_env},
        ),
        expected_store_revision=snap0.revision,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=appr_ctx,
        expected_approval_payload_digest=appr_dig,
    )

    _, verifying, dep_env, dep_ctx, dep_dig = _build_deploy_step(auth, approved, appr, appr_env)
    snap1 = persistence.load_snapshot()
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap1.revision + 1,
            updated_at=_T0,
            pending_release_id=bnd.release_id,
            last_verified_release_id=snap1.last_verified_release_id,
            manifests=dict(snap1.manifests),
            lifecycles={**snap1.lifecycles, bnd.release_id: verifying},
            approvals=dict(snap1.approvals),
            receipts={**snap1.receipts, dep_env.receipt_id: dep_env},
        ),
        expected_store_revision=snap1.revision,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=dep_ctx,
        expected_deployment_payload_digest=dep_dig,
    )
    return approved, verifying, appr_env, dep_env


def test_group_a_b_c_d_i_constructor_prod_gate_and_forged_receipts() -> None:
    auth = _auth()
    awaiting, man, appr = _awaiting("rel_c1a_001")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1a_001",
            manifests={"rel_c1a_001": man},
            lifecycles={"rel_c1a_001": awaiting},
            approvals={appr.approval_id: appr},
        )
    )
    with pytest.raises(ValueError, match="expected_issuer_id"):
        AuthenticatedReleasePersistence(store, receipt_authority=auth, expected_issuer_id="  ")
    with pytest.raises(ValueError, match="max_clock_skew_seconds"):
        AuthenticatedReleasePersistence(
            store,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            max_clock_skew_seconds=9999,
        )
    persistence = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    assert "redacted" in repr(persistence)

    with pytest.raises(ReleaseError) as exc_prod:
        persistence.commit_authorized_snapshot(
            store.load_snapshot(),
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=True,
        )
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_clk:
        persistence.commit_authorized_snapshot(
            store.load_snapshot(),
            expected_store_revision=0,
            evaluation_time=datetime(2026, 12, 23, 0, 0),
            for_production=False,
        )
    assert exc_clk.value.code == "TRUSTED_EVALUATION_TIME_REQUIRED"

    _, verifying, _, _ = _approve_and_deploy(persistence, auth, awaiting, man, appr)
    bnd = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_c1a_001",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    published = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="rel_c1a_001_e6",
            release_id=bnd.release_id,
            expected_revision=verifying.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=_T0,
            actor="job_9",
            reason="publish",
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=_CV_SHA,
            ),
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr_env,
        allow_synthetic_deployment_evidence=True,
    )
    snap2 = persistence.load_snapshot()

    forged_vr = vr_env.model_copy(update={"signature": "0" * 64})
    forged_snap = build_release_store_snapshot(
        revision=snap2.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=bnd.release_id,
        manifests=dict(snap2.manifests),
        lifecycles={**snap2.lifecycles, bnd.release_id: published},
        approvals=dict(snap2.approvals),
        receipts={**snap2.receipts, forged_vr.receipt_id: forged_vr},
    )
    with pytest.raises(ReleaseError) as exc_forged:
        persistence.commit_authorized_snapshot(
            forged_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_forged.value.code == "VERIFICATION_RECEIPT_INVALID"
    assert persistence.load_snapshot().last_verified_release_id is None

    good_pub_snap = build_release_store_snapshot(
        revision=snap2.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=bnd.release_id,
        manifests=dict(snap2.manifests),
        lifecycles={**snap2.lifecycles, bnd.release_id: published},
        approvals=dict(snap2.approvals),
        receipts={**snap2.receipts, vr_env.receipt_id: vr_env},
    )
    revoked_p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=_auth(revoked=True),
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    with pytest.raises(ReleaseError) as exc_rev_k:
        revoked_p.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_rev_k.value.code == "VERIFICATION_RECEIPT_INVALID"

    with pytest.raises(ReleaseError) as exc_exp:
        persistence.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0 + timedelta(hours=3),
            for_production=False,
        )
    assert exc_exp.value.code == "VERIFICATION_RECEIPT_INVALID"

    with pytest.raises(StaleRevisionError):
        persistence.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=99,
            evaluation_time=_T0,
            for_production=False,
        )
    with pytest.raises(ReleaseError) as exc_jump:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=snap2.revision + 5,
                updated_at=_T0,
                manifests=dict(snap2.manifests),
                lifecycles=dict(snap2.lifecycles),
                approvals=dict(snap2.approvals),
                receipts=dict(snap2.receipts),
            ),
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_jump.value.code == "RELEASE_STORE_REVISION_INVALID"

    prod_mode_p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=False,
    )
    with pytest.raises(ReleaseError) as exc_synth:
        prod_mode_p.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_synth.value.code == "VERIFICATION_RECEIPT_INVALID"

    committed = persistence.commit_authorized_snapshot(
        good_pub_snap,
        expected_store_revision=snap2.revision,
        evaluation_time=_T0,
        for_production=False,
    )
    assert committed.last_verified_release_id == bnd.release_id
    assert (
        persistence.commit_authorized_snapshot(
            committed,
            expected_store_revision=committed.revision,
            evaluation_time=_T0,
            for_production=False,
        )
        == committed
    )


def test_adversarial_context_reconstruction_and_replay_controls() -> None:
    """Covers prompt 015-C1a §6 scenarios 2-10 against authoritative reconstruction."""
    auth = _auth()
    awaiting, man, appr = _awaiting("rel_c1a_ctx")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1a_ctx",
            manifests={"rel_c1a_ctx": man},
            lifecycles={"rel_c1a_ctx": awaiting},
            approvals={appr.approval_id: appr},
        )
    )
    p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    snap0 = p.load_snapshot()
    approved, appr_env, appr_ctx, appr_dig = _build_approval_step(
        auth, awaiting, appr, reason="approve original"
    )
    appr_snap = build_release_store_snapshot(
        revision=1,
        updated_at=_T0,
        pending_release_id="rel_c1a_ctx",
        manifests={"rel_c1a_ctx": man},
        lifecycles={"rel_c1a_ctx": approved},
        approvals={appr.approval_id: appr},
        receipts={appr_env.receipt_id: appr_env},
    )

    # 8. Missing mandatory authoritative context fails closed
    with pytest.raises(ReleaseError) as exc_mc:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=None,
            expected_approval_payload_digest=appr_dig,
        )
    assert exc_mc.value.code == "AUTHORIZATION_CONTEXT_REQUIRED"

    # 3. Caller-supplied digest contradicting authoritative context rejected
    with pytest.raises(ReleaseError) as exc_cd:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=appr_ctx,
            expected_approval_payload_digest=_OTHER_SHA,
        )
    assert exc_cd.value.code == "CALLER_DIGEST_MISMATCH"

    # 4. Wrong approval identity rejected
    with pytest.raises(ReleaseError) as exc_ai:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=appr_ctx.model_copy(update={"approval_id": "appr_wrong"}),
        )
    assert exc_ai.value.code == "APPROVAL_RECORD_REQUIRED"

    # 5. Wrong QA digest / QA execution ID / policy version rejected
    with pytest.raises(ReleaseError) as exc_qa:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=appr_ctx.model_copy(update={"qa_report_digest": _OTHER_SHA}),
        )
    assert exc_qa.value.code == "QA_REPORT_DIGEST_MISMATCH"

    with pytest.raises(ReleaseError) as exc_exec:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=appr_ctx.model_copy(
                update={"qa_receipt_execution_id": "exec_other"}
            ),
        )
    assert exc_exec.value.code == "APPROVAL_RECEIPT_INVALID"

    with pytest.raises(ReleaseError) as exc_pol:
        p.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=appr_ctx.model_copy(update={"policy_version": "9.9.9"}),
        )
    assert exc_pol.value.code == "APPROVAL_RECEIPT_INVALID"

    # 2. Valid signed receipt presented against a DIFFERENT event (different reason) rejected
    approved_alt, _, alt_ctx, alt_dig = _build_approval_step(
        auth, awaiting, appr, reason="DIFFERENT REASON", receipt_suffix="_alt"
    )
    alt_snap = build_release_store_snapshot(
        revision=1,
        updated_at=_T0,
        pending_release_id="rel_c1a_ctx",
        manifests={"rel_c1a_ctx": man},
        lifecycles={"rel_c1a_ctx": approved_alt},
        approvals={appr.approval_id: appr},
        receipts={appr_env.receipt_id: appr_env},
    )
    with pytest.raises(ReleaseError) as exc_replay:
        p.commit_authorized_snapshot(
            alt_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=alt_ctx,
            expected_approval_payload_digest=alt_dig,
        )
    assert exc_replay.value.code == "APPROVAL_RECEIPT_INVALID"
    # 10. All rejected commits left authoritative state unchanged
    assert p.load_snapshot() == snap0

    # Commit valid approval, then test deployment reconstruction guards
    p.commit_authorized_snapshot(
        appr_snap,
        expected_store_revision=0,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=appr_ctx,
    )
    _, verifying, dep_env, dep_ctx, dep_dig = _build_deploy_step(auth, approved, appr, appr_env)
    dep_snap = build_release_store_snapshot(
        revision=2,
        updated_at=_T0,
        pending_release_id="rel_c1a_ctx",
        manifests={"rel_c1a_ctx": man},
        lifecycles={"rel_c1a_ctx": verifying},
        approvals={appr.approval_id: appr},
        receipts={appr_env.receipt_id: appr_env, dep_env.receipt_id: dep_env},
    )

    with pytest.raises(ReleaseError) as exc_dmc:
        p.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=None,
        )
    assert exc_dmc.value.code == "AUTHORIZATION_CONTEXT_REQUIRED"

    with pytest.raises(ReleaseError) as exc_dar:
        p.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx.model_copy(
                update={"approval_receipt_id": "rcpt_missing"}
            ),
        )
    assert exc_dar.value.code == "APPROVAL_RECEIPT_INVALID"

    # 6. Modified deployment target / identifier contradicts authenticated event
    with pytest.raises(ReleaseError) as exc_dtgt:
        p.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx.model_copy(update={"deployment_target": "evil_target"}),
        )
    assert exc_dtgt.value.code == "DEPLOYMENT_METADATA_CONTRADICTION"

    with pytest.raises(ReleaseError) as exc_did:
        p.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx.model_copy(update={"deployment_identifier": "dep_evil"}),
        )
    assert exc_did.value.code == "DEPLOYMENT_METADATA_CONTRADICTION"

    # Storage failure leaves snapshot intact
    fail_store = _FailingCommitStorage(p.load_snapshot())
    fail_p = AuthenticatedReleasePersistence(
        fail_store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    with pytest.raises(StorageError, match="simulated atomic write failure"):
        fail_p.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx,
            expected_deployment_payload_digest=dep_dig,
        )
    assert fail_store.load_snapshot() == p.load_snapshot()

    # Valid deploy commits
    p.commit_authorized_snapshot(
        dep_snap,
        expected_store_revision=1,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=dep_ctx,
        expected_deployment_payload_digest=dep_dig,
    )
    assert p.load_snapshot().lifecycles["rel_c1a_ctx"].state == ReleaseState.VERIFYING


def test_group_c_f_j_recovery_reconstruction_and_ambiguous_receipts() -> None:
    auth = _auth()
    aw1, man1, appr1 = _awaiting("rel_c1a_p1")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1a_p1",
            manifests={"rel_c1a_p1": man1},
            lifecycles={"rel_c1a_p1": aw1},
            approvals={appr1.approval_id: appr1},
        )
    )
    p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    _, ver1, _, _ = _approve_and_deploy(p, auth, aw1, man1, appr1)
    bnd1 = ver1.candidate_binding
    dep_ev1 = _dep_evidence(bnd1)
    vr1 = auth.issue_receipt(
        receipt_id="rcpt_vr_c1a_p1",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd1.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev1),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    pub1 = transition_release_state(
        ver1,
        ReleaseTransitionEvent(
            event_id="p1_e6",
            release_id=bnd1.release_id,
            expected_revision=ver1.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=_T0,
            actor="job_9",
            reason="pub",
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=_CV_SHA,
            ),
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        deployment_verification_evidence=dep_ev1,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr1,
        allow_synthetic_deployment_evidence=True,
    )
    s = p.load_snapshot()
    p.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=s.revision + 1,
            updated_at=_T0,
            pending_release_id=None,
            last_verified_release_id=bnd1.release_id,
            manifests=dict(s.manifests),
            lifecycles={**s.lifecycles, bnd1.release_id: pub1},
            approvals=dict(s.approvals),
            receipts={**s.receipts, vr1.receipt_id: vr1},
        ),
        expected_store_revision=s.revision,
        evaluation_time=_T0,
        for_production=False,
    )

    aw2, man2, appr2 = _awaiting("rel_c1a_f2")
    _, ver2, _, _ = _approve_and_deploy(p, auth, aw2, man2, appr2)
    rb2 = transition_release_state(
        ver2,
        ReleaseTransitionEvent(
            event_id="f2_rb",
            release_id=ver2.release_id,
            expected_revision=ver2.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="fail",
        ),
    )
    assert man1.manifest_digest is not None
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id=rb2.release_id,
        prior_release_id=bnd1.release_id,
        prior_binding_digest=compute_candidate_binding_digest(bnd1),
        prior_manifest_digest=man1.manifest_digest,
        incident_reference="inc_c1a_2",
        deployment_target=_TARGET,
        target_commit_sha=_COMMIT,
        deployment_identifier=_DEP_ID,
        observed_content_digest=bnd1.approved_content_digest,
        observed_cv_sha256=bnd1.cv_pdf_digest,
        observed_artifact_digests=dict(bnd1.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_REC_VERIFIER,
    )
    rest_ev = ReleaseTransitionEvent(
        event_id="f2_rest",
        release_id=rb2.release_id,
        expected_revision=rb2.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="owner",
        reason="restore",
    )
    rec_dig = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=rb2.release_id,
            prior_release_id=bnd1.release_id,
            prior_binding_digest=compute_candidate_binding_digest(bnd1),
            prior_manifest_digest=man1.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rest_ev),
            expected_lifecycle_revision=rb2.revision,
            incident_reference="inc_c1a_2",
            deployment_target=_TARGET,
            deployment_identifier=_DEP_ID,
            target_commit_sha=_COMMIT,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_c1a_2",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb2.release_id,
        payload_digest=rec_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    restored = transition_release_state(
        rb2,
        rest_ev,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        recovery_context=RecoveryVerificationContext(
            operator="owner",
            incident_reference="inc_c1a_2",
            prior_release_id=bnd1.release_id,
            prior_manifest=man1,
            prior_binding=bnd1,
            prior_content_still_public_authorized=True,
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=_CV_SHA,
            ),
            evaluation_time=_T0,
            deployment_target=_TARGET,
            target_commit_sha=_COMMIT,
            deployment_identifier=_DEP_ID,
            recovery_verification_evidence=rec_ev,
            recovery_receipt_envelope=rec_env,
        ),
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
        prior_content_auth=_AllowPriorAuth(),
        allow_synthetic_deployment_evidence=True,
    )
    cur = p.load_snapshot()
    rest_snap = build_release_store_snapshot(
        revision=cur.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=bnd1.release_id,
        manifests=dict(cur.manifests),
        lifecycles={**cur.lifecycles, rb2.release_id: restored},
        approvals=dict(cur.approvals),
        receipts={**cur.receipts, rec_env.receipt_id: rec_env},
    )
    rec_ctx = PersistenceAuthorizationContext(
        incident_reference="inc_c1a_2",
        recovery_verification_evidence=rec_ev,
    )

    # 8. Missing mandatory recovery context rejected
    with pytest.raises(ReleaseError) as exc_mrc:
        p.commit_authorized_snapshot(
            rest_snap,
            expected_store_revision=cur.revision,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=None,
            expected_recovery_payload_digest=rec_dig,
        )
    assert exc_mrc.value.code == "RECOVERY_CONTEXT_REQUIRED"

    # 7. Substituted recovery evidence (wrong prior release / target) rejected
    with pytest.raises(ReleaseError) as exc_sub:
        p.commit_authorized_snapshot(
            rest_snap,
            expected_store_revision=cur.revision,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=rec_ctx.model_copy(
                update={
                    "recovery_verification_evidence": rec_ev.model_copy(
                        update={"prior_release_id": "rel_wrong_prior"}
                    )
                }
            ),
        )
    assert exc_sub.value.code == "RECOVERY_EVIDENCE_INVALID"

    # 3. Caller-supplied digest mismatch rejected
    with pytest.raises(ReleaseError) as exc_rcd:
        p.commit_authorized_snapshot(
            rest_snap,
            expected_store_revision=cur.revision,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=rec_ctx,
            expected_recovery_payload_digest=_OTHER_SHA,
        )
    assert exc_rcd.value.code == "CALLER_DIGEST_MISMATCH"

    # 9. Ambiguous 2 new recovery receipts rejected
    rec_env2 = auth.issue_receipt(
        receipt_id="rcpt_rec_c1a_dup",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb2.release_id,
        payload_digest=rec_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    with pytest.raises(ReleaseError) as exc_amb:
        p.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=cur.revision + 1,
                updated_at=_T0,
                pending_release_id=None,
                last_verified_release_id=bnd1.release_id,
                manifests=dict(cur.manifests),
                lifecycles={**cur.lifecycles, rb2.release_id: restored},
                approvals=dict(cur.approvals),
                receipts={
                    **cur.receipts,
                    rec_env.receipt_id: rec_env,
                    rec_env2.receipt_id: rec_env2,
                },
            ),
            expected_store_revision=cur.revision,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=rec_ctx,
        )
    assert exc_amb.value.code == "RECOVERY_RECEIPT_INVALID"
    assert p.load_snapshot() == cur

    # 1. Valid authoritative recovery commits atomically
    final = p.commit_authorized_snapshot(
        rest_snap,
        expected_store_revision=cur.revision,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=rec_ctx,
        expected_recovery_payload_digest=rec_dig,
    )
    assert final.last_verified_release_id == bnd1.release_id
    assert final.lifecycles[rb2.release_id].state == ReleaseState.RESTORED


def test_multistep_publish_bypass_and_missing_prior_release() -> None:
    auth = _auth()
    awaiting, man, appr = _awaiting("rel_c1a_bp")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1a_bp",
            manifests={"rel_c1a_bp": man},
            lifecycles={"rel_c1a_bp": awaiting},
            approvals={appr.approval_id: appr},
        )
    )
    p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    approved, appr_env, appr_ctx, _ = _build_approval_step(auth, awaiting, appr)
    p.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=1,
            updated_at=_T0,
            pending_release_id="rel_c1a_bp",
            manifests={"rel_c1a_bp": man},
            lifecycles={"rel_c1a_bp": approved},
            approvals={appr.approval_id: appr},
            receipts={appr_env.receipt_id: appr_env},
        ),
        expected_store_revision=0,
        evaluation_time=_T0,
        for_production=False,
        authorization_context=appr_ctx,
    )
    _, verifying, dep_env, dep_ctx, _ = _build_deploy_step(auth, approved, appr, appr_env)
    bnd = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_c1a_bp",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    published = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="bp_e6",
            release_id=bnd.release_id,
            expected_revision=verifying.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.PUBLISHED,
            occurred_at=_T0,
            actor="job_9",
            reason="pub",
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=_CV_SHA,
            ),
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr_env,
        allow_synthetic_deployment_evidence=True,
    )
    with pytest.raises(ReleaseError) as exc_bp:
        p.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=2,
                updated_at=_T0,
                pending_release_id="rel_c1a_bp",
                manifests={"rel_c1a_bp": man},
                lifecycles={"rel_c1a_bp": published},
                approvals={appr.approval_id: appr},
                receipts={
                    appr_env.receipt_id: appr_env,
                    dep_env.receipt_id: dep_env,
                    vr_env.receipt_id: vr_env,
                },
            ),
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx,
        )
    assert exc_bp.value.code == "RELEASE_PUBLICATION_BYPASS_REJECTED"

    # RESTORED without last_verified_release_id fails closed
    rb = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="bp_rb",
            release_id=bnd.release_id,
            expected_revision=verifying.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="fail",
        ),
    )
    assert man.manifest_digest is not None
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id=rb.release_id,
        prior_release_id=bnd.release_id,
        prior_binding_digest=compute_candidate_binding_digest(bnd),
        prior_manifest_digest=man.manifest_digest,
        incident_reference="inc_bp",
        deployment_target=_TARGET,
        target_commit_sha=_COMMIT,
        deployment_identifier=_DEP_ID,
        observed_content_digest=bnd.approved_content_digest,
        observed_cv_sha256=bnd.cv_pdf_digest,
        observed_artifact_digests=dict(bnd.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=_T0,
        evidence_classification="synthetic",
        verifier_id=_REC_VERIFIER,
    )
    rest_ev = ReleaseTransitionEvent(
        event_id="bp_rest",
        release_id=rb.release_id,
        expected_revision=rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="owner",
        reason="restore",
    )
    rec_dig = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=rb.release_id,
            prior_release_id=bnd.release_id,
            prior_binding_digest=compute_candidate_binding_digest(bnd),
            prior_manifest_digest=man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rest_ev),
            expected_lifecycle_revision=rb.revision,
            incident_reference="inc_bp",
            deployment_target=_TARGET,
            deployment_identifier=_DEP_ID,
            target_commit_sha=_COMMIT,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_bp",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb.release_id,
        payload_digest=rec_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    restored = transition_release_state(
        rb,
        rest_ev,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        trusted_evaluation_time=_T0,
        recovery_context=RecoveryVerificationContext(
            operator="owner",
            incident_reference="inc_bp",
            prior_release_id=bnd.release_id,
            prior_manifest=man,
            prior_binding=bnd,
            prior_content_still_public_authorized=True,
            live_verification_evidence=LiveVerificationEvidence(
                verified_at=_T0,
                site_http_status=200,
                cv_http_status=200,
                cv_live_sha256=_CV_SHA,
            ),
            evaluation_time=_T0,
            deployment_target=_TARGET,
            target_commit_sha=_COMMIT,
            deployment_identifier=_DEP_ID,
            recovery_verification_evidence=rec_ev,
            recovery_receipt_envelope=rec_env,
        ),
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
        prior_content_auth=_AllowPriorAuth(),
        allow_synthetic_deployment_evidence=True,
    )
    with pytest.raises(ReleaseError) as exc_mp:
        p.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=2,
                updated_at=_T0,
                pending_release_id=None,
                manifests={"rel_c1a_bp": man},
                lifecycles={"rel_c1a_bp": restored},
                approvals={appr.approval_id: appr},
                receipts={
                    appr_env.receipt_id: appr_env,
                    dep_env.receipt_id: dep_env,
                    rec_env.receipt_id: rec_env,
                },
            ),
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            authorization_context=dep_ctx.model_copy(
                update={
                    "incident_reference": "inc_bp",
                    "recovery_verification_evidence": rec_ev,
                }
            ),
        )
    assert exc_mp.value.code == "PRIOR_RELEASE_MISSING"

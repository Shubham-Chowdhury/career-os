"""Independent adversarial tests Groups A-J for AuthenticatedReleasePersistence (`015-C1`)."""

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
from careeros.release.persistence import AuthenticatedReleasePersistence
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
_CV_BYTES = b"%PDF-1.4\n%c1\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'6' * 64}"
_OTHER_SHA = f"sha256:{'a' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-32-byte-signing-key-c1-9999"
_ISSUER = "synth_ci_c1"
_DEP_VERIFIER = "synth_dep_c1"
_REC_VERIFIER = "synth_rec_c1"
_TARGET = "portfolio_synth"


class _AllowPriorAuth:
    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        return prior_release_id == prior_binding.release_id


class _FailingCommitStorage:
    """In-memory store double that raises StorageError on commit to verify rollback safety."""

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
        source_revision="rev_c1_001",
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
        expected_portfolio_revision="rev_c1_001",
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


def _dep_evidence(binding: CandidateApprovalBinding) -> DeploymentVerificationEvidence:
    return DeploymentVerificationEvidence(
        release_id=binding.release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        expected_source_revision=binding.expected_portfolio_revision,
        deployment_target=_TARGET,
        target_commit_sha="commit_c1_001",
        deployment_identifier="dep_c1_001",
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


def _awaiting(release_id: str) -> tuple[ReleaseLifecycleRecord, ReleaseManifestV2]:
    bnd = _binding(release_id)
    man = _manifest(bnd)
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
    return rec, man


def _approve_and_deploy(
    persistence: AuthenticatedReleasePersistence,
    auth: HmacReceiptAuthority,
    awaiting: ReleaseLifecycleRecord,
    man: ReleaseManifestV2,
) -> tuple[
    ReleaseLifecycleRecord,
    ReleaseLifecycleRecord,
    AuthenticatedReceiptEnvelope,
    AuthenticatedReceiptEnvelope,
]:
    bnd = awaiting.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    appr_env = auth.issue_receipt(
        receipt_id=f"rcpt_a_{bnd.release_id.removeprefix('rel_')}",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    approved = transition_release_state(
        awaiting,
        ReleaseTransitionEvent(
            event_id=f"{bnd.release_id}_e3",
            release_id=bnd.release_id,
            expected_revision=awaiting.revision,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd.release_id,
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
    snap0 = persistence.load_snapshot()
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap0.revision + 1,
            updated_at=_T0,
            pending_release_id=bnd.release_id,
            last_verified_release_id=snap0.last_verified_release_id,
            manifests={**snap0.manifests, bnd.release_id: man},
            lifecycles={**snap0.lifecycles, bnd.release_id: approved},
            approvals=dict(snap0.approvals),
            receipts={**snap0.receipts, appr_env.receipt_id: appr_env},
        ),
        expected_store_revision=snap0.revision,
        evaluation_time=_T0,
        for_production=False,
        expected_approval_payload_digest=b_dig,
    )

    dep_env = auth.issue_receipt(
        receipt_id=f"rcpt_d_{bnd.release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    deploying = transition_release_state(
        approved,
        ReleaseTransitionEvent(
            event_id=f"{bnd.release_id}_e4",
            release_id=bnd.release_id,
            expected_revision=approved.revision,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_target=_TARGET,
            deployment_identifier="dep_c1_001",
            target_commit_sha="commit_c1_001",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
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
        expected_deployment_payload_digest=b_dig,
    )
    return approved, verifying, appr_env, dep_env


def test_group_a_b_c_d_i_constructor_prod_gate_and_forged_receipts() -> None:
    auth = _auth()
    awaiting, man = _awaiting("rel_c1_001")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1_001",
            manifests={"rel_c1_001": man},
            lifecycles={"rel_c1_001": awaiting},
        )
    )
    # Constructor guards & redacted repr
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

    # Production gate always disabled (Group I)
    with pytest.raises(ReleaseError) as exc_prod:
        persistence.commit_authorized_snapshot(
            store.load_snapshot(),
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=True,
        )
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Naive / missing evaluation_time rejected
    with pytest.raises(ReleaseError) as exc_clk:
        persistence.commit_authorized_snapshot(
            store.load_snapshot(),
            expected_store_revision=0,
            evaluation_time=datetime(2026, 12, 23, 0, 0),
            for_production=False,
        )
    assert exc_clk.value.code == "TRUSTED_EVALUATION_TIME_REQUIRED"

    # Valid approval + deployment transitions succeed (Group A / J)
    _, verifying, _, _ = _approve_and_deploy(persistence, auth, awaiting, man)
    bnd = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_c1_001",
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
            event_id="rel_c1_001_e6",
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

    # Group B: Forged receipt signature with valid matching hashes rejected by boundary
    forged_vr = vr_env.model_copy(update={"signature": "0" * 64})
    forged_snap = build_release_store_snapshot(
        revision=snap2.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=bnd.release_id,
        manifests=dict(snap2.manifests),
        lifecycles={**snap2.lifecycles, bnd.release_id: published},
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

    # Group D: Revoked signing key policy rejected
    revoked_p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=_auth(revoked=True),
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    good_pub_snap = build_release_store_snapshot(
        revision=snap2.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=bnd.release_id,
        manifests=dict(snap2.manifests),
        lifecycles={**snap2.lifecycles, bnd.release_id: published},
        receipts={**snap2.receipts, vr_env.receipt_id: vr_env},
    )
    with pytest.raises(ReleaseError) as exc_rev_k:
        revoked_p.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_rev_k.value.code == "VERIFICATION_RECEIPT_INVALID"

    # Group C: Expired receipt rejected at evaluation_time
    with pytest.raises(ReleaseError) as exc_exp:
        persistence.commit_authorized_snapshot(
            good_pub_snap,
            expected_store_revision=snap2.revision,
            evaluation_time=_T0 + timedelta(hours=3),
            for_production=False,
        )
    assert exc_exp.value.code == "VERIFICATION_RECEIPT_INVALID"

    # Group E: Stale CAS & revision jump rejected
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
                receipts=dict(snap2.receipts),
            ),
            expected_store_revision=snap2.revision,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_jump.value.code == "RELEASE_STORE_REVISION_INVALID"

    # Group I: Synthetic evidence rejected when allow_synthetic=False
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

    # Valid authenticated publication commits atomically & identical replay is idempotent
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


def test_group_e_f_g_h_missing_digests_recovery_and_storage_failure() -> None:
    auth = _auth()
    awaiting, man = _awaiting("rel_c1_002")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1_002",
            manifests={"rel_c1_002": man},
            lifecycles={"rel_c1_002": awaiting},
        )
    )
    persistence = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    bnd = awaiting.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    appr_env = auth.issue_receipt(
        receipt_id="rcpt_a_c1_002",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    approved = transition_release_state(
        awaiting,
        ReleaseTransitionEvent(
            event_id="c1_002_e3",
            release_id=bnd.release_id,
            expected_revision=awaiting.revision,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd.release_id,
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
    appr_snap = build_release_store_snapshot(
        revision=1,
        updated_at=_T0,
        pending_release_id=bnd.release_id,
        manifests={bnd.release_id: man},
        lifecycles={bnd.release_id: approved},
        receipts={appr_env.receipt_id: appr_env},
    )
    # Missing expected_approval_payload_digest fails closed
    with pytest.raises(ReleaseError) as exc_ap_dig:
        persistence.commit_authorized_snapshot(
            appr_snap,
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            expected_approval_payload_digest=None,
        )
    assert exc_ap_dig.value.code == "APPROVAL_PAYLOAD_DIGEST_REQUIRED"

    # Commit approval, then test missing expected_deployment_payload_digest
    persistence.commit_authorized_snapshot(
        appr_snap,
        expected_store_revision=0,
        evaluation_time=_T0,
        for_production=False,
        expected_approval_payload_digest=b_dig,
    )
    dep_env = auth.issue_receipt(
        receipt_id="rcpt_d_c1_002",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    deploying = transition_release_state(
        approved,
        ReleaseTransitionEvent(
            event_id="c1_002_e4",
            release_id=bnd.release_id,
            expected_revision=approved.revision,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_target=_TARGET,
            deployment_identifier="dep_c1_001",
            target_commit_sha="commit_c1_001",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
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
    dep_snap = build_release_store_snapshot(
        revision=2,
        updated_at=_T0,
        pending_release_id=bnd.release_id,
        manifests={bnd.release_id: man},
        lifecycles={bnd.release_id: deploying},
        receipts={appr_env.receipt_id: appr_env, dep_env.receipt_id: dep_env},
    )
    with pytest.raises(ReleaseError) as exc_dep_dig:
        persistence.commit_authorized_snapshot(
            dep_snap,
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            expected_deployment_payload_digest=None,
        )
    assert exc_dep_dig.value.code == "DEPLOYMENT_PAYLOAD_DIGEST_REQUIRED"

    # Commit deploying, then transition to ROLLING_BACK -> RESTORED without prior release
    persistence.commit_authorized_snapshot(
        dep_snap,
        expected_store_revision=1,
        evaluation_time=_T0,
        for_production=False,
        expected_deployment_payload_digest=b_dig,
    )
    verifying = transition_release_state(
        deploying,
        ReleaseTransitionEvent(
            event_id="c1_002_e5",
            release_id=bnd.release_id,
            expected_revision=deploying.revision,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    rb = transition_release_state(
        verifying,
        ReleaseTransitionEvent(
            event_id="c1_002_e6_rb",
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
        prior_binding_digest=b_dig,
        prior_manifest_digest=man.manifest_digest,
        incident_reference="inc_c1",
        deployment_target=_TARGET,
        target_commit_sha="commit_c1_001",
        deployment_identifier="dep_c1_001",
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
        event_id="c1_002_e7_rest",
        release_id=rb.release_id,
        expected_revision=rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=_T0,
        actor="owner",
        reason="restore",
    )
    rec_payload_dig = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=rb.release_id,
            prior_release_id=bnd.release_id,
            prior_binding_digest=b_dig,
            prior_manifest_digest=man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rest_ev),
            expected_lifecycle_revision=rb.revision,
            incident_reference="inc_c1",
            deployment_target=_TARGET,
            deployment_identifier="dep_c1_001",
            target_commit_sha="commit_c1_001",
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_r_c1_002",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb.release_id,
        payload_digest=rec_payload_dig,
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
            incident_reference="inc_c1",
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
            target_commit_sha="commit_c1_001",
            deployment_identifier="dep_c1_001",
            recovery_verification_evidence=rec_ev,
            recovery_receipt_envelope=rec_env,
        ),
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
        prior_content_auth=_AllowPriorAuth(),
        allow_synthetic_deployment_evidence=True,
    )
    rest_snap_no_prior = build_release_store_snapshot(
        revision=3,
        updated_at=_T0,
        manifests={bnd.release_id: man},
        lifecycles={bnd.release_id: restored},
        receipts={
            appr_env.receipt_id: appr_env,
            dep_env.receipt_id: dep_env,
            rec_env.receipt_id: rec_env,
        },
    )
    # Group F: RESTORED without last_verified_release_id fails closed
    with pytest.raises(ReleaseError) as exc_np:
        persistence.commit_authorized_snapshot(
            rest_snap_no_prior,
            expected_store_revision=2,
            evaluation_time=_T0,
            for_production=False,
            expected_recovery_payload_digest=rec_payload_dig,
        )
    assert exc_np.value.code == "PRIOR_RELEASE_MISSING"

    # Group G: Historical manifest deletion rejected
    with pytest.raises(ReleaseError) as exc_del_m:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=3,
                updated_at=_T0,
                manifests={},
                lifecycles=dict(dep_snap.lifecycles),
                receipts=dict(dep_snap.receipts),
            ),
            expected_store_revision=2,
            evaluation_time=_T0,
            for_production=False,
        )
    assert exc_del_m.value.code == "RELEASE_MANIFEST_IMMUTABLE"

    # Group H: Storage commit failure leaves authoritative snapshot unchanged
    fail_store = _FailingCommitStorage(dep_snap)
    fail_p = AuthenticatedReleasePersistence(
        fail_store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    with pytest.raises(StorageError, match="simulated atomic write failure"):
        fail_p.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=3,
                updated_at=_T0,
                pending_release_id=bnd.release_id,
                manifests={bnd.release_id: man},
                lifecycles={bnd.release_id: verifying},
                receipts=dict(dep_snap.receipts),
            ),
            expected_store_revision=2,
            evaluation_time=_T0,
            for_production=False,
        )
    assert fail_store.load_snapshot() == dep_snap


def test_group_c_f_j_recovery_with_prior_and_missing_recovery_digest() -> None:
    auth = _auth()
    aw1, man1 = _awaiting("rel_c1_p1")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1_p1",
            manifests={"rel_c1_p1": man1},
            lifecycles={"rel_c1_p1": aw1},
        )
    )
    p = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    _, ver1, _, _ = _approve_and_deploy(p, auth, aw1, man1)
    bnd1 = ver1.candidate_binding
    dep_ev1 = _dep_evidence(bnd1)
    vr1 = auth.issue_receipt(
        receipt_id="rcpt_vr_p1",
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
            receipts={**s.receipts, vr1.receipt_id: vr1},
        ),
        expected_store_revision=s.revision,
        evaluation_time=_T0,
        for_production=False,
    )

    aw2, man2 = _awaiting("rel_c1_f2")
    _, ver2, _, _ = _approve_and_deploy(p, auth, aw2, man2)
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
        incident_reference="inc_c1_2",
        deployment_target=_TARGET,
        target_commit_sha="commit_c1_001",
        deployment_identifier="dep_c1_001",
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
            incident_reference="inc_c1_2",
            deployment_target=_TARGET,
            deployment_identifier="dep_c1_001",
            target_commit_sha="commit_c1_001",
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_c1_2",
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
            incident_reference="inc_c1_2",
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
            target_commit_sha="commit_c1_001",
            deployment_identifier="dep_c1_001",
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
        receipts={**cur.receipts, rec_env.receipt_id: rec_env},
    )
    # Missing expected_recovery_payload_digest rejected
    with pytest.raises(ReleaseError) as exc_rd:
        p.commit_authorized_snapshot(
            rest_snap,
            expected_store_revision=cur.revision,
            evaluation_time=_T0,
            for_production=False,
            expected_recovery_payload_digest=None,
        )
    assert exc_rd.value.code == "RECOVERY_PAYLOAD_DIGEST_REQUIRED"

    # Valid authenticated recovery commits atomically preserving last_verified_release_id
    final = p.commit_authorized_snapshot(
        rest_snap,
        expected_store_revision=cur.revision,
        evaluation_time=_T0,
        for_production=False,
        expected_recovery_payload_digest=rec_dig,
    )
    assert final.last_verified_release_id == bnd1.release_id
    assert final.lifecycles[rb2.release_id].state == ReleaseState.RESTORED


def test_group_b_f_ambiguous_receipts_and_multistep_publish_bypass() -> None:
    auth = _auth()
    awaiting, man = _awaiting("rel_c1_nb1")
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_c1_nb1",
            manifests={"rel_c1_nb1": man},
            lifecycles={"rel_c1_nb1": awaiting},
        )
    )
    persistence = AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        allow_synthetic=True,
    )
    bnd = awaiting.candidate_binding
    b_dig = compute_candidate_binding_digest(bnd)
    appr_env1 = auth.issue_receipt(
        receipt_id="rcpt_a_nb1_1",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    appr_env2 = auth.issue_receipt(
        receipt_id="rcpt_a_nb1_2",
        purpose="release_approval",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    approved = transition_release_state(
        awaiting,
        ReleaseTransitionEvent(
            event_id="nb1_e3",
            release_id=bnd.release_id,
            expected_revision=awaiting.revision,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=_T0,
            actor="owner",
            reason="approve",
        ),
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=bnd.release_id,
            binding_digest=b_dig,
            expected_payload_digest=b_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env1,
        ),
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=b_dig,
        trusted_evaluation_time=_T0,
    )
    # 0 new approval receipts -> rejected
    with pytest.raises(ReleaseError) as exc_zero:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=1,
                updated_at=_T0,
                pending_release_id=bnd.release_id,
                manifests={bnd.release_id: man},
                lifecycles={bnd.release_id: approved},
                receipts={},
            ),
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            expected_approval_payload_digest=b_dig,
        )
    assert exc_zero.value.code == "APPROVAL_RECEIPT_INVALID"

    # 2 ambiguous new approval receipts -> rejected
    with pytest.raises(ReleaseError) as exc_two:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=1,
                updated_at=_T0,
                pending_release_id=bnd.release_id,
                manifests={bnd.release_id: man},
                lifecycles={bnd.release_id: approved},
                receipts={
                    appr_env1.receipt_id: appr_env1,
                    appr_env2.receipt_id: appr_env2,
                },
            ),
            expected_store_revision=0,
            evaluation_time=_T0,
            for_production=False,
            expected_approval_payload_digest=b_dig,
        )
    assert exc_two.value.code == "APPROVAL_RECEIPT_INVALID"

    # Multi-step APPROVED -> DEPLOYING -> VERIFYING -> PUBLISHED in one commit -> bypass rejected
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=1,
            updated_at=_T0,
            pending_release_id=bnd.release_id,
            manifests={bnd.release_id: man},
            lifecycles={bnd.release_id: approved},
            receipts={appr_env1.receipt_id: appr_env1},
        ),
        expected_store_revision=0,
        evaluation_time=_T0,
        for_production=False,
        expected_approval_payload_digest=b_dig,
    )
    dep_env = auth.issue_receipt(
        receipt_id="rcpt_d_nb1",
        purpose="deployment_authorization",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=b_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    deploying = transition_release_state(
        approved,
        ReleaseTransitionEvent(
            event_id="nb1_e4",
            release_id=bnd.release_id,
            expected_revision=approved.revision,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=_T0,
            actor="job_9",
            reason="deploy",
            deployment_target=_TARGET,
            deployment_identifier="dep_c1_001",
            target_commit_sha="commit_c1_001",
        ),
        deployment_authorization=AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=bnd.release_id,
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
    verifying = transition_release_state(
        deploying,
        ReleaseTransitionEvent(
            event_id="nb1_e5",
            release_id=bnd.release_id,
            expected_revision=deploying.revision,
            from_state=ReleaseState.DEPLOYING,
            to_state=ReleaseState.VERIFYING,
            occurred_at=_T0,
            actor="job_9",
            reason="verify",
        ),
    )
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_nb1",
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
            event_id="nb1_e6",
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
    with pytest.raises(ReleaseError) as exc_bypass:
        persistence.commit_authorized_snapshot(
            build_release_store_snapshot(
                revision=2,
                updated_at=_T0,
                pending_release_id=bnd.release_id,
                manifests={bnd.release_id: man},
                lifecycles={bnd.release_id: published},
                receipts={
                    appr_env1.receipt_id: appr_env1,
                    dep_env.receipt_id: dep_env,
                    vr_env.receipt_id: vr_env,
                },
            ),
            expected_store_revision=1,
            evaluation_time=_T0,
            for_production=False,
            expected_deployment_payload_digest=b_dig,
        )
    assert exc_bypass.value.code == "RELEASE_PUBLICATION_BYPASS_REJECTED"

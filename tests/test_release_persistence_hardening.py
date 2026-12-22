"""Independent adversarial tests Groups A-E for Prompt 015-B3b (`REL-P01`..`REL-P04`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
    LiveVerificationEvidence,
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
    RecoveryPayloadContext,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import (
    FileReleaseStorage,
    InMemoryReleaseStorage,
    build_release_store_snapshot,
    commit_published_release,
    validate_release_audit_history,
    validate_release_store_snapshot,
    validate_snapshot_transition,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
    verify_recovery_evidence,
)

_T0 = datetime(2026, 12, 22, 18, 0, tzinfo=UTC)
_CV_BYTES = b"%PDF-1.4\n%b3b\n%%EOF\n"
_PORTFOLIO = PortfolioContent()
_CONTENT_BYTES = _PORTFOLIO.canonical_json().encode("utf-8")
_CV_SHA = f"sha256:{hashlib.sha256(_CV_BYTES).hexdigest()}"
_CONTENT_RAW_SHA = f"sha256:{hashlib.sha256(_CONTENT_BYTES).hexdigest()}"
_CONTENT_CANON_SHA = _PORTFOLIO.compute_digest()
_SNAP_SHA = f"sha256:{'4' * 64}"
_OTHER_SHA = f"sha256:{'8' * 64}"
_CV_PATH = "public/cv/resume.pdf"
_CONTENT_PATH = "public/data/content.json"
_KEY = b"synthetic-32-byte-signing-key-b3b-5678"
_ISSUER = "synth_ci_b3b"
_DEP_VERIFIER = "synth_dep_b3b"
_REC_VERIFIER = "synth_rec_b3b"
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
            raise RuntimeError("sensitive-auth-error")
        return self._allowed and prior_release_id == prior_binding.release_id


class _BoomRecVerifier:
    def verify_recovery(
        self,
        evidence: RecoveryVerificationEvidence,
        *,
        expected_failing_release_id: str,
        expected_prior_binding: CandidateApprovalBinding,
        expected_prior_manifest_digest: str,
        expected_deployment_target: str,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
    ) -> bool:
        raise RuntimeError("sensitive-recovery-boom")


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
        source_revision="rev_b3b_001",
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
        execution_id="exec_b3b_001",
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
        expected_portfolio_revision="rev_b3b_001",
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


def _dep_evidence(
    binding: CandidateApprovalBinding,
    *,
    deployment_id: str = "dep_b3b_001",
    commit_sha: str = "commit_b3b_001",
    target: str = _TARGET,
    at: datetime = _T0,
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
        evidence_classification="synthetic",
        verifier_id=_DEP_VERIFIER,
    )


def _rec_evidence(
    failing_id: str,
    prior_bnd: CandidateApprovalBinding,
    prior_man: ReleaseManifestV2,
    *,
    deployment_id: str = "dep_b3b_001",
    commit_sha: str = "commit_b3b_001",
    target: str = _TARGET,
    at: datetime = _T0,
) -> RecoveryVerificationEvidence:
    assert prior_man.manifest_digest is not None
    return RecoveryVerificationEvidence(
        failing_release_id=failing_id,
        prior_release_id=prior_bnd.release_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_bnd),
        prior_manifest_digest=prior_man.manifest_digest,
        incident_reference="inc_b3b_001",
        deployment_target=target,
        target_commit_sha=commit_sha,
        deployment_identifier=deployment_id,
        observed_content_digest=prior_bnd.approved_content_digest,
        observed_cv_sha256=prior_bnd.cv_pdf_digest,
        observed_artifact_digests=dict(prior_bnd.public_asset_digests),
        site_http_status=200,
        cv_http_status=200,
        verified_at=at,
        evidence_classification="synthetic",
        verifier_id=_REC_VERIFIER,
    )


def _issue_rec_receipt(
    auth: HmacReceiptAuthority,
    *,
    receipt_id: str,
    failing: ReleaseLifecycleRecord,
    event_id: str,
    actor: str,
    reason: str,
    prior_bnd: CandidateApprovalBinding,
    prior_man: ReleaseManifestV2,
    rec_ev: RecoveryVerificationEvidence,
    at: datetime = _T0,
) -> AuthenticatedReceiptEnvelope:
    assert prior_man.manifest_digest is not None
    ev = ReleaseTransitionEvent(
        event_id=event_id,
        release_id=failing.release_id,
        expected_revision=failing.revision,
        from_state=failing.state,
        to_state=ReleaseState.RESTORED,
        occurred_at=at,
        actor=actor,
        reason=reason,
    )
    payload_dig = compute_recovery_payload_digest(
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
    return auth.issue_receipt(
        receipt_id=receipt_id,
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=failing.release_id,
        payload_digest=payload_dig,
        evidence_classification="synthetic",
        issued_at=at,
        expires_at=at + timedelta(hours=1),
    )


def _build_verifying_store(
    release_id: str,
    approval_id: str,
    *,
    storage_path: Path | None = None,
) -> tuple[
    InMemoryReleaseStorage | FileReleaseStorage,
    ReleaseLifecycleRecord,
    ReleaseManifestV2,
    HmacReceiptAuthority,
]:
    qa_rep, qa_bind, qa_rcpt = _qa(release_id)
    binding = _binding(release_id, qa_rep.report_digest)
    manifest = _manifest(binding)
    approval = _approval(binding, approval_id)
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
    qa_env = auth.issue_receipt(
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
    qa_ad = HmacReceiptVerifierAdapter(
        authority=auth,
        envelope=qa_env,
        expected_issuer_id=_ISSUER,
        expected_release_id=release_id,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    artifacts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES}
    rec = create_draft_release(candidate_binding=binding, created_at=_T0)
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
    snap0 = build_release_store_snapshot(
        revision=0,
        updated_at=_T0,
        pending_release_id=release_id,
        manifests={release_id: manifest},
        lifecycles={release_id: rec},
        approvals={approval_id: approval},
    )
    storage: InMemoryReleaseStorage | FileReleaseStorage
    if storage_path is None:
        storage = InMemoryReleaseStorage(snap0)
    else:
        storage = FileReleaseStorage(storage_path)
        storage.initialize(snap0)

    appr_tok, appr_ev, appr_errs = authorize_persisted_approval_transition(
        storage,
        release_id=release_id,
        approval_id=approval_id,
        event_id=f"{release_id}_e3",
        actor="owner_real",
        reason="approve",
        current_portfolio_revision="rev_b3b_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        issuer_verifier=_StubApprVerifier(),
        authority=auth,
        key_id="k1",
        issuer_id=_ISSUER,
        auth_context=ctx,
        for_production=False,
    )
    assert appr_tok is not None and appr_ev is not None and appr_errs == []
    approved = transition_release_state(
        rec,
        appr_ev,
        approval_authorization=appr_tok,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        expected_payload_digest=appr_tok.expected_payload_digest,
        trusted_evaluation_time=_T0,
    )
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=1,
            updated_at=_T0,
            pending_release_id=release_id,
            manifests={release_id: manifest},
            lifecycles={release_id: approved},
            approvals={approval_id: approval},
            receipts={appr_tok.receipt_envelope.receipt_id: appr_tok.receipt_envelope},
        ),
        expected_revision=0,
    )
    dep_tok, dep_ev, dep_errs = authorize_persisted_deployment_transition(
        storage,
        release_id=release_id,
        approval_id=approval_id,
        approval_receipt_id=appr_tok.receipt_envelope.receipt_id,
        event_id=f"{release_id}_e4",
        actor="job_9",
        reason="deploy",
        current_portfolio_revision="rev_b3b_001",
        deployment_target=_TARGET,
        deployment_identifier="dep_b3b_001",
        target_commit_sha="commit_b3b_001",
        qa_report=qa_rep,
        expected_qa_bindings=qa_bind,
        execution_receipt=qa_rcpt,
        receipt_verifier=qa_ad,
        artifact_bytes=artifacts,
        policy=policy,
        approval_issuer_verifier=_StubApprVerifier(),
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
    new_rcs = dict(snap2.receipts)
    new_rcs[dep_tok.receipt_envelope.receipt_id] = dep_tok.receipt_envelope
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=2,
            updated_at=_T0,
            pending_release_id=release_id,
            manifests={release_id: manifest},
            lifecycles={release_id: verifying},
            approvals={approval_id: approval},
            receipts=new_rcs,
        ),
        expected_revision=1,
    )
    return storage, verifying, manifest, auth


def test_group_a_d_e_persistent_evidence_publish_reload_and_recovery(tmp_path: Path) -> None:
    store_file = tmp_path / "b3b_store.json"
    storage, verifying, manifest, auth = _build_verifying_store(
        "rel_b3b_001", "appr_b3b_001", storage_path=store_file
    )
    bnd = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_b3b_001",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )

    # Deployment metadata immutability: reject overwrite attempt on VERIFYING
    with pytest.raises(ReleaseError) as exc_imm:
        transition_release_state(
            verifying,
            ReleaseTransitionEvent(
                event_id="imm_bad",
                release_id=bnd.release_id,
                expected_revision=verifying.revision,
                from_state=ReleaseState.VERIFYING,
                to_state=ReleaseState.PUBLISHED,
                occurred_at=_T0,
                actor="job_9",
                reason="overwrite target",
                deployment_target="evil_target",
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
    assert exc_imm.value.code == "DEPLOYMENT_METADATA_IMMUTABLE"

    # Authoritative publication persists full evidence + receipt atomically
    published, committed = publish_pending_release(
        storage,
        release_id=bnd.release_id,
        event_id="rel_b3b_001_e6",
        actor="job_9",
        reason="verified publish",
        manifest=manifest,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert published.state == ReleaseState.PUBLISHED
    assert committed.last_verified_release_id == bnd.release_id
    assert committed.pending_release_id is None
    assert published.deployment_record.deployment_target == _TARGET
    assert published.deployment_record.deployment_verification_evidence == dep_ev
    assert published.deployment_record.verification_receipt_id == vr_env.receipt_id

    # Idempotent replay returns identical state without advancing store revision
    replayed, replayed_snap = publish_pending_release(
        storage,
        release_id=bnd.release_id,
        event_id="rel_b3b_001_e6",
        actor="job_9",
        reason="verified publish",
        manifest=manifest,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert replayed == published and replayed_snap.revision == committed.revision

    # Reload from disk preserves complete evidence & target
    reloaded = FileReleaseStorage(store_file).load_snapshot()
    reloaded_dep = reloaded.lifecycles[bnd.release_id].deployment_record
    assert reloaded_dep.deployment_target == _TARGET
    assert reloaded_dep.deployment_verification_evidence == dep_ev
    assert reloaded_dep.verifier_id == _DEP_VERIFIER
    assert reloaded_dep.verification_receipt_id == vr_env.receipt_id

    # Tampered evidence with recomputed ordinary digest & missing receipt rejected
    tampered_ev = dep_ev.model_copy(update={"verifier_id": "forged_verifier"})
    tampered_dep = reloaded_dep.model_copy(
        update={
            "deployment_verification_evidence": tampered_ev,
            "verification_evidence_digest": compute_deployment_verification_digest(tampered_ev),
        }
    )
    tampered_lc = reloaded.lifecycles[bnd.release_id].model_copy(
        update={"deployment_record": tampered_dep}
    )
    with pytest.raises(ReleaseError) as exc_tamp:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=reloaded.revision,
                updated_at=_T0,
                last_verified_release_id=bnd.release_id,
                manifests=dict(reloaded.manifests),
                lifecycles={bnd.release_id: tampered_lc},
                approvals=dict(reloaded.approvals),
                receipts=dict(reloaded.receipts),
            )
        )
    assert exc_tamp.value.code == "LAST_VERIFIED_RELEASE_UNVERIFIED"

    # Incomplete legacy publication record rejected
    legacy_dep = reloaded_dep.model_copy(
        update={"deployment_verification_evidence": None, "verification_receipt_id": None}
    )
    legacy_lc = reloaded.lifecycles[bnd.release_id].model_copy(
        update={"deployment_record": legacy_dep}
    )
    with pytest.raises(ReleaseError) as exc_leg:
        validate_release_store_snapshot(
            build_release_store_snapshot(
                revision=reloaded.revision,
                updated_at=_T0,
                last_verified_release_id=bnd.release_id,
                manifests=dict(reloaded.manifests),
                lifecycles={bnd.release_id: legacy_lc},
                approvals=dict(reloaded.approvals),
                receipts=dict(reloaded.receipts),
            )
        )
    assert exc_leg.value.code == "LAST_VERIFIED_RELEASE_UNVERIFIED"


def test_group_b_append_only_lifecycle_and_fabricate_blocks() -> None:
    storage, verifying, manifest, auth = _build_verifying_store("rel_b3b_ao", "appr_b3b_ao")
    snap = storage.load_snapshot()
    lc = snap.lifecycles["rel_b3b_ao"]

    # Audit truncation rejected
    truncated = lc.model_copy(
        update={
            "audit_history": lc.audit_history[:-1],
            "revision": lc.revision - 1,
        }
    )
    with pytest.raises(ReleaseError) as exc_tr:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests=dict(snap.manifests),
                lifecycles={"rel_b3b_ao": truncated},
                approvals=dict(snap.approvals),
                receipts=dict(snap.receipts),
            ),
        )
    assert exc_tr.value.code == "RELEASE_AUDIT_TRUNCATED"

    # Rewritten audit entry rejected
    e0 = lc.audit_history[0]
    rewritten = lc.model_copy(
        update={
            "audit_history": (e0.model_copy(update={"reason": "tampered"}), *lc.audit_history[1:])
        }
    )
    with pytest.raises(ReleaseError) as exc_rw:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests=dict(snap.manifests),
                lifecycles={"rel_b3b_ao": rewritten},
                approvals=dict(snap.approvals),
                receipts=dict(snap.receipts),
            ),
        )
    assert exc_rw.value.code == "RELEASE_AUDIT_REWRITTEN"

    # Deleting lifecycle, receipt, approval, or manifest rejected
    with pytest.raises(ReleaseError) as exc_dl:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(revision=snap.revision + 1, updated_at=_T0),
        )
    assert exc_dl.value.code == "RELEASE_LIFECYCLE_DELETED"

    with pytest.raises(ReleaseError) as exc_dr:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests=dict(snap.manifests),
                lifecycles=dict(snap.lifecycles),
                approvals=dict(snap.approvals),
                receipts={},
            ),
        )
    assert exc_dr.value.code == "RELEASE_RECEIPT_IMMUTABLE"

    with pytest.raises(ReleaseError) as exc_da:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests=dict(snap.manifests),
                lifecycles=dict(snap.lifecycles),
                approvals={},
                receipts=dict(snap.receipts),
            ),
        )
    assert exc_da.value.code == "RELEASE_APPROVAL_IMMUTABLE"

    with pytest.raises(ReleaseError) as exc_dm:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests={},
                lifecycles=dict(snap.lifecycles),
                approvals=dict(snap.approvals),
                receipts=dict(snap.receipts),
            ),
        )
    assert exc_dm.value.code == "RELEASE_MANIFEST_IMMUTABLE"

    # Backdated snapshot timestamp rejected
    with pytest.raises(ReleaseError) as exc_ts:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0 - timedelta(seconds=1),
                manifests=dict(snap.manifests),
                lifecycles=dict(snap.lifecycles),
                approvals=dict(snap.approvals),
                receipts=dict(snap.receipts),
            ),
        )
    assert exc_ts.value.code == "RELEASE_STORE_TIMESTAMP_REGRESSION"

    # Inserting a fabricated PUBLISHED lifecycle via generic commit_snapshot rejected
    _, pub_verifying, _, _ = _build_verifying_store("rel_b3b_fab", "appr_b3b_fab")
    dep_ev = _dep_evidence(pub_verifying.candidate_binding)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_fab_vr",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=pub_verifying.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    fab_pub = transition_release_state(
        pub_verifying,
        ReleaseTransitionEvent(
            event_id="fab_e6",
            release_id=pub_verifying.release_id,
            expected_revision=pub_verifying.revision,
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
    new_lcs = dict(snap.lifecycles)
    new_lcs[fab_pub.release_id] = fab_pub
    with pytest.raises(ReleaseError) as exc_fab:
        validate_snapshot_transition(
            snap,
            build_release_store_snapshot(
                revision=snap.revision + 1,
                updated_at=_T0,
                manifests=dict(snap.manifests),
                lifecycles=new_lcs,
                approvals=dict(snap.approvals),
                receipts={**snap.receipts, vr_env.receipt_id: vr_env},
            ),
        )
    assert exc_fab.value.code == "RELEASE_STORE_FABRICATED_LIFECYCLE"

    # Tampered canonical event payload inside audit history detected
    tampered_event = e0.event.model_copy(update={"reason": "evil"}) if e0.event else None
    tampered_hist_lc = lc.model_copy(
        update={
            "audit_history": (
                e0.model_copy(update={"event": tampered_event}),
                *lc.audit_history[1:],
            )
        }
    )
    with pytest.raises(ReleaseError) as exc_ev_t:
        validate_release_audit_history(tampered_hist_lc)
    assert exc_ev_t.value.code == "RELEASE_AUDIT_EVENT_TAMPERED"

    # commit_published_release rejects stale CAS & missing VERIFYING predecessor
    with pytest.raises(StaleRevisionError):
        commit_published_release(
            storage,
            expected_store_revision=99,
            release_id=verifying.release_id,
            published_lifecycle=verifying,
            manifest=manifest,
            verification_receipt=vr_env,
            updated_at=_T0,
        )


def test_group_c_e_authenticated_recovery_and_negative_controls() -> None:
    storage, verifying, man1, auth = _build_verifying_store("rel_b3b_p1", "appr_b3b_p1")
    bnd1 = verifying.candidate_binding
    dep_ev = _dep_evidence(bnd1)
    vr_env = auth.issue_receipt(
        receipt_id="rcpt_vr_p1",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=bnd1.release_id,
        payload_digest=compute_deployment_verification_digest(dep_ev),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    publish_pending_release(
        storage,
        release_id=bnd1.release_id,
        event_id="p1_e6",
        actor="job_9",
        reason="publish",
        manifest=man1,
        deployment_verification_evidence=dep_ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_DEP_VERIFIER),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
    )

    # Create failing release in ROLLING_BACK
    _, fail_ver, _, _ = _build_verifying_store("rel_b3b_f2", "appr_b3b_f2")
    snap = storage.load_snapshot()
    rb = transition_release_state(
        fail_ver,
        ReleaseTransitionEvent(
            event_id="f2_rb",
            release_id=fail_ver.release_id,
            expected_revision=fail_ver.revision,
            from_state=ReleaseState.VERIFYING,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=_T0,
            actor="job_11",
            reason="live check failed",
        ),
    )
    storage.commit_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=_T0,
            pending_release_id=rb.release_id,
            last_verified_release_id=bnd1.release_id,
            recovery_required=True,
            recovery_reason="live check failed",
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, rb.release_id: rb},
            approvals=dict(snap.approvals),
            receipts=dict(snap.receipts),
        ),
        expected_revision=snap.revision,
    )

    rec_ev = _rec_evidence(rb.release_id, bnd1, man1)
    rec_env = _issue_rec_receipt(
        auth,
        receipt_id="rcpt_rec_ok",
        failing=rb,
        event_id="f2_restored",
        actor="owner",
        reason="verified restore",
        prior_bnd=bnd1,
        prior_man=man1,
        rec_ev=rec_ev,
    )

    # Revoked prior content fails closed and keeps last_verified_release_id
    with pytest.raises(ReleaseError) as exc_rev:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rb.release_id,
            event_id="f2_restored",
            operator="owner",
            incident_reference="inc_b3b_001",
            reason="verified restore",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
            recovery_receipt_envelope=rec_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(allowed=False),
            allow_synthetic=True,
        )
    assert exc_rev.value.code == "PRIOR_CONTENT_REVOKED"
    assert storage.load_snapshot().last_verified_release_id == bnd1.release_id

    # Wrong purpose receipt rejected
    wrong_env = auth.issue_receipt(
        receipt_id="rcpt_wrong_p",
        purpose="deployment_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id=rb.release_id,
        payload_digest=rec_env.payload_digest,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    with pytest.raises(ReleaseError) as exc_wp:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rb.release_id,
            event_id="f2_restored",
            operator="owner",
            incident_reference="inc_b3b_001",
            reason="verified restore",
            recovery_verification_evidence=rec_ev,
            recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
            recovery_receipt_envelope=wrong_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_wp.value.code == "RECOVERY_RECEIPT_INVALID"

    # Substituted recovery target fails closed
    bad_tgt_ev = rec_ev.model_copy(update={"deployment_target": "evil_target"})
    with pytest.raises(ReleaseError) as exc_bt:
        restore_from_authoritative_prior_release(
            storage,
            failing_release_id=rb.release_id,
            event_id="f2_restored",
            operator="owner",
            incident_reference="inc_b3b_001",
            reason="verified restore",
            recovery_verification_evidence=bad_tgt_ev,
            recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
            recovery_receipt_envelope=rec_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            prior_content_auth=_StubPriorAuth(),
            allow_synthetic=True,
        )
    assert exc_bt.value.code == "RECOVERY_EVIDENCE_INVALID"

    # Valid authenticated recovery succeeds & persists recovery receipt
    restored, final_snap = restore_from_authoritative_prior_release(
        storage,
        failing_release_id=rb.release_id,
        event_id="f2_restored",
        operator="owner",
        incident_reference="inc_b3b_001",
        reason="verified restore",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
        recovery_receipt_envelope=rec_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        prior_content_auth=_StubPriorAuth(),
        allow_synthetic=True,
    )
    assert restored.state == ReleaseState.RESTORED
    assert final_snap.last_verified_release_id == bnd1.release_id
    assert final_snap.receipts["rcpt_rec_ok"] == rec_env
    assert not final_snap.recovery_required

    # Verify verify_recovery_evidence negative controls directly for branch coverage
    assert verify_recovery_evidence(
        None,
        expected_failing_release_id=rb.release_id,
        expected_prior_binding=bnd1,
        expected_prior_manifest_digest=man1.manifest_digest or _OTHER_SHA,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER),
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["recovery_verification_evidence_required"])

    ok_boom, errs_boom = verify_recovery_evidence(
        rec_ev,
        expected_failing_release_id=rb.release_id,
        expected_prior_binding=bnd1,
        expected_prior_manifest_digest=man1.manifest_digest or _OTHER_SHA,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=_BoomRecVerifier(),
        evaluation_time=_T0,
        allow_synthetic=False,
    )
    assert not ok_boom
    assert "recovery_verifier_error" in errs_boom
    assert "synthetic_recovery_evidence_not_production_authorized" in errs_boom


def test_recovery_verifier_and_evidence_full_branch_coverage() -> None:
    qa_rep, _, _ = _qa("rel_b3b_rcov")
    bnd = _binding("rel_b3b_rcov", qa_rep.report_digest)
    man = _manifest(bnd)
    assert man.manifest_digest is not None
    ev = _rec_evidence("rel_b3b_fail", bnd, man)
    verifier = SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER)

    # Direct SyntheticRecoveryVerifier.verify_recovery() branches (11/11)
    assert verifier.verify_recovery(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
    )
    assert not SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER, accept=False).verify_recovery(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
    )
    for bad_ev in (
        ev.model_copy(update={"evidence_classification": "production"}),
        ev.model_copy(update={"verifier_id": "other_v"}),
        ev.model_copy(update={"failing_release_id": "rel_other_f"}),
        ev.model_copy(update={"prior_release_id": "rel_other_p"}),
        ev.model_copy(update={"prior_binding_digest": _OTHER_SHA}),
        ev.model_copy(update={"prior_manifest_digest": _OTHER_SHA}),
        ev.model_copy(update={"deployment_target": "other_t"}),
        ev.model_copy(update={"deployment_identifier": "other_d"}),
        ev.model_copy(update={"target_commit_sha": "other_c"}),
    ):
        assert not verifier.verify_recovery(
            bad_ev,
            expected_failing_release_id="rel_b3b_fail",
            expected_prior_binding=bnd,
            expected_prior_manifest_digest=man.manifest_digest,
            expected_deployment_target=_TARGET,
            expected_deployment_identifier="dep_b3b_001",
            expected_target_commit_sha="commit_b3b_001",
        )

    # verify_recovery_evidence() guard branches
    assert verify_recovery_evidence(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=verifier,
        evaluation_time=datetime(2026, 12, 22, 18, 0),
        allow_synthetic=True,
    ) == (False, ["trusted_evaluation_time_required"])
    assert verify_recovery_evidence(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
        max_clock_skew_seconds=9999,
    ) == (False, ["invalid_clock_skew"])
    assert verify_recovery_evidence(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
        max_verification_age_hours=0,
    ) == (False, ["invalid_verification_age_window"])
    assert verify_recovery_evidence(
        ev.model_copy(update={"site_http_status": 999}),
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=verifier,
        evaluation_time=_T0,
        allow_synthetic=True,
    ) == (False, ["recovery_verification_schema_invalid"])

    # Missing expected context + spy not called
    class _SpyRec:
        def __init__(self) -> None:
            self.called = False

        def verify_recovery(
            self,
            evidence: RecoveryVerificationEvidence,
            *,
            expected_failing_release_id: str,
            expected_prior_binding: CandidateApprovalBinding,
            expected_prior_manifest_digest: str,
            expected_deployment_target: str,
            expected_deployment_identifier: str,
            expected_target_commit_sha: str,
        ) -> bool:
            self.called = True
            return True

    spy = _SpyRec()
    ok_m, errs_m = verify_recovery_evidence(
        ev,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=None,
        expected_deployment_identifier="",
        expected_target_commit_sha=None,
        verifier=spy,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_m and not spy.called
    for code in (
        "expected_deployment_target_required",
        "expected_deployment_identifier_required",
        "expected_target_commit_sha_required",
    ):
        assert code in errs_m

    # All field mismatches + unsafe path + stale
    bad_all = ev.model_copy(
        update={
            "failing_release_id": "rel_other_f",
            "prior_release_id": "rel_other_p",
            "prior_binding_digest": _OTHER_SHA,
            "prior_manifest_digest": _OTHER_SHA,
            "deployment_target": "other_t",
            "deployment_identifier": "other_d",
            "target_commit_sha": "other_c",
            "observed_content_digest": _OTHER_SHA,
            "observed_cv_sha256": _OTHER_SHA,
            "observed_artifact_digests": {"public/../x.pdf": _CV_SHA},
            "site_http_status": 500,
            "cv_http_status": 404,
            "verified_at": _T0 - timedelta(hours=48),
        }
    )
    ok_a, errs_a = verify_recovery_evidence(
        bad_all,
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=SyntheticRecoveryVerifier(verifier_id=_REC_VERIFIER, accept=False),
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_a
    for code in (
        "recovery_failing_release_id_mismatch",
        "recovery_prior_release_id_mismatch",
        "recovery_prior_binding_digest_mismatch",
        "recovery_prior_manifest_digest_mismatch",
        "recovery_deployment_target_mismatch",
        "recovery_deployment_identifier_mismatch",
        "recovery_target_commit_sha_mismatch",
        "recovery_content_digest_mismatch",
        "recovery_cv_digest_mismatch",
        "recovery_http_not_200",
        "recovery_verification_stale",
        "recovery_verifier_rejected",
    ):
        assert code in errs_a
    assert any(e.startswith("observed_artifact_path_invalid:") for e in errs_a)

    # Future timestamp, inventory mismatch, verifier None
    ok_f, errs_f = verify_recovery_evidence(
        ev.model_copy(
            update={
                "verified_at": _T0 + timedelta(minutes=10),
                "observed_artifact_digests": {_CV_PATH: _CV_SHA},
            }
        ),
        expected_failing_release_id="rel_b3b_fail",
        expected_prior_binding=bnd,
        expected_prior_manifest_digest=man.manifest_digest,
        expected_deployment_target=_TARGET,
        expected_deployment_identifier="dep_b3b_001",
        expected_target_commit_sha="commit_b3b_001",
        verifier=None,
        evaluation_time=_T0,
        allow_synthetic=True,
    )
    assert not ok_f
    assert "recovery_verification_in_future" in errs_f
    assert "recovery_artifact_inventory_mismatch" in errs_f
    assert "recovery_verifier_required" in errs_f

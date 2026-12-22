"""Authoritative release authorization & recovery orchestration (`REL-F05`, `015-B3`)."""

from __future__ import annotations

from datetime import datetime

from careeros.errors import ReleaseError
from careeros.qa.models import (
    QAReport,
    QAReportBindings,
    ReceiptVerifierProtocol,
    TrustedExecutionReceipt,
)
from careeros.release.approval import (
    ApprovalVerifierProtocol,
    AuthorizationPayloadContext,
    ReleaseApprovalPolicy,
    TrustedAuthorizationContext,
    authorize_approval_transition,
    authorize_deployment_transition,
    compute_approval_digest,
    compute_authorization_payload_digest,
)
from careeros.release.models import (
    DeploymentVerificationEvidence,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    verify_manifest_integrity,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope, HmacReceiptAuthority
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    PriorContentAuthorizationProtocol,
    RecoveryVerificationContext,
    ReleaseAuditEntry,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    transition_release_state,
)
from careeros.release.store import (
    ReleaseStorage,
    ReleaseStoreSnapshot,
    build_release_store_snapshot,
    commit_published_release,
)
from careeros.release.verification import (
    DeploymentVerifierProtocol,
    RecoveryVerificationEvidence,
    RecoveryVerifierProtocol,
)


def _find_approval_audit_entry(lifecycle: ReleaseLifecycleRecord) -> ReleaseAuditEntry | None:
    for entry in reversed(lifecycle.audit_history):
        if (
            entry.from_state == ReleaseState.AWAITING_APPROVAL
            and entry.to_state == ReleaseState.APPROVED
        ):
            return entry
    return None


def authorize_persisted_approval_transition(
    storage: ReleaseStorage,
    *,
    release_id: str,
    approval_id: str,
    event_id: str,
    actor: str,
    reason: str,
    current_portfolio_revision: str,
    qa_report: QAReport | None,
    expected_qa_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None,
    receipt_verifier: ReceiptVerifierProtocol | None,
    artifact_bytes: dict[str, bytes] | None,
    policy: ReleaseApprovalPolicy,
    issuer_verifier: ApprovalVerifierProtocol | None,
    authority: HmacReceiptAuthority,
    key_id: str,
    issuer_id: str,
    auth_context: TrustedAuthorizationContext,
    expected_content_bytes: bytes | None = None,
    ttl_minutes: int = 30,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, ReleaseTransitionEvent | None, list[str]]:
    """Authorize `AWAITING_APPROVAL -> APPROVED` from trusted store with mandatory event_digest."""
    if for_production:
        return None, None, ["production_publishing_disabled"]
    snap = storage.load_snapshot()
    lifecycle = snap.lifecycles.get(release_id)
    if lifecycle is None:
        return None, None, ["release_lifecycle_not_found"]
    approval = snap.approvals.get(approval_id)
    if approval is None or approval.release_id != release_id:
        return None, None, ["persisted_approval_not_found"]

    event = ReleaseTransitionEvent(
        event_id=event_id,
        release_id=release_id,
        expected_revision=lifecycle.revision,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=auth_context.evaluation_time,
        actor=actor,
        reason=reason,
    )
    event_digest = compute_event_payload_digest(event)
    token, errs = authorize_approval_transition(
        binding=lifecycle.candidate_binding,
        current_state=lifecycle.state,
        current_portfolio_revision=current_portfolio_revision,
        qa_report=qa_report,
        approval=approval,
        policy=policy,
        issuer_verifier=issuer_verifier,
        expected_qa_bindings=expected_qa_bindings,
        execution_receipt=execution_receipt,
        receipt_verifier=receipt_verifier,
        artifact_bytes=artifact_bytes,
        authority=authority,
        key_id=key_id,
        issuer_id=issuer_id,
        auth_context=auth_context,
        expected_lifecycle_revision=lifecycle.revision,
        event_digest=event_digest,
        expected_content_bytes=expected_content_bytes,
        ttl_minutes=ttl_minutes,
        for_production=False,
    )
    if token is None or errs:
        return None, None, errs
    return token, event, []


def authorize_persisted_deployment_transition(
    storage: ReleaseStorage,
    *,
    release_id: str,
    approval_id: str,
    approval_receipt_id: str,
    event_id: str,
    actor: str,
    reason: str,
    current_portfolio_revision: str,
    deployment_target: str,
    deployment_identifier: str,
    target_commit_sha: str,
    qa_report: QAReport | None,
    expected_qa_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None,
    receipt_verifier: ReceiptVerifierProtocol | None,
    artifact_bytes: dict[str, bytes] | None,
    policy: ReleaseApprovalPolicy,
    approval_issuer_verifier: ApprovalVerifierProtocol | None,
    authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    key_id: str,
    auth_context: TrustedAuthorizationContext,
    expected_content_bytes: bytes | None = None,
    ttl_minutes: int = 15,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, ReleaseTransitionEvent | None, list[str]]:
    """Authorize `APPROVED -> DEPLOYING` by reconstructing approval digest from ReleaseStorage."""
    if for_production:
        return None, None, ["production_publishing_disabled"]
    snap = storage.load_snapshot()
    lifecycle = snap.lifecycles.get(release_id)
    if lifecycle is None:
        return None, None, ["release_lifecycle_not_found"]
    original_approval = snap.approvals.get(approval_id)
    if original_approval is None or original_approval.release_id != release_id:
        return None, None, ["persisted_approval_not_found"]
    approval_envelope = snap.receipts.get(approval_receipt_id)
    if approval_envelope is None or approval_envelope.release_id != release_id:
        return None, None, ["persisted_approval_receipt_not_found"]
    if qa_report is None or execution_receipt is None:
        return None, None, ["qa_report_or_receipt_missing"]

    approval_audit = _find_approval_audit_entry(lifecycle)
    if approval_audit is None:
        return None, None, ["approval_audit_entry_missing"]

    binding = lifecycle.candidate_binding
    expected_appr_ctx = AuthorizationPayloadContext(
        purpose="release_approval",
        release_id=binding.release_id,
        binding_digest=compute_candidate_binding_digest(binding),
        approval_id=original_approval.approval_id,
        approval_digest=compute_approval_digest(original_approval),
        qa_report_digest=qa_report.report_digest,
        qa_receipt_execution_id=execution_receipt.execution_id,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        expected_lifecycle_revision=approval_audit.revision_after - 1,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        event_digest=approval_audit.event_digest,
        policy_version=auth_context.policy_version,
    )
    expected_appr_digest = compute_authorization_payload_digest(expected_appr_ctx)

    event = ReleaseTransitionEvent(
        event_id=event_id,
        release_id=release_id,
        expected_revision=lifecycle.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=auth_context.evaluation_time,
        actor=actor,
        reason=reason,
        deployment_target=deployment_target,
        deployment_identifier=deployment_identifier,
        target_commit_sha=target_commit_sha,
    )
    event_digest = compute_event_payload_digest(event)
    token, errs = authorize_deployment_transition(
        binding=binding,
        current_state=lifecycle.state,
        current_portfolio_revision=current_portfolio_revision,
        deployment_target=deployment_target,
        approval_envelope=approval_envelope,
        original_approval=original_approval,
        approval_issuer_verifier=approval_issuer_verifier,
        qa_report=qa_report,
        expected_qa_bindings=expected_qa_bindings,
        execution_receipt=execution_receipt,
        receipt_verifier=receipt_verifier,
        artifact_bytes=artifact_bytes,
        policy=policy,
        authority=authority,
        expected_issuer_id=expected_issuer_id,
        key_id=key_id,
        auth_context=auth_context,
        expected_lifecycle_revision=lifecycle.revision,
        deployment_identifier=deployment_identifier,
        event_digest=event_digest,
        expected_approval_payload_digest=expected_appr_digest,
        expected_content_bytes=expected_content_bytes,
        ttl_minutes=ttl_minutes,
        for_production=False,
    )
    if token is None or errs:
        return None, None, errs
    return token, event, []


def _has_audit_transition(
    lifecycle: ReleaseLifecycleRecord,
    from_state: ReleaseState,
    to_state: ReleaseState,
) -> bool:
    return any(
        entry.from_state == from_state and entry.to_state == to_state
        for entry in lifecycle.audit_history
    )


def publish_pending_release(
    storage: ReleaseStorage,
    *,
    release_id: str,
    event_id: str,
    actor: str,
    reason: str,
    manifest: ReleaseManifestV2,
    deployment_verification_evidence: DeploymentVerificationEvidence,
    deployment_verifier: DeploymentVerifierProtocol,
    verification_receipt_envelope: AuthenticatedReceiptEnvelope,
    receipt_authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    evaluation_time: datetime,
    allow_synthetic: bool = False,
    max_clock_skew_seconds: int = 60,
) -> tuple[ReleaseLifecycleRecord, ReleaseStoreSnapshot]:
    """Authoritatively transition pending `VERIFYING -> PUBLISHED` and commit atomically."""
    snap = storage.load_snapshot()
    existing = snap.lifecycles.get(release_id)
    if existing is None:
        raise ReleaseError(
            "Release lifecycle not found in authoritative storage.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )

    # Idempotent replay when identical publication is already persisted
    if (
        existing.state == ReleaseState.PUBLISHED
        and snap.last_verified_release_id == release_id
        and existing.deployment_record.verification_receipt_id
        == verification_receipt_envelope.receipt_id
        and snap.manifests.get(release_id) == manifest
    ):
        return existing, snap

    if snap.pending_release_id != release_id:
        raise ReleaseError(
            "Publication requires release_id to match authoritative pending_release_id.",
            code="RELEASE_NOT_PENDING",
        )
    if existing.state != ReleaseState.VERIFYING:
        raise ReleaseError(
            f"Publication requires VERIFYING lifecycle, got '{existing.state.value}'.",
            code="RELEASE_NOT_VERIFYING",
        )
    if not _has_audit_transition(existing, ReleaseState.AWAITING_APPROVAL, ReleaseState.APPROVED):
        raise ReleaseError(
            "Lifecycle lacks historical approval transition audit record.",
            code="RELEASE_APPROVAL_HISTORY_MISSING",
        )
    if not _has_audit_transition(existing, ReleaseState.APPROVED, ReleaseState.DEPLOYING):
        raise ReleaseError(
            "Lifecycle lacks historical deployment authorization audit record.",
            code="RELEASE_DEPLOYMENT_HISTORY_MISSING",
        )

    ok_man, man_errs = verify_manifest_integrity(manifest)
    if not ok_man:
        raise ReleaseError(
            f"Release manifest failed integrity check: {', '.join(man_errs)}.",
            code="RELEASE_STORE_MANIFEST_INVALID",
        )
    bnd = existing.candidate_binding
    if (
        manifest.release_id != release_id
        or manifest.input_snapshot_digest != bnd.input_snapshot_digest
        or manifest.expected_portfolio_revision != bnd.expected_portfolio_revision
        or manifest.approved_content_digest != bnd.approved_content_digest
        or manifest.cv_pdf_digest != bnd.cv_pdf_digest
        or dict(sorted(manifest.public_asset_digests.items()))
        != dict(sorted(bnd.public_asset_digests.items()))
    ):
        raise ReleaseError(
            "Release manifest does not match immutable candidate binding.",
            code="RELEASE_STORE_CROSS_RECORD_MISMATCH",
        )

    live_projection = LiveVerificationEvidence(
        verified_at=deployment_verification_evidence.verified_at,
        site_http_status=deployment_verification_evidence.site_http_status,
        cv_http_status=deployment_verification_evidence.cv_http_status,
        cv_live_sha256=deployment_verification_evidence.observed_cv_sha256,
    )
    event = ReleaseTransitionEvent(
        event_id=event_id,
        release_id=release_id,
        expected_revision=existing.revision,
        from_state=ReleaseState.VERIFYING,
        to_state=ReleaseState.PUBLISHED,
        occurred_at=evaluation_time,
        actor=actor,
        reason=reason,
        live_verification_evidence=live_projection,
    )
    published = transition_release_state(
        existing,
        event,
        receipt_authority=receipt_authority,
        expected_issuer_id=expected_issuer_id,
        trusted_evaluation_time=evaluation_time,
        max_clock_skew_seconds=max_clock_skew_seconds,
        deployment_verification_evidence=deployment_verification_evidence,
        deployment_verifier=deployment_verifier,
        verification_receipt_envelope=verification_receipt_envelope,
        expected_deployment_target=existing.deployment_record.deployment_target,
        allow_synthetic_deployment_evidence=allow_synthetic,
    )
    committed = commit_published_release(
        storage,
        expected_store_revision=snap.revision,
        release_id=release_id,
        published_lifecycle=published,
        manifest=manifest,
        verification_receipt=verification_receipt_envelope,
        updated_at=evaluation_time,
    )
    return published, committed


def restore_from_authoritative_prior_release(
    storage: ReleaseStorage,
    *,
    failing_release_id: str,
    event_id: str,
    operator: str,
    incident_reference: str,
    reason: str,
    recovery_verification_evidence: RecoveryVerificationEvidence | None,
    recovery_verifier: RecoveryVerifierProtocol | None,
    recovery_receipt_envelope: AuthenticatedReceiptEnvelope | None,
    receipt_authority: HmacReceiptAuthority | None,
    expected_issuer_id: str | None,
    evaluation_time: datetime,
    prior_content_auth: PriorContentAuthorizationProtocol | None,
    allow_synthetic: bool = False,
    max_verification_age_hours: int = 24,
    max_clock_skew_seconds: int = 60,
) -> tuple[ReleaseLifecycleRecord, ReleaseStoreSnapshot]:
    """Restore from the authoritative `last_verified_release_id` with signed recovery evidence."""
    snap = storage.load_snapshot()
    failing = snap.lifecycles.get(failing_release_id)
    if failing is None:
        raise ReleaseError(
            "Failing release lifecycle not found in ReleaseStorage.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )
    if failing.state not in {ReleaseState.ROLLING_BACK, ReleaseState.RECOVERY_REQUIRED}:
        raise ReleaseError(
            f"Cannot recover release in state '{failing.state.value}'.",
            code="ILLEGAL_RELEASE_TRANSITION",
        )

    prior_id = snap.last_verified_release_id
    if not prior_id:
        raise ReleaseError(
            "ReleaseStorage has no verified last_verified_release_id to restore.",
            code="PRIOR_RELEASE_MISSING",
        )
    prior_lifecycle = snap.lifecycles.get(prior_id)
    prior_manifest = snap.manifests.get(prior_id)
    if prior_lifecycle is None or prior_manifest is None:
        raise ReleaseError(
            "Authoritative prior release lifecycle or manifest is missing.",
            code="PRIOR_RELEASE_MISSING",
        )
    if prior_lifecycle.state != ReleaseState.PUBLISHED:
        raise ReleaseError(
            "Authoritative prior release is not in PUBLISHED state.",
            code="PRIOR_RELEASE_NOT_PUBLISHED",
        )
    prior_dep = prior_lifecycle.deployment_record
    if (
        not prior_dep.deployment_target
        or not prior_dep.target_commit_sha
        or not prior_dep.deployment_identifier
    ):
        raise ReleaseError(
            "Authoritative prior release lacks complete deployment target metadata.",
            code="PRIOR_DEPLOYMENT_METADATA_MISSING",
        )
    if recovery_verification_evidence is None:
        raise ReleaseError(
            "Authoritative recovery requires RecoveryVerificationEvidence.",
            code="RECOVERY_EVIDENCE_REQUIRED",
        )
    if not allow_synthetic and recovery_verification_evidence.evidence_classification != (
        "production"
    ):
        raise ReleaseError(
            "Synthetic recovery evidence is not authorized for production recovery.",
            code="SYNTHETIC_RECOVERY_NOT_AUTHORIZED",
        )

    live_projection = LiveVerificationEvidence(
        verified_at=recovery_verification_evidence.verified_at,
        site_http_status=recovery_verification_evidence.site_http_status,
        cv_http_status=recovery_verification_evidence.cv_http_status,
        cv_live_sha256=recovery_verification_evidence.observed_cv_sha256,
    )
    ctx = RecoveryVerificationContext(
        operator=operator,
        incident_reference=incident_reference,
        prior_release_id=prior_id,
        prior_manifest=prior_manifest,
        prior_binding=prior_lifecycle.candidate_binding,
        prior_content_still_public_authorized=True,
        live_verification_evidence=live_projection,
        evaluation_time=evaluation_time,
        max_verification_age_hours=max_verification_age_hours,
        deployment_target=prior_dep.deployment_target,
        target_commit_sha=prior_dep.target_commit_sha,
        deployment_identifier=prior_dep.deployment_identifier,
        restored_content_digest=recovery_verification_evidence.observed_content_digest,
        restored_artifact_digests=dict(recovery_verification_evidence.observed_artifact_digests),
        evidence_classification=recovery_verification_evidence.evidence_classification,
        verifier_id=recovery_verification_evidence.verifier_id,
        recovery_verification_evidence=recovery_verification_evidence,
        recovery_receipt_envelope=recovery_receipt_envelope,
    )
    restored = transition_release_state(
        failing,
        ReleaseTransitionEvent(
            event_id=event_id,
            release_id=failing_release_id,
            expected_revision=failing.revision,
            from_state=failing.state,
            to_state=ReleaseState.RESTORED,
            occurred_at=evaluation_time,
            actor=operator,
            reason=reason,
        ),
        receipt_authority=receipt_authority,
        expected_issuer_id=expected_issuer_id,
        trusted_evaluation_time=evaluation_time,
        max_clock_skew_seconds=max_clock_skew_seconds,
        recovery_context=ctx,
        recovery_verifier=recovery_verifier,
        prior_content_auth=prior_content_auth,
        allow_synthetic_deployment_evidence=allow_synthetic,
    )
    assert recovery_receipt_envelope is not None
    new_lifecycles = dict(snap.lifecycles)
    new_lifecycles[failing_release_id] = restored
    new_receipts = dict(snap.receipts)
    new_receipts[recovery_receipt_envelope.receipt_id] = recovery_receipt_envelope
    next_snap = build_release_store_snapshot(
        revision=snap.revision + 1,
        updated_at=evaluation_time,
        pending_release_id=(
            None if snap.pending_release_id == failing_release_id else snap.pending_release_id
        ),
        last_verified_release_id=prior_id,
        recovery_required=False,
        recovery_reason=None,
        manifests=dict(snap.manifests),
        lifecycles=new_lifecycles,
        approvals=dict(snap.approvals),
        receipts=new_receipts,
    )
    committed = storage.commit_snapshot(next_snap, expected_revision=snap.revision)
    return restored, committed

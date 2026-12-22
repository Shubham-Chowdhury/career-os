"""Authoritative release authorization & recovery orchestration (`REL-F05`, `015-B3`)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from careeros.errors import ReleaseError
from careeros.knowledge.entities import Sha256Digest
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
    LiveVerificationEvidence,
    ReleaseState,
    compute_candidate_binding_digest,
)
from careeros.release.receipts import HmacReceiptAuthority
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


def restore_from_authoritative_prior_release(
    storage: ReleaseStorage,
    *,
    failing_release_id: str,
    event_id: str,
    operator: str,
    incident_reference: str,
    reason: str,
    expected_deployment_target: str,
    observed_target_commit_sha: str,
    observed_deployment_identifier: str,
    restored_content_digest: Sha256Digest,
    restored_artifact_digests: dict[str, Sha256Digest],
    live_verification_evidence: LiveVerificationEvidence,
    evaluation_time: datetime,
    prior_content_auth: PriorContentAuthorizationProtocol | None,
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
    verifier_id: str = "synthetic_recovery_verifier",
    allow_synthetic: bool = False,
    max_verification_age_hours: int = 24,
) -> tuple[ReleaseLifecycleRecord, ReleaseStoreSnapshot]:
    """Restore from the authoritative `last_verified_release_id` resolved in ReleaseStorage."""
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
    if not allow_synthetic and evidence_classification != "production":
        raise ReleaseError(
            "Synthetic recovery evidence is not authorized for production recovery.",
            code="SYNTHETIC_RECOVERY_NOT_AUTHORIZED",
        )
    if prior_content_auth is None:
        raise ReleaseError(
            "Independent prior content authorization verifier is required.",
            code="PRIOR_CONTENT_AUTH_VERIFIER_REQUIRED",
        )
    try:
        authorized = prior_content_auth.is_prior_content_authorized(
            prior_release_id=prior_id,
            prior_binding=prior_lifecycle.candidate_binding,
        )
    except Exception as exc:
        raise ReleaseError(
            "Prior content authorization check failed.",
            code="PRIOR_CONTENT_AUTH_ERROR",
        ) from exc
    if not authorized:
        raise ReleaseError(
            "Prior release content is revoked or no longer public-approved.",
            code="PRIOR_CONTENT_REVOKED",
        )

    if prior_lifecycle.deployment_record.deployment_identifier != observed_deployment_identifier:
        raise ReleaseError(
            "Restored deployment identifier does not match prior verified release.",
            code="PRIOR_DEPLOYMENT_ID_MISMATCH",
        )
    if prior_lifecycle.deployment_record.target_commit_sha != observed_target_commit_sha:
        raise ReleaseError(
            "Restored target commit SHA does not match prior verified release.",
            code="PRIOR_TARGET_COMMIT_MISMATCH",
        )
    if not expected_deployment_target:
        raise ReleaseError(
            "Expected deployment target is required for authoritative recovery.",
            code="PRIOR_DEPLOYMENT_TARGET_REQUIRED",
        )

    ctx = RecoveryVerificationContext(
        operator=operator,
        incident_reference=incident_reference,
        prior_release_id=prior_id,
        prior_manifest=prior_manifest,
        prior_content_still_public_authorized=True,
        live_verification_evidence=live_verification_evidence,
        evaluation_time=evaluation_time,
        max_verification_age_hours=max_verification_age_hours,
        deployment_target=expected_deployment_target,
        target_commit_sha=observed_target_commit_sha,
        deployment_identifier=observed_deployment_identifier,
        restored_content_digest=restored_content_digest,
        restored_artifact_digests=restored_artifact_digests,
        evidence_classification=evidence_classification,
        verifier_id=verifier_id,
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
        recovery_context=ctx,
    )
    new_lifecycles = dict(snap.lifecycles)
    new_lifecycles[failing_release_id] = restored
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
        receipts=dict(snap.receipts),
    )
    committed = storage.commit_snapshot(next_snap, expected_revision=snap.revision)
    return restored, committed

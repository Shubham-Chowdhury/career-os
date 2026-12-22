"""Authenticated publication finalization through `AuthenticatedReleasePersistence` (`015-C4`)."""

from __future__ import annotations

from datetime import datetime

from careeros.errors import ReleaseError
from careeros.release.models import (
    DeploymentVerificationEvidence,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_deployment_verification_digest,
    verify_manifest_integrity,
)
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.receipts import AuthenticatedReceiptEnvelope, HmacReceiptAuthority
from careeros.release.state_machine import (
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    transition_release_state,
)
from careeros.release.store import ReleaseStoreSnapshot, build_release_store_snapshot
from careeros.release.verification import DeploymentVerifierProtocol


def _has_audit_transition(
    lifecycle: ReleaseLifecycleRecord,
    from_state: ReleaseState,
    to_state: ReleaseState,
) -> bool:
    return any(
        entry.from_state == from_state and entry.to_state == to_state
        for entry in lifecycle.audit_history
    )


def publish_verified_release(
    persistence: AuthenticatedReleasePersistence,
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
    for_production: bool = True,
) -> tuple[ReleaseLifecycleRecord, ReleaseStoreSnapshot, bool]:
    """Authenticate and persist `VERIFYING -> PUBLISHED`, returning `(record, snapshot, replayed)`.

    Routes strictly through `AuthenticatedReleasePersistence` (no direct storage bypass).
    Production publishing remains disabled (`for_production=True` always fails closed).
    """
    if for_production:
        raise ReleaseError(
            "Production publishing is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    snap = persistence.load_snapshot()
    existing = snap.lifecycles.get(release_id)
    if existing is None:
        raise ReleaseError(
            "Release lifecycle not found in authoritative storage.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )

    # Authenticated idempotent replay when identical publication is already persisted.
    if existing.state == ReleaseState.PUBLISHED:
        persisted_ev = existing.deployment_record.deployment_verification_evidence
        persisted_rcpt_id = existing.deployment_record.verification_receipt_id
        if (
            snap.last_verified_release_id != release_id
            or persisted_ev is None
            or persisted_rcpt_id != verification_receipt_envelope.receipt_id
            or snap.manifests.get(release_id) != manifest
        ):
            raise ReleaseError(
                "PUBLISHED release does not match replay manifest or receipt.",
                code="PUBLICATION_REPLAY_CONFLICT",
            )
        recomputed_dig = compute_deployment_verification_digest(persisted_ev)
        ok_vr, vr_errs = receipt_authority.verify_envelope(
            verification_receipt_envelope,
            expected_purpose="deployment_verification",
            expected_issuer_id=expected_issuer_id,
            expected_release_id=release_id,
            expected_payload_digest=recomputed_dig,
            evaluation_time=evaluation_time,
            allow_synthetic=allow_synthetic,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        if not ok_vr:
            raise ReleaseError(
                f"Publication replay receipt authentication failed: {', '.join(vr_errs)}.",
                code="VERIFICATION_RECEIPT_INVALID",
            )
        return existing, snap, True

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
    next_snap = build_release_store_snapshot(
        revision=snap.revision + 1,
        updated_at=evaluation_time,
        pending_release_id=None,
        last_verified_release_id=release_id,
        recovery_required=snap.recovery_required,
        recovery_reason=snap.recovery_reason,
        manifests={**snap.manifests, release_id: manifest},
        lifecycles={**snap.lifecycles, release_id: published},
        approvals=dict(snap.approvals),
        receipts={
            **snap.receipts,
            verification_receipt_envelope.receipt_id: verification_receipt_envelope,
        },
    )
    committed = persistence.commit_authorized_snapshot(
        next_snap,
        expected_store_revision=snap.revision,
        evaluation_time=evaluation_time,
        for_production=False,
    )
    return published, committed, False

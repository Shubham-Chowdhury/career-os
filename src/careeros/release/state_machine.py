"""Formal 13-state release lifecycle state machine (`MOD-08`, `T-702` Part 1)."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, StrictInt, StrictStr

from careeros.errors import ReleaseError
from careeros.knowledge.entities import NonEmptyStr
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.release.models import (
    PERMITTED_TRANSITIONS,
    TERMINAL_STATES,
    CandidateApprovalBinding,
    DeploymentRecord,
    LiveVerificationEvidence,
    ReleaseState,
    compute_candidate_binding_digest,
)


class ReleaseAuditEntry(StrictBaseModel):
    """Immutable audit log entry appended on every accepted state transition."""

    sequence: StrictInt = Field(ge=1)
    event_id: NonEmptyStr = Field(max_length=128)
    from_state: ReleaseState
    to_state: ReleaseState
    occurred_at: UtcDatetime
    actor: NonEmptyStr = Field(max_length=128)
    reason: NonEmptyStr = Field(max_length=300)
    revision_after: StrictInt = Field(ge=1)


class ManualRecoveryContext(StrictBaseModel):
    """Explicit manual recovery authorization required for `RECOVERY_REQUIRED -> RESTORED`."""

    operator: NonEmptyStr = Field(max_length=128)
    incident_reference: NonEmptyStr = Field(max_length=128)
    live_verification_evidence: LiveVerificationEvidence


class ReleaseTransitionEvent(StrictBaseModel):
    """Typed, revision-checked release state transition event."""

    event_id: NonEmptyStr = Field(max_length=128)
    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    expected_revision: StrictInt = Field(ge=0)
    from_state: ReleaseState
    to_state: ReleaseState
    occurred_at: UtcDatetime
    actor: NonEmptyStr = Field(max_length=128)
    reason: NonEmptyStr = Field(max_length=300)
    superseded_by: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")] | None = None
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    target_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    live_verification_evidence: LiveVerificationEvidence | None = None


class ReleaseLifecycleRecord(StrictBaseModel):
    """Immutable snapshot of a release lifecycle record separating approval from deployment."""

    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    state: ReleaseState
    revision: StrictInt = Field(ge=0)
    candidate_binding: CandidateApprovalBinding
    binding_digest: NonEmptyStr
    deployment_record: DeploymentRecord = Field(default_factory=DeploymentRecord)
    superseded_by: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")] | None = None
    processed_event_ids: tuple[StrictStr, ...] = ()
    audit_history: tuple[ReleaseAuditEntry, ...] = ()
    created_at: UtcDatetime
    updated_at: UtcDatetime


def create_draft_release(
    *,
    candidate_binding: CandidateApprovalBinding,
    created_at: UtcDatetime,
) -> ReleaseLifecycleRecord:
    """Create a new `DRAFT` release record anchored to an immutable candidate binding."""
    return ReleaseLifecycleRecord(
        release_id=candidate_binding.release_id,
        state=ReleaseState.DRAFT,
        revision=0,
        candidate_binding=candidate_binding,
        binding_digest=compute_candidate_binding_digest(candidate_binding),
        created_at=created_at,
        updated_at=created_at,
    )


def transition_release_state(
    record: ReleaseLifecycleRecord,
    event: ReleaseTransitionEvent,
    *,
    manual_recovery: ManualRecoveryContext | None = None,
    auto_publish_authorized: bool = False,
) -> ReleaseLifecycleRecord:
    """Apply a validated, fail-closed transition returning a new immutable lifecycle record.

    No state transition by itself constitutes production publication authority.
    """
    if event.release_id != record.release_id:
        raise ReleaseError(
            "Transition event release_id does not match record.",
            code="RELEASE_ID_MISMATCH",
        )

    # Duplicate-event idempotency: already-applied event_id returns unchanged record.
    if event.event_id in record.processed_event_ids:
        return record

    if event.expected_revision != record.revision:
        raise ReleaseError(
            f"Stale or concurrent revision: expected {event.expected_revision}, "
            f"actual {record.revision}.",
            code="STALE_RELEASE_REVISION",
        )

    if event.from_state != record.state:
        raise ReleaseError(
            f"Event from_state '{event.from_state.value}' does not match "
            f"current state '{record.state.value}'.",
            code="RELEASE_FROM_STATE_MISMATCH",
        )

    if record.state in TERMINAL_STATES:
        raise ReleaseError(
            f"Cannot transition out of terminal state '{record.state.value}'.",
            code="RELEASE_TERMINAL_STATE",
        )

    allowed = PERMITTED_TRANSITIONS.get(record.state, frozenset())
    if event.to_state not in allowed:
        raise ReleaseError(
            f"Illegal transition '{record.state.value}' -> '{event.to_state.value}'.",
            code="ILLEGAL_RELEASE_TRANSITION",
        )

    if event.occurred_at < record.updated_at:
        raise ReleaseError(
            "Transition timestamp precedes current record updated_at.",
            code="RELEASE_TIMESTAMP_REGRESSION",
        )

    # OQ-07 default: VALIDATING -> APPROVED requires explicit auto-publish authorization.
    if (
        record.state == ReleaseState.VALIDATING
        and event.to_state == ReleaseState.APPROVED
        and not auto_publish_authorized
    ):
        raise ReleaseError(
            "Direct VALIDATING -> APPROVED transition requires explicit auto-publish policy.",
            code="MANUAL_APPROVAL_REQUIRED",
        )

    # Manual recovery must be modelled explicitly rather than silently skipping guards.
    if record.state == ReleaseState.RECOVERY_REQUIRED and event.to_state == ReleaseState.RESTORED:
        if manual_recovery is None:
            raise ReleaseError(
                "RECOVERY_REQUIRED -> RESTORED requires explicit ManualRecoveryContext.",
                code="MANUAL_RECOVERY_REQUIRED",
            )
        live_rec = manual_recovery.live_verification_evidence
        if live_rec.site_http_status != 200 or live_rec.cv_http_status != 200:
            raise ReleaseError(
                "Manual recovery live verification must confirm HTTP 200 for site and CV.",
                code="RECOVERY_VERIFICATION_FAILED",
            )

    if event.to_state == ReleaseState.SUPERSEDED and not event.superseded_by:
        raise ReleaseError(
            "SUPERSEDED transition requires superseded_by release ID.",
            code="SUPERSEDED_BY_REQUIRED",
        )

    if event.to_state == ReleaseState.DEPLOYING and not event.deployment_identifier:
        raise ReleaseError(
            "DEPLOYING transition requires deployment_identifier.",
            code="DEPLOYMENT_ID_REQUIRED",
        )

    if event.to_state == ReleaseState.PUBLISHED:
        live = event.live_verification_evidence
        if live is None:
            raise ReleaseError(
                "PUBLISHED transition requires live_verification_evidence.",
                code="LIVE_VERIFICATION_REQUIRED",
            )
        if live.site_http_status != 200 or live.cv_http_status != 200:
            raise ReleaseError(
                "PUBLISHED transition requires HTTP 200 for both live site and CV.",
                code="LIVE_VERIFICATION_HTTP_NOT_200",
            )
        if live.cv_live_sha256 != record.candidate_binding.cv_pdf_digest:
            raise ReleaseError(
                "Live CV digest does not match immutable candidate binding.",
                code="LIVE_CV_DIGEST_MISMATCH",
            )

    next_rev = record.revision + 1
    new_deployment = record.deployment_record.model_copy(
        update={
            "deployment_identifier": (
                event.deployment_identifier or record.deployment_record.deployment_identifier
            ),
            "target_commit_sha": (
                event.target_commit_sha or record.deployment_record.target_commit_sha
            ),
            "live_verification_evidence": (
                manual_recovery.live_verification_evidence
                if manual_recovery is not None
                else (
                    event.live_verification_evidence
                    or record.deployment_record.live_verification_evidence
                )
            ),
            "updated_at": event.occurred_at,
        }
    )
    entry = ReleaseAuditEntry(
        sequence=len(record.audit_history) + 1,
        event_id=event.event_id,
        from_state=record.state,
        to_state=event.to_state,
        occurred_at=event.occurred_at,
        actor=event.actor,
        reason=event.reason,
        revision_after=next_rev,
    )
    return record.model_copy(
        update={
            "state": event.to_state,
            "revision": next_rev,
            "deployment_record": new_deployment,
            "superseded_by": event.superseded_by or record.superseded_by,
            "processed_event_ids": (*record.processed_event_ids, event.event_id),
            "audit_history": (*record.audit_history, entry),
            "updated_at": event.occurred_at,
        }
    )

"""Formal 13-state release lifecycle state machine (`MOD-08`, `T-702` Part 2A)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.errors import ReleaseError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.release.models import (
    PERMITTED_TRANSITIONS,
    TERMINAL_STATES,
    CandidateApprovalBinding,
    DeploymentRecord,
    DeploymentVerificationEvidence,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    sha256_bytes,
    verify_manifest_integrity,
)
from careeros.release.receipts import (
    MAX_CLOCK_SKEW_SECONDS,
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
)
from careeros.release.verification import (
    DeploymentVerifierProtocol,
    RecoveryVerificationEvidence,
    RecoveryVerifierProtocol,
    compute_recovery_verification_digest,
    verify_deployment_evidence,
    verify_recovery_evidence,
)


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
    deployment_target: StrictStr | None = Field(default=None, max_length=128)
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    target_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    live_verification_evidence: LiveVerificationEvidence | None = None


def compute_event_payload_digest(event: ReleaseTransitionEvent) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a transition event payload."""
    payload = event.model_dump(mode="json", warnings="error")
    return sha256_bytes(canonical_release_json(payload))


class ReleaseAuditEntry(StrictBaseModel):
    """Immutable audit log entry appended on every accepted state transition."""

    sequence: StrictInt = Field(ge=1)
    event_id: NonEmptyStr = Field(max_length=128)
    event_digest: Sha256Digest
    from_state: ReleaseState
    to_state: ReleaseState
    occurred_at: UtcDatetime
    actor: NonEmptyStr = Field(max_length=128)
    reason: NonEmptyStr = Field(max_length=300)
    revision_after: StrictInt = Field(ge=1)
    event: ReleaseTransitionEvent | None = None


class AuthenticatedTransitionToken(StrictBaseModel):
    """Authorization token bound to an exact release binding and signed receipt envelope."""

    purpose: Literal["release_approval", "deployment_authorization"]
    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    binding_digest: Sha256Digest
    expected_payload_digest: Sha256Digest | None = None
    authority_mode: Literal["simulation", "production"] = "simulation"
    receipt_envelope: AuthenticatedReceiptEnvelope


class RecoveryPayloadContext(StrictBaseModel):
    """Canonical payload signed inside `recovery_verification` receipts (`REL-P03`)."""

    failing_release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    prior_release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    prior_binding_digest: Sha256Digest
    prior_manifest_digest: Sha256Digest
    recovery_evidence_digest: Sha256Digest
    event_digest: Sha256Digest
    expected_lifecycle_revision: StrictInt = Field(ge=0)
    incident_reference: NonEmptyStr = Field(max_length=128)
    deployment_target: NonEmptyStr = Field(max_length=128)
    deployment_identifier: NonEmptyStr = Field(max_length=128)
    target_commit_sha: NonEmptyStr = Field(max_length=128)
    forward_rollback_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    forward_rollback_tree_sha: StrictStr | None = Field(default=None, max_length=128)


def compute_recovery_payload_digest(context: RecoveryPayloadContext) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a RecoveryPayloadContext.

    Excludes forward rollback fields when None for legacy receipt compatibility.
    """
    exclude: set[str] = set()
    if context.forward_rollback_commit_sha is None:
        exclude.add("forward_rollback_commit_sha")
    if context.forward_rollback_tree_sha is None:
        exclude.add("forward_rollback_tree_sha")
    payload = context.model_dump(mode="json", warnings="error", exclude=exclude)
    return sha256_bytes(canonical_release_json(payload))


class PriorContentAuthorizationProtocol(Protocol):
    """Independent privacy/authorization check for restoring a prior working release."""

    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool: ...


class RecoveryVerificationContext(StrictBaseModel):
    """Verified prior-release context required for `ROLLING_BACK/RECOVERY_REQUIRED -> RESTORED`."""

    operator: NonEmptyStr = Field(max_length=128)
    incident_reference: NonEmptyStr = Field(max_length=128)
    prior_release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    prior_manifest: ReleaseManifestV2
    prior_binding: CandidateApprovalBinding | None = None
    prior_content_still_public_authorized: StrictBool
    live_verification_evidence: LiveVerificationEvidence
    evaluation_time: UtcDatetime
    max_verification_age_hours: StrictInt = Field(default=24, ge=1, le=168)
    deployment_target: StrictStr | None = Field(default=None, max_length=128)
    target_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    restored_content_digest: Sha256Digest | None = None
    restored_artifact_digests: dict[StrictStr, Sha256Digest] | None = None
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    verifier_id: StrictStr | None = Field(default=None, max_length=128)
    recovery_verification_evidence: RecoveryVerificationEvidence | None = None
    recovery_receipt_envelope: AuthenticatedReceiptEnvelope | None = None


class ReleaseLifecycleRecord(StrictBaseModel):
    """Immutable snapshot of a release lifecycle record separating approval from deployment."""

    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    state: ReleaseState
    revision: StrictInt = Field(ge=0)
    candidate_binding: CandidateApprovalBinding
    binding_digest: Sha256Digest
    deployment_record: DeploymentRecord = Field(default_factory=DeploymentRecord)
    superseded_by: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")] | None = None
    processed_event_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    audit_history: tuple[ReleaseAuditEntry, ...] = ()
    created_at: UtcDatetime
    updated_at: UtcDatetime


def create_draft_release(
    *,
    candidate_binding: CandidateApprovalBinding,
    created_at: datetime,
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


def _revalidate_record(record: ReleaseLifecycleRecord) -> ReleaseLifecycleRecord:
    try:
        validated = ReleaseLifecycleRecord.model_validate(
            record.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError) as exc:
        raise ReleaseError(
            "Release lifecycle record failed schema revalidation.",
            code="RELEASE_RECORD_INVALID",
        ) from exc

    if validated.release_id != validated.candidate_binding.release_id:
        raise ReleaseError(
            "Lifecycle release_id does not match candidate binding.",
            code="RELEASE_ID_MISMATCH",
        )
    recomputed = compute_candidate_binding_digest(validated.candidate_binding)
    if validated.binding_digest != recomputed:
        raise ReleaseError(
            "Persisted candidate binding_digest does not match canonical binding.",
            code="CANDIDATE_BINDING_TAMPERED",
        )
    return validated


def _validate_recovery_context(
    ctx: RecoveryVerificationContext | None,
    *,
    failing_record: ReleaseLifecycleRecord,
    event_digest: Sha256Digest,
    recovery_verifier: RecoveryVerifierProtocol | None,
    prior_content_auth: PriorContentAuthorizationProtocol | None,
    receipt_authority: HmacReceiptAuthority | None,
    expected_issuer_id: str | None,
    trusted_evaluation_time: datetime | None,
    allow_synthetic: bool,
    max_clock_skew_seconds: int,
) -> LiveVerificationEvidence:
    if ctx is None:
        raise ReleaseError(
            "Transition to RESTORED requires explicit RecoveryVerificationContext.",
            code="RECOVERY_CONTEXT_REQUIRED",
        )
    if not ctx.prior_content_still_public_authorized:
        raise ReleaseError(
            "Cannot restore prior release content that is revoked or no longer public-approved.",
            code="PRIOR_CONTENT_REVOKED",
        )
    ok_manifest, _ = verify_manifest_integrity(ctx.prior_manifest)
    if not ok_manifest:
        raise ReleaseError(
            "Prior working release manifest failed integrity verification.",
            code="PRIOR_MANIFEST_INVALID",
        )
    if ctx.prior_manifest.release_id != ctx.prior_release_id:
        raise ReleaseError(
            "Prior release ID does not match prior manifest release_id.",
            code="PRIOR_RELEASE_ID_MISMATCH",
        )
    if ctx.prior_manifest.cv_pdf_digest is None or ctx.prior_manifest.manifest_digest is None:
        raise ReleaseError(
            "Prior working release manifest lacks cv_pdf_digest or manifest_digest.",
            code="PRIOR_CV_DIGEST_MISSING",
        )
    live = ctx.live_verification_evidence
    if live.site_http_status != 200 or live.cv_http_status != 200:
        raise ReleaseError(
            "Recovery live verification must confirm HTTP 200 for site and CV.",
            code="RECOVERY_VERIFICATION_FAILED",
        )
    if live.cv_live_sha256 != ctx.prior_manifest.cv_pdf_digest:
        raise ReleaseError(
            "Live restored CV digest does not match prior working release manifest.",
            code="PRIOR_CV_DIGEST_MISMATCH",
        )
    if (
        trusted_evaluation_time is None
        or trusted_evaluation_time.tzinfo is None
        or trusted_evaluation_time.utcoffset() is None
    ):
        raise ReleaseError(
            "Recovery requires timezone-aware trusted_evaluation_time.",
            code="TRUSTED_EVALUATION_TIME_REQUIRED",
        )
    elapsed = (trusted_evaluation_time - live.verified_at).total_seconds()
    if elapsed < 0 or elapsed > ctx.max_verification_age_hours * 3600:
        raise ReleaseError(
            "Recovery live verification evidence is stale or future-dated.",
            code="RECOVERY_VERIFICATION_STALE",
        )
    if (
        ctx.restored_content_digest is not None
        and ctx.restored_content_digest != ctx.prior_manifest.approved_content_digest
    ):
        raise ReleaseError(
            "Restored portfolio content digest does not match prior working release.",
            code="PRIOR_CONTENT_DIGEST_MISMATCH",
        )
    if ctx.restored_artifact_digests is not None and dict(
        sorted(ctx.restored_artifact_digests.items())
    ) != dict(sorted(ctx.prior_manifest.public_asset_digests.items())):
        raise ReleaseError(
            "Restored artifact inventory does not match prior working release.",
            code="PRIOR_ARTIFACT_INVENTORY_MISMATCH",
        )

    # REL-P03: Mandatory independent authorization & authenticated recovery evidence.
    if ctx.prior_binding is None:
        raise ReleaseError(
            "Recovery requires prior candidate approval binding.",
            code="PRIOR_BINDING_REQUIRED",
        )
    if prior_content_auth is None:
        raise ReleaseError(
            "Independent prior content authorization verifier is required.",
            code="PRIOR_CONTENT_AUTH_VERIFIER_REQUIRED",
        )
    try:
        still_auth = prior_content_auth.is_prior_content_authorized(
            prior_release_id=ctx.prior_release_id,
            prior_binding=ctx.prior_binding,
        )
    except Exception as exc:
        raise ReleaseError(
            "Prior content authorization check failed.",
            code="PRIOR_CONTENT_AUTH_ERROR",
        ) from exc
    if not still_auth:
        raise ReleaseError(
            "Prior release content is revoked or no longer public-approved.",
            code="PRIOR_CONTENT_REVOKED",
        )

    rec_ev = ctx.recovery_verification_evidence
    eval_clock = trusted_evaluation_time
    ok_rec, rec_errs = verify_recovery_evidence(
        rec_ev,
        expected_failing_release_id=failing_record.release_id,
        expected_prior_binding=ctx.prior_binding,
        expected_prior_manifest_digest=ctx.prior_manifest.manifest_digest,
        expected_deployment_target=ctx.deployment_target,
        expected_deployment_identifier=ctx.deployment_identifier,
        expected_target_commit_sha=ctx.target_commit_sha,
        verifier=recovery_verifier,
        evaluation_time=eval_clock,
        allow_synthetic=allow_synthetic,
        max_verification_age_hours=ctx.max_verification_age_hours,
        max_clock_skew_seconds=max_clock_skew_seconds,
    )
    if not ok_rec or rec_ev is None:
        raise ReleaseError(
            f"Recovery verification evidence rejected: {', '.join(rec_errs)}.",
            code="RECOVERY_EVIDENCE_INVALID",
        )
    if (
        rec_ev.site_http_status != live.site_http_status
        or rec_ev.cv_http_status != live.cv_http_status
        or rec_ev.observed_cv_sha256 != live.cv_live_sha256
        or rec_ev.verified_at != live.verified_at
    ):
        raise ReleaseError(
            "Recovery live verification projection contradicts full recovery evidence.",
            code="RECOVERY_EVIDENCE_CONTRADICTION",
        )
    if receipt_authority is None or not expected_issuer_id:
        raise ReleaseError(
            "Trusted receipt_authority and expected_issuer_id are required for recovery.",
            code="RECOVERY_RECEIPT_VERIFIER_REQUIRED",
        )
    if ctx.recovery_receipt_envelope is None:
        raise ReleaseError(
            "Recovery requires authenticated recovery_verification receipt envelope.",
            code="RECOVERY_RECEIPT_REQUIRED",
        )
    fail_dep = failing_record.deployment_record
    fwd_rb_sha: str | None = None
    fwd_rb_tree: str | None = None
    if fail_dep.rollback_commit_sha is not None:
        fwd_rb_sha = fail_dep.rollback_commit_sha
        fwd_rb_tree = fail_dep.rollback_tree_sha
        if (
            rec_ev.forward_rollback_commit_sha != fwd_rb_sha
            or rec_ev.forward_rollback_tree_sha != fwd_rb_tree
        ):
            raise ReleaseError(
                "Recovery evidence must match persisted forward rollback commit and tree.",
                code="RECOVERY_EVIDENCE_INVALID",
            )
    expected_payload = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id=failing_record.release_id,
            prior_release_id=ctx.prior_release_id,
            prior_binding_digest=compute_candidate_binding_digest(ctx.prior_binding),
            prior_manifest_digest=ctx.prior_manifest.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=event_digest,
            expected_lifecycle_revision=failing_record.revision,
            incident_reference=ctx.incident_reference,
            deployment_target=rec_ev.deployment_target,
            deployment_identifier=rec_ev.deployment_identifier,
            target_commit_sha=rec_ev.target_commit_sha,
            forward_rollback_commit_sha=fwd_rb_sha,
            forward_rollback_tree_sha=fwd_rb_tree,
        )
    )
    ok_env, env_errs = receipt_authority.verify_envelope(
        ctx.recovery_receipt_envelope,
        expected_purpose="recovery_verification",
        expected_issuer_id=expected_issuer_id,
        expected_release_id=failing_record.release_id,
        expected_payload_digest=expected_payload,
        evaluation_time=eval_clock,
        allow_synthetic=allow_synthetic,
        max_clock_skew_seconds=max_clock_skew_seconds,
    )
    if not ok_env:
        raise ReleaseError(
            f"Recovery receipt verification failed: {', '.join(env_errs)}.",
            code="RECOVERY_RECEIPT_INVALID",
        )
    return live


def transition_release_state(
    record: ReleaseLifecycleRecord,
    event: ReleaseTransitionEvent,
    *,
    approval_authorization: AuthenticatedTransitionToken | None = None,
    deployment_authorization: AuthenticatedTransitionToken | None = None,
    receipt_authority: HmacReceiptAuthority | None = None,
    expected_issuer_id: str | None = None,
    expected_payload_digest: Sha256Digest | None = None,
    trusted_evaluation_time: datetime | None = None,
    max_clock_skew_seconds: int = 60,
    recovery_context: RecoveryVerificationContext | None = None,
    recovery_verifier: RecoveryVerifierProtocol | None = None,
    prior_content_auth: PriorContentAuthorizationProtocol | None = None,
    deployment_verification_evidence: DeploymentVerificationEvidence | None = None,
    deployment_verifier: DeploymentVerifierProtocol | None = None,
    verification_receipt_envelope: AuthenticatedReceiptEnvelope | None = None,
    expected_deployment_target: str | None = None,
    allow_synthetic_deployment_evidence: bool = False,
) -> ReleaseLifecycleRecord:
    """Apply a validated, fail-closed transition returning a new immutable lifecycle record.

    Production publication remains disabled; simulation tokens never grant production authority.
    """
    validated = _revalidate_record(record)
    if event.release_id != validated.release_id:
        raise ReleaseError(
            "Transition event release_id does not match record.",
            code="RELEASE_ID_MISMATCH",
        )

    event_digest = compute_event_payload_digest(event)
    existing_digest = validated.processed_event_digests.get(event.event_id)
    if existing_digest is not None:
        if existing_digest == event_digest:
            return validated
        raise ReleaseError(
            "Event ID reused with conflicting payload.",
            code="CONFLICTING_EVENT_REPLAY",
        )

    if event.expected_revision != validated.revision:
        raise ReleaseError(
            f"Stale or concurrent revision: expected {event.expected_revision}, "
            f"actual {validated.revision}.",
            code="STALE_RELEASE_REVISION",
        )

    if event.from_state != validated.state:
        raise ReleaseError(
            f"Event from_state '{event.from_state.value}' does not match "
            f"current state '{validated.state.value}'.",
            code="RELEASE_FROM_STATE_MISMATCH",
        )

    if validated.state in TERMINAL_STATES:
        raise ReleaseError(
            f"Cannot transition out of terminal state '{validated.state.value}'.",
            code="RELEASE_TERMINAL_STATE",
        )

    allowed = PERMITTED_TRANSITIONS.get(validated.state, frozenset())
    if event.to_state not in allowed:
        raise ReleaseError(
            f"Illegal transition '{validated.state.value}' -> '{event.to_state.value}'.",
            code="ILLEGAL_RELEASE_TRANSITION",
        )

    if event.occurred_at < validated.updated_at:
        raise ReleaseError(
            "Transition timestamp precedes current record updated_at.",
            code="RELEASE_TIMESTAMP_REGRESSION",
        )

    # OQ-07 unresolved: direct VALIDATING -> APPROVED is unconditionally blocked.
    if validated.state == ReleaseState.VALIDATING and event.to_state == ReleaseState.APPROVED:
        raise ReleaseError(
            "Direct VALIDATING -> APPROVED transition blocked while OQ-07 is unresolved.",
            code="MANUAL_APPROVAL_REQUIRED",
        )

    # FIX-001 / FIX-003: Mandatory trusted evaluation clock & expected operation digest
    # for protected approval and deployment transitions (zero caller-controlled fallbacks).
    is_protected_auth_transition = (
        validated.state == ReleaseState.AWAITING_APPROVAL
        and event.to_state == ReleaseState.APPROVED
    ) or (validated.state == ReleaseState.APPROVED and event.to_state == ReleaseState.DEPLOYING)
    if is_protected_auth_transition:
        if trusted_evaluation_time is None:
            raise ReleaseError(
                "Protected transition requires trusted_evaluation_time.",
                code="TRUSTED_EVALUATION_TIME_REQUIRED",
            )
        if trusted_evaluation_time.tzinfo is None or trusted_evaluation_time.utcoffset() is None:
            raise ReleaseError(
                "trusted_evaluation_time must be timezone-aware UTC.",
                code="TRUSTED_EVALUATION_TIME_REQUIRED",
            )
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
            raise ReleaseError(
                "max_clock_skew_seconds must be within permitted bounds.",
                code="INVALID_CLOCK_SKEW",
            )
        if (event.occurred_at - trusted_evaluation_time).total_seconds() > max_clock_skew_seconds:
            raise ReleaseError(
                "Transition event timestamp exceeds permitted future clock skew.",
                code="RELEASE_EVENT_IN_FUTURE",
            )
        if expected_payload_digest is None:
            raise ReleaseError(
                "Protected transition requires independent expected_payload_digest.",
                code="EXPECTED_PAYLOAD_DIGEST_REQUIRED",
            )

    # FIX-001: AWAITING_APPROVAL -> APPROVED requires authenticated approval token + HMAC verify.
    if (
        validated.state == ReleaseState.AWAITING_APPROVAL
        and event.to_state == ReleaseState.APPROVED
    ):
        assert trusted_evaluation_time is not None
        assert expected_payload_digest is not None
        if approval_authorization is None:
            raise ReleaseError(
                "AWAITING_APPROVAL -> APPROVED requires authenticated approval authorization.",
                code="APPROVAL_AUTHORIZATION_REQUIRED",
            )
        if approval_authorization.authority_mode == "production":
            raise ReleaseError(
                "Production approval authorization is disabled in T-702 Part 2A.",
                code="PRODUCTION_PUBLISHING_DISABLED",
            )
        if (
            approval_authorization.purpose != "release_approval"
            or approval_authorization.release_id != validated.release_id
            or approval_authorization.binding_digest != validated.binding_digest
            or approval_authorization.expected_payload_digest != expected_payload_digest
        ):
            raise ReleaseError(
                "Approval authorization does not match release binding or operation context.",
                code="APPROVAL_AUTHORIZATION_MISMATCH",
            )
        if receipt_authority is None or not expected_issuer_id:
            raise ReleaseError(
                "Trusted receipt_authority and expected_issuer_id are required for approval.",
                code="APPROVAL_RECEIPT_VERIFIER_REQUIRED",
            )
        ok_env, env_errs = receipt_authority.verify_envelope(
            approval_authorization.receipt_envelope,
            expected_purpose="release_approval",
            expected_issuer_id=expected_issuer_id,
            expected_release_id=validated.release_id,
            expected_payload_digest=expected_payload_digest,
            evaluation_time=trusted_evaluation_time,
            allow_synthetic=True,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        if not ok_env:
            raise ReleaseError(
                f"Approval receipt verification failed: {', '.join(env_errs)}.",
                code="APPROVAL_RECEIPT_INVALID",
            )

    # FIX-002: APPROVED -> DEPLOYING requires authenticated deployment token + HMAC verify.
    if validated.state == ReleaseState.APPROVED and event.to_state == ReleaseState.DEPLOYING:
        assert trusted_evaluation_time is not None
        assert expected_payload_digest is not None
        if deployment_authorization is None:
            raise ReleaseError(
                "APPROVED -> DEPLOYING requires authenticated deployment authorization.",
                code="DEPLOYMENT_AUTHORIZATION_REQUIRED",
            )
        if deployment_authorization.authority_mode == "production":
            raise ReleaseError(
                "Production deployment authorization is disabled in T-702 Part 2A.",
                code="PRODUCTION_PUBLISHING_DISABLED",
            )
        if (
            deployment_authorization.purpose != "deployment_authorization"
            or deployment_authorization.release_id != validated.release_id
            or deployment_authorization.binding_digest != validated.binding_digest
            or deployment_authorization.expected_payload_digest != expected_payload_digest
        ):
            raise ReleaseError(
                "Deployment authorization does not match release binding or operation context.",
                code="DEPLOYMENT_AUTHORIZATION_MISMATCH",
            )
        if receipt_authority is None or not expected_issuer_id:
            raise ReleaseError(
                "Trusted receipt_authority and expected_issuer_id are required for deployment.",
                code="DEPLOYMENT_RECEIPT_VERIFIER_REQUIRED",
            )
        ok_env, env_errs = receipt_authority.verify_envelope(
            deployment_authorization.receipt_envelope,
            expected_purpose="deployment_authorization",
            expected_issuer_id=expected_issuer_id,
            expected_release_id=validated.release_id,
            expected_payload_digest=expected_payload_digest,
            evaluation_time=trusted_evaluation_time,
            allow_synthetic=True,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        if not ok_env:
            raise ReleaseError(
                f"Deployment receipt verification failed: {', '.join(env_errs)}.",
                code="DEPLOYMENT_RECEIPT_INVALID",
            )

    # REL-P01: Protect established deployment metadata from silent overwrite on later transitions.
    existing_dep = validated.deployment_record
    if (
        existing_dep.deployment_target is not None
        and event.deployment_target is not None
        and event.deployment_target != existing_dep.deployment_target
    ):
        raise ReleaseError(
            "Cannot overwrite established deployment_target.",
            code="DEPLOYMENT_METADATA_IMMUTABLE",
        )
    if (
        existing_dep.deployment_identifier is not None
        and event.deployment_identifier is not None
        and event.deployment_identifier != existing_dep.deployment_identifier
    ):
        raise ReleaseError(
            "Cannot overwrite established deployment_identifier.",
            code="DEPLOYMENT_METADATA_IMMUTABLE",
        )
    if (
        existing_dep.target_commit_sha is not None
        and event.target_commit_sha is not None
        and event.target_commit_sha != existing_dep.target_commit_sha
    ):
        raise ReleaseError(
            "Cannot overwrite established target_commit_sha.",
            code="DEPLOYMENT_METADATA_IMMUTABLE",
        )

    # REL-P03: Both ROLLING_BACK -> RESTORED and RECOVERY_REQUIRED -> RESTORED require
    # independently authenticated recovery evidence and receipt.
    verified_recovery_live: LiveVerificationEvidence | None = None
    if event.to_state == ReleaseState.RESTORED:
        verified_recovery_live = _validate_recovery_context(
            recovery_context,
            failing_record=validated,
            event_digest=event_digest,
            recovery_verifier=recovery_verifier,
            prior_content_auth=prior_content_auth,
            receipt_authority=receipt_authority,
            expected_issuer_id=expected_issuer_id,
            trusted_evaluation_time=trusted_evaluation_time,
            allow_synthetic=allow_synthetic_deployment_evidence,
            max_clock_skew_seconds=max_clock_skew_seconds,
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

    persisted_dep_ev: DeploymentVerificationEvidence | None = None
    persisted_dep_ev_digest: Sha256Digest | None = None
    persisted_receipt_id: str | None = None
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
        if live.cv_live_sha256 != validated.candidate_binding.cv_pdf_digest:
            raise ReleaseError(
                "Live CV digest does not match immutable candidate binding.",
                code="LIVE_CV_DIGEST_MISMATCH",
            )
        if deployment_verification_evidence is None:
            raise ReleaseError(
                "PUBLISHED transition requires authoritative deployment verification evidence.",
                code="DEPLOYMENT_VERIFICATION_REQUIRED",
            )
        eff_target = expected_deployment_target or existing_dep.deployment_target
        ok_dep, dep_errs = verify_deployment_evidence(
            deployment_verification_evidence,
            expected_binding=validated.candidate_binding,
            expected_deployment_identifier=existing_dep.deployment_identifier,
            expected_target_commit_sha=existing_dep.target_commit_sha,
            expected_deployment_target=eff_target,
            verifier=deployment_verifier,
            evaluation_time=trusted_evaluation_time,
            allow_synthetic=allow_synthetic_deployment_evidence,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        if not ok_dep:
            raise ReleaseError(
                f"Deployment verification evidence rejected: {', '.join(dep_errs)}.",
                code="DEPLOYMENT_VERIFICATION_INVALID",
            )
        if (
            deployment_verification_evidence.site_http_status != live.site_http_status
            or deployment_verification_evidence.cv_http_status != live.cv_http_status
            or deployment_verification_evidence.observed_cv_sha256 != live.cv_live_sha256
            or deployment_verification_evidence.verified_at != live.verified_at
        ):
            raise ReleaseError(
                "Basic live verification projection contradicts full deployment evidence.",
                code="LIVE_VERIFICATION_CONTRADICTION",
            )
        if receipt_authority is None or not expected_issuer_id:
            raise ReleaseError(
                "Trusted receipt_authority and expected_issuer_id are required for publication.",
                code="VERIFICATION_RECEIPT_VERIFIER_REQUIRED",
            )
        if verification_receipt_envelope is None:
            raise ReleaseError(
                "PUBLISHED transition requires authenticated deployment_verification receipt.",
                code="VERIFICATION_RECEIPT_REQUIRED",
            )
        assert trusted_evaluation_time is not None
        dep_ev_digest = compute_deployment_verification_digest(deployment_verification_evidence)
        ok_vr, vr_errs = receipt_authority.verify_envelope(
            verification_receipt_envelope,
            expected_purpose="deployment_verification",
            expected_issuer_id=expected_issuer_id,
            expected_release_id=validated.release_id,
            expected_payload_digest=dep_ev_digest,
            evaluation_time=trusted_evaluation_time,
            allow_synthetic=allow_synthetic_deployment_evidence,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        if not ok_vr:
            raise ReleaseError(
                f"Deployment verification receipt invalid: {', '.join(vr_errs)}.",
                code="VERIFICATION_RECEIPT_INVALID",
            )
        persisted_dep_ev = deployment_verification_evidence
        persisted_dep_ev_digest = dep_ev_digest
        persisted_receipt_id = verification_receipt_envelope.receipt_id

    next_rev = validated.revision + 1
    new_deployment = existing_dep.model_copy(
        update={
            "deployment_target": (
                existing_dep.deployment_target
                or event.deployment_target
                or (persisted_dep_ev.deployment_target if persisted_dep_ev is not None else None)
            ),
            "deployment_identifier": (
                existing_dep.deployment_identifier or event.deployment_identifier
            ),
            "target_commit_sha": (existing_dep.target_commit_sha or event.target_commit_sha),
            "live_verification_evidence": (
                verified_recovery_live
                or event.live_verification_evidence
                or existing_dep.live_verification_evidence
            ),
            "deployment_verification_evidence": (
                persisted_dep_ev or existing_dep.deployment_verification_evidence
            ),
            "verification_evidence_digest": (
                persisted_dep_ev_digest or existing_dep.verification_evidence_digest
            ),
            "verifier_id": (
                persisted_dep_ev.verifier_id
                if persisted_dep_ev is not None
                else existing_dep.verifier_id
            ),
            "verification_evidence_classification": (
                persisted_dep_ev.evidence_classification
                if persisted_dep_ev is not None
                else existing_dep.verification_evidence_classification
            ),
            "verification_receipt_id": (
                persisted_receipt_id or existing_dep.verification_receipt_id
            ),
            "verified_at": (
                persisted_dep_ev.verified_at
                if persisted_dep_ev is not None
                else existing_dep.verified_at
            ),
            "updated_at": event.occurred_at,
        }
    )
    entry = ReleaseAuditEntry(
        sequence=len(validated.audit_history) + 1,
        event_id=event.event_id,
        event_digest=event_digest,
        from_state=validated.state,
        to_state=event.to_state,
        occurred_at=event.occurred_at,
        actor=event.actor,
        reason=event.reason,
        revision_after=next_rev,
        event=event,
    )
    new_digests = dict(validated.processed_event_digests)
    new_digests[event.event_id] = event_digest
    return validated.model_copy(
        update={
            "state": event.to_state,
            "revision": next_rev,
            "deployment_record": new_deployment,
            "superseded_by": event.superseded_by or validated.superseded_by,
            "processed_event_digests": new_digests,
            "audit_history": (*validated.audit_history, entry),
            "updated_at": event.occurred_at,
        }
    )

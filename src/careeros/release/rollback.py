"""Authenticated forward-only rollback execution & durable recovery (`T-702` Part 2B).

Always restores from the authoritative `last_verified_release_id` using a new forward commit
(never branch reset or force push). Distinguishes `original_prior_commit_sha` from the new
forward `rollback_commit_sha`. Production publishing and live writes remain disabled.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.release.deployment import DeploymentTargetConfig
from careeros.release.models import (
    LiveVerificationEvidence,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    sha256_bytes,
    verify_artifact_inventory,
    verify_manifest_integrity,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import (
    PreparedNativeCommit,
    ProviderNativeAmbiguousError,
    ProviderNativeTransientError,
    ProviderNativeTransportProtocol,
    is_valid_git_oid,
    verify_native_readback,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope, HmacReceiptAuthority
from careeros.release.state_machine import (
    PriorContentAuthorizationProtocol,
    RecoveryVerificationContext,
    ReleaseLifecycleRecord,
    ReleaseTransitionEvent,
    transition_release_state,
)
from careeros.release.store import ReleaseStoreSnapshot, build_release_store_snapshot
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    RecoveryVerifierProtocol,
)

_RELEASE_ID_PATTERN = r"^rel_[a-zA-Z0-9_-]{3,64}$"


class RollbackAuthorizationBinding(StrictBaseModel):
    """Cryptographic binding authorizing a specific forward-only rollback commit."""

    failing_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    prior_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    prior_binding_digest: Sha256Digest
    prior_manifest_digest: Sha256Digest
    original_prior_commit_sha: NonEmptyStr = Field(max_length=128)
    incident_reference: NonEmptyStr = Field(max_length=128)
    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    qualified_ref: NonEmptyStr = Field(max_length=200)
    expected_base_head_sha: NonEmptyStr = Field(max_length=128)
    prepared_rollback_commit_sha: NonEmptyStr = Field(max_length=128)
    prepared_rollback_tree_sha: NonEmptyStr = Field(max_length=128)
    restored_artifact_digests: dict[StrictStr, Sha256Digest]
    deleted_managed_paths: tuple[StrictStr, ...] = ()
    failing_lifecycle_revision: StrictInt = Field(ge=0)
    store_revision: StrictInt = Field(ge=0)


def compute_rollback_authorization_digest(
    binding: RollbackAuthorizationBinding,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest of RollbackAuthorizationBinding."""
    payload = binding.model_dump(mode="json", warnings="error")
    return sha256_bytes(canonical_release_json(payload))


class RollbackExecutionResult(StrictBaseModel):
    """Outcome of forward-only rollback execution or recovery finalization."""

    failing_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    prior_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    original_prior_commit_sha: NonEmptyStr = Field(max_length=128)
    rollback_commit_sha: NonEmptyStr = Field(max_length=128)
    rollback_tree_sha: NonEmptyStr = Field(max_length=128)
    persisted_state: ReleaseState
    status: Literal["applied", "reconciled", "replayed", "recovery_required"]
    attempts_used: StrictInt = Field(ge=0)
    hosting_atomicity_verified: StrictBool = False


def execute_forward_rollback(
    *,
    persistence: AuthenticatedReleasePersistence,
    transport: ProviderNativeTransportProtocol,
    target_config: DeploymentTargetConfig,
    failing_release_id: str,
    incident_reference: str,
    rollback_event_id: str,
    actor: str,
    prior_artifact_bytes: dict[str, bytes] | None,
    prior_content_auth: PriorContentAuthorizationProtocol,
    prepared_rollback: PreparedNativeCommit,
    rollback_authorization_envelope: AuthenticatedReceiptEnvelope,
    receipt_authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    evaluation_time: datetime,
    allow_synthetic: bool = False,
    for_production: bool = True,
) -> RollbackExecutionResult:
    """Validate prior release, persist `ROLLING_BACK`, apply exact-CAS forward rollback commit."""
    if for_production or transport.transport_kind == "production":
        raise ReleaseError(
            "Production rollback execution is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )
    if not transport.supports_exact_ref_cas:
        raise ReleaseError(
            "Provider does not guarantee exact compare-and-swap ref updates.",
            code="CAS_UNSUPPORTED",
        )

    snap = persistence.load_snapshot()
    failing = snap.lifecycles.get(failing_release_id)
    if failing is None:
        raise ReleaseError(
            "Failing release lifecycle not found in authoritative storage.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )
    if failing.state not in {ReleaseState.DEPLOYING, ReleaseState.VERIFYING}:
        raise ReleaseError(
            f"Forward rollback requires DEPLOYING or VERIFYING state, got '{failing.state.value}'.",
            code="ILLEGAL_RELEASE_TRANSITION",
        )

    prior_id = snap.last_verified_release_id
    if not prior_id:
        raise ReleaseError(
            "No authoritative last_verified_release_id exists for rollback.",
            code="PRIOR_RELEASE_MISSING",
        )
    prior_lc = snap.lifecycles.get(prior_id)
    prior_man = snap.manifests.get(prior_id)
    if (
        prior_lc is None
        or prior_man is None
        or prior_man.manifest_digest is None
        or prior_lc.state != ReleaseState.PUBLISHED
    ):
        raise ReleaseError(
            "Authoritative prior release is missing or not PUBLISHED.",
            code="PRIOR_RELEASE_MISSING",
        )
    ok_man, man_errs = verify_manifest_integrity(prior_man)
    if not ok_man:
        raise ReleaseError(
            f"Prior release manifest failed integrity check: {', '.join(man_errs)}.",
            code="PRIOR_MANIFEST_INVALID",
        )
    prior_dep = prior_lc.deployment_record
    if not prior_dep.target_commit_sha or not prior_dep.deployment_identifier:
        raise ReleaseError(
            "Authoritative prior release lacks original commit metadata.",
            code="PRIOR_DEPLOYMENT_METADATA_MISSING",
        )
    original_prior_sha = prior_dep.target_commit_sha

    # Independently verify prior public content remains authorized for publication.
    try:
        still_auth = prior_content_auth.is_prior_content_authorized(
            prior_release_id=prior_id,
            prior_binding=prior_lc.candidate_binding,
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

    prior_expected = dict(sorted(prior_lc.candidate_binding.public_asset_digests.items()))
    ok_inv, inv_errs = verify_artifact_inventory(
        prior_expected,
        prior_artifact_bytes,
        require_bytes=True,
    )
    if not ok_inv or prior_artifact_bytes is None:
        raise ReleaseError(
            f"Prior release artifact inventory invalid: {', '.join(inv_errs)}.",
            code="PRIOR_ARTIFACT_INVENTORY_MISMATCH",
        )

    try:
        current_head = transport.read_head_commit(target_config.repository, target_config.branch)
    except ReleaseError as exc:
        raise ReleaseError(
            "Provider HEAD read failed before rollback; recovery context preserved.",
            code="RECONCILIATION_READ_FAILED",
        ) from exc

    if (
        prepared_rollback.repository != target_config.repository
        or prepared_rollback.branch != target_config.branch
        or prepared_rollback.qualified_ref != f"refs/heads/{target_config.branch}"
        or not is_valid_git_oid(prepared_rollback.prepared_commit_sha)
        or not is_valid_git_oid(prepared_rollback.prepared_tree_sha)
        or not is_valid_git_oid(prepared_rollback.base_commit_sha)
    ):
        raise ReleaseError(
            "Prepared rollback commit target or Git OID is invalid.",
            code="ROLLBACK_PREPARATION_INVALID",
        )
    if prepared_rollback.prepared_commit_sha == prepared_rollback.base_commit_sha:
        raise ReleaseError(
            "Prepared rollback must be a new forward commit distinct from base HEAD.",
            code="REF_UPDATE_NOOP_REJECTED",
        )
    if dict(sorted(prepared_rollback.artifact_digests.items())) != prior_expected:
        raise ReleaseError(
            "Prepared rollback artifact digests do not match authoritative prior release.",
            code="PRIOR_ARTIFACT_INVENTORY_MISMATCH",
        )

    failing_paths = set(failing.candidate_binding.public_asset_digests)
    deleted_managed = tuple(sorted(failing_paths - set(prior_expected)))
    rb_binding = RollbackAuthorizationBinding(
        failing_release_id=failing_release_id,
        prior_release_id=prior_id,
        prior_binding_digest=compute_candidate_binding_digest(prior_lc.candidate_binding),
        prior_manifest_digest=prior_man.manifest_digest,
        original_prior_commit_sha=original_prior_sha,
        incident_reference=incident_reference,
        repository=prepared_rollback.repository,
        branch=prepared_rollback.branch,
        qualified_ref=prepared_rollback.qualified_ref,
        expected_base_head_sha=prepared_rollback.base_commit_sha,
        prepared_rollback_commit_sha=prepared_rollback.prepared_commit_sha,
        prepared_rollback_tree_sha=prepared_rollback.prepared_tree_sha,
        restored_artifact_digests=prior_expected,
        deleted_managed_paths=deleted_managed,
        failing_lifecycle_revision=failing.revision,
        store_revision=snap.revision,
    )
    rb_digest = compute_rollback_authorization_digest(rb_binding)
    ok_rcpt, rcpt_errs = receipt_authority.verify_envelope(
        rollback_authorization_envelope,
        expected_purpose="recovery_verification",
        expected_issuer_id=expected_issuer_id,
        expected_release_id=failing_release_id,
        expected_payload_digest=rb_digest,
        evaluation_time=evaluation_time,
        allow_synthetic=allow_synthetic,
    )
    if not ok_rcpt:
        raise ReleaseError(
            f"Rollback authorization receipt rejected: {', '.join(rcpt_errs)}.",
            code="RECOVERY_RECEIPT_INVALID",
        )

    # Pre-mutation check: ensure rollback commit already exists with exact parent/tree/bytes.
    readback_pre = transport.read_commit_and_artifacts(
        repository=prepared_rollback.repository,
        branch=prepared_rollback.branch,
        commit_sha=prepared_rollback.prepared_commit_sha,
        artifact_paths=frozenset(prior_expected),
    )
    ok_pre, pre_errs = verify_native_readback(
        readback_pre,
        expected_repository=prepared_rollback.repository,
        expected_branch=prepared_rollback.branch,
        expected_parent_sha=prepared_rollback.base_commit_sha,
        expected_commit_sha=prepared_rollback.prepared_commit_sha,
        expected_tree_sha=prepared_rollback.prepared_tree_sha,
        expected_artifact_digests=prior_expected,
    )
    if not ok_pre:
        raise ReleaseError(
            f"Prepared rollback readback failed pre-mutation check: {', '.join(pre_errs)}.",
            code="DEPLOYMENT_READBACK_MISMATCH",
        )

    # Persist ROLLING_BACK and exact authorized rollback intent BEFORE branch ref mutation.
    rolling_back = transition_release_state(
        failing,
        ReleaseTransitionEvent(
            event_id=rollback_event_id,
            release_id=failing_release_id,
            expected_revision=failing.revision,
            from_state=failing.state,
            to_state=ReleaseState.ROLLING_BACK,
            occurred_at=evaluation_time,
            actor=actor,
            reason=f"Forward rollback to {prior_id} ({incident_reference})",
        ),
    )
    rolling_back = rolling_back.model_copy(
        update={
            "deployment_record": rolling_back.deployment_record.model_copy(
                update={
                    "rollback_repository": prepared_rollback.repository,
                    "rollback_branch": prepared_rollback.branch,
                    "rollback_base_commit_sha": prepared_rollback.base_commit_sha,
                    "rollback_commit_sha": prepared_rollback.prepared_commit_sha,
                    "rollback_tree_sha": prepared_rollback.prepared_tree_sha,
                    "rollback_prior_release_id": prior_id,
                    "rollback_incident_reference": incident_reference,
                    "rollback_authorization_receipt_id": rollback_authorization_envelope.receipt_id,
                    "rollback_deleted_managed_paths": deleted_managed,
                }
            )
        }
    )
    persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=evaluation_time,
            pending_release_id=snap.pending_release_id,
            last_verified_release_id=prior_id,
            recovery_required=True,
            recovery_reason=f"Forward rollback in progress ({incident_reference})",
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, failing_release_id: rolling_back},
            approvals=dict(snap.approvals),
            receipts={
                **snap.receipts,
                rollback_authorization_envelope.receipt_id: rollback_authorization_envelope,
            },
        ),
        expected_store_revision=snap.revision,
        evaluation_time=evaluation_time,
        for_production=False,
    )

    attempts = 0
    status: Literal["applied", "reconciled", "replayed", "recovery_required"] = "applied"
    if current_head == prepared_rollback.prepared_commit_sha:
        status = "reconciled"
    elif current_head == prepared_rollback.base_commit_sha:
        max_attempts = target_config.max_retries + 1
        landed: str | None = None
        while attempts < max_attempts:
            attempts += 1
            try:
                landed = transport.update_ref_exact_cas(
                    repository=prepared_rollback.repository,
                    branch=prepared_rollback.branch,
                    qualified_ref=prepared_rollback.qualified_ref,
                    before_oid=prepared_rollback.base_commit_sha,
                    after_oid=prepared_rollback.prepared_commit_sha,
                    force=False,
                )
                break
            except ProviderNativeTransientError:
                if attempts >= max_attempts:
                    raise ReleaseError(
                        "Rollback exact-CAS ref update exhausted transient retries.",
                        code="DEPLOYMENT_TRANSPORT_FAILED",
                    ) from None
                continue
            except ProviderNativeAmbiguousError:
                auth_head = transport.read_head_commit(
                    prepared_rollback.repository, prepared_rollback.branch
                )
                if auth_head == prepared_rollback.prepared_commit_sha:
                    landed = auth_head
                    status = "reconciled"
                    break
                raise ReleaseError(
                    "Ambiguous rollback timeout; forward commit did not land.",
                    code="DEPLOYMENT_AMBIGUOUS",
                ) from None
        if landed != prepared_rollback.prepared_commit_sha:
            raise ReleaseError(
                "Provider returned unexpected commit SHA during rollback.",
                code="DEPLOYMENT_COMMIT_MISMATCH",
            )
    else:
        raise ReleaseError(
            f"Target branch HEAD '{current_head}' diverged from expected base "
            f"'{prepared_rollback.base_commit_sha}'; rollback rejected.",
            code="RECONCILIATION_CONFLICT_HEAD_ADVANCED",
        )

    post_head = transport.read_head_commit(prepared_rollback.repository, prepared_rollback.branch)
    if post_head != prepared_rollback.prepared_commit_sha:
        raise ReleaseError(
            "Target branch HEAD does not match forward rollback commit after mutation.",
            code="DEPLOYMENT_COMMIT_MISMATCH",
        )

    return RollbackExecutionResult(
        failing_release_id=failing_release_id,
        prior_release_id=prior_id,
        original_prior_commit_sha=original_prior_sha,
        rollback_commit_sha=prepared_rollback.prepared_commit_sha,
        rollback_tree_sha=prepared_rollback.prepared_tree_sha,
        persisted_state=ReleaseState.ROLLING_BACK,
        status=status,
        attempts_used=attempts,
        hosting_atomicity_verified=False,
    )


def finalize_rollback_recovery(
    *,
    persistence: AuthenticatedReleasePersistence,
    failing_release_id: str,
    event_id: str,
    operator: str,
    incident_reference: str,
    reason: str,
    recovery_verification_evidence: RecoveryVerificationEvidence | None,
    recovery_verifier: RecoveryVerifierProtocol | None,
    recovery_receipt_envelope: AuthenticatedReceiptEnvelope | None,
    receipt_authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    evaluation_time: datetime,
    prior_content_auth: PriorContentAuthorizationProtocol,
    rollback_commit_sha: str,
    rollback_tree_sha: str,
    allow_synthetic: bool = False,
    for_production: bool = True,
) -> tuple[ReleaseLifecycleRecord, ReleaseStoreSnapshot]:
    """Transition `ROLLING_BACK -> RESTORED` on verified recovery, else `RECOVERY_REQUIRED`."""
    if for_production:
        raise ReleaseError(
            "Production recovery finalization is disabled in T-702 Part 2B.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    snap = persistence.load_snapshot()
    failing = snap.lifecycles.get(failing_release_id)
    if failing is None:
        raise ReleaseError(
            "Failing release lifecycle not found.",
            code="RELEASE_LIFECYCLE_NOT_FOUND",
        )
    prior_id = snap.last_verified_release_id
    if not prior_id:
        raise ReleaseError(
            "Authoritative last_verified_release_id missing.",
            code="PRIOR_RELEASE_MISSING",
        )
    prior_lc = snap.lifecycles[prior_id]
    prior_man = snap.manifests[prior_id]
    prior_dep = prior_lc.deployment_record
    assert prior_dep.deployment_target is not None
    assert prior_dep.deployment_identifier is not None
    assert prior_dep.target_commit_sha is not None

    # FIX-004: Derive expected forward rollback identity from authoritative persisted state.
    fail_dep = failing.deployment_record
    if (
        fail_dep.rollback_commit_sha is None
        or fail_dep.rollback_tree_sha is None
        or fail_dep.rollback_incident_reference is None
    ):
        raise ReleaseError(
            "Authoritative forward rollback intent metadata is missing.",
            code="ROLLBACK_INTENT_MISSING",
        )
    if (
        rollback_commit_sha != fail_dep.rollback_commit_sha
        or rollback_tree_sha != fail_dep.rollback_tree_sha
        or incident_reference != fail_dep.rollback_incident_reference
    ):
        raise ReleaseError(
            "Supplied rollback identity contradicts authoritative persisted intent.",
            code="ROLLBACK_INTENT_MISMATCH",
        )

    if (
        recovery_verification_evidence is not None
        and recovery_verification_evidence.site_http_status == 200
        and recovery_verification_evidence.cv_http_status == 200
        and recovery_verification_evidence.forward_rollback_commit_sha
        == fail_dep.rollback_commit_sha
        and recovery_verification_evidence.forward_rollback_tree_sha == fail_dep.rollback_tree_sha
        and recovery_receipt_envelope is not None
        and recovery_verifier is not None
    ):
        live = LiveVerificationEvidence(
            verified_at=recovery_verification_evidence.verified_at,
            site_http_status=recovery_verification_evidence.site_http_status,
            cv_http_status=recovery_verification_evidence.cv_http_status,
            cv_live_sha256=recovery_verification_evidence.observed_cv_sha256,
        )
        ctx = RecoveryVerificationContext(
            operator=operator,
            incident_reference=incident_reference,
            prior_release_id=prior_id,
            prior_manifest=prior_man,
            prior_binding=prior_lc.candidate_binding,
            prior_content_still_public_authorized=True,
            live_verification_evidence=live,
            evaluation_time=evaluation_time,
            deployment_target=prior_dep.deployment_target,
            target_commit_sha=prior_dep.target_commit_sha,
            deployment_identifier=prior_dep.deployment_identifier,
            restored_content_digest=recovery_verification_evidence.observed_content_digest,
            restored_artifact_digests=dict(
                recovery_verification_evidence.observed_artifact_digests
            ),
            evidence_classification=recovery_verification_evidence.evidence_classification,
            verifier_id=recovery_verification_evidence.verifier_id,
            recovery_verification_evidence=recovery_verification_evidence,
            recovery_receipt_envelope=recovery_receipt_envelope,
        )
        try:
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
                recovery_context=ctx,
                recovery_verifier=recovery_verifier,
                prior_content_auth=prior_content_auth,
                allow_synthetic_deployment_evidence=allow_synthetic,
            )
            auth_ctx = PersistenceAuthorizationContext(
                incident_reference=incident_reference,
                recovery_verification_evidence=recovery_verification_evidence,
            )
            committed = persistence.commit_authorized_snapshot(
                build_release_store_snapshot(
                    revision=snap.revision + 1,
                    updated_at=evaluation_time,
                    pending_release_id=(
                        None
                        if snap.pending_release_id == failing_release_id
                        else snap.pending_release_id
                    ),
                    last_verified_release_id=prior_id,
                    recovery_required=False,
                    recovery_reason=None,
                    manifests=dict(snap.manifests),
                    lifecycles={**snap.lifecycles, failing_release_id: restored},
                    approvals=dict(snap.approvals),
                    receipts={
                        **snap.receipts,
                        recovery_receipt_envelope.receipt_id: recovery_receipt_envelope,
                    },
                ),
                expected_store_revision=snap.revision,
                evaluation_time=evaluation_time,
                for_production=False,
                authorization_context=auth_ctx,
            )
            return restored, committed
        except (ReleaseError, StaleRevisionError, StorageError):
            pass

    if failing.state == ReleaseState.RECOVERY_REQUIRED:
        return failing, snap
    rec_req = transition_release_state(
        failing,
        ReleaseTransitionEvent(
            event_id=event_id,
            release_id=failing_release_id,
            expected_revision=failing.revision,
            from_state=failing.state,
            to_state=ReleaseState.RECOVERY_REQUIRED,
            occurred_at=evaluation_time,
            actor=operator,
            reason=reason,
        ),
    )
    committed_rr = persistence.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=snap.revision + 1,
            updated_at=evaluation_time,
            pending_release_id=snap.pending_release_id,
            last_verified_release_id=prior_id,
            recovery_required=True,
            recovery_reason=reason,
            manifests=dict(snap.manifests),
            lifecycles={**snap.lifecycles, failing_release_id: rec_req},
            approvals=dict(snap.approvals),
            receipts=dict(snap.receipts),
        ),
        expected_store_revision=snap.revision,
        evaluation_time=evaluation_time,
        for_production=False,
    )
    return rec_req, committed_rr

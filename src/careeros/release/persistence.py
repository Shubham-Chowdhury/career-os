"""Authoritative, receipt-authenticated release persistence boundary (`T-702` Part 2B)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Final, get_args

from pydantic import Field, StrictStr

from careeros.errors import ReleaseError, StaleRevisionError
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.release.approval import (
    AuthorizationPayloadContext,
    NativeDeploymentPreparationBinding,
    compute_approval_digest,
    compute_authorization_payload_digest,
    compute_native_preparation_binding_digest,
)
from careeros.release.models import (
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    sha256_bytes,
)
from careeros.release.provider import is_valid_git_oid
from careeros.release.receipts import (
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
    AuthenticatedReceiptEnvelope,
    HmacReceiptAuthority,
    ReceiptPurpose,
)
from careeros.release.state_machine import (
    RecoveryPayloadContext,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
)
from careeros.release.store import (
    ReleaseStorage,
    ReleaseStoreSnapshot,
    validate_release_store_snapshot,
    validate_snapshot_transition,
)
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    compute_recovery_verification_digest,
)


class PersistenceAuthorizationContext(StrictBaseModel):
    """Authoritative orchestration inputs used to reconstruct signed receipt payloads."""

    approval_id: StrictStr | None = Field(default=None, max_length=128)
    approval_receipt_id: StrictStr | None = Field(default=None, max_length=128)
    qa_report_digest: Sha256Digest | None = None
    qa_receipt_execution_id: StrictStr | None = Field(default=None, max_length=128)
    policy_version: NonEmptyStr = Field(default="1.0.0", max_length=64)
    deployment_target: StrictStr | None = Field(default=None, max_length=128)
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    incident_reference: StrictStr | None = Field(default=None, max_length=128)
    recovery_verification_evidence: RecoveryVerificationEvidence | None = None


def _find_new_receipt_for_purpose(
    current: ReleaseStoreSnapshot,
    proposed: ReleaseStoreSnapshot,
    *,
    release_id: str,
    purpose: ReceiptPurpose,
) -> AuthenticatedReceiptEnvelope | None:
    matches = [
        env
        for rcpt_id, env in proposed.receipts.items()
        if rcpt_id not in current.receipts
        and env.release_id == release_id
        and env.purpose == purpose
    ]
    if len(matches) != 1:
        return None
    return matches[0]


_VALID_RECEIPT_PURPOSES: Final[frozenset[ReceiptPurpose]] = frozenset(get_args(ReceiptPurpose))


def _check_optional_caller_digest(
    caller_digest: Sha256Digest | None,
    reconstructed: Sha256Digest,
) -> None:
    """Caller-supplied digests may only act as additional equality constraints."""
    if caller_digest is not None and caller_digest != reconstructed:
        raise ReleaseError(
            "Caller-supplied expected digest contradicts authoritative reconstructed context.",
            code="CALLER_DIGEST_MISMATCH",
        )


class AuthenticatedReleasePersistence:
    """Trusted write boundary reconstructing and authenticating receipt contexts before CAS.

    Generic `ReleaseStorage.commit_snapshot()` enforces structural integrity and append-only
    history only. This boundary reconstructs expected `AuthorizationPayloadContext` and
    `RecoveryPayloadContext` digests from authoritative records, canonical events, and
    trusted orchestration inputs, then verifies cryptographic HMAC signatures, key policies,
    issuer/purpose/release/payload bindings, expiry, and trusted evaluation time.

    Production publishing remains disabled (`for_production=True` always fails closed).
    """

    def __init__(
        self,
        storage: ReleaseStorage,
        *,
        receipt_authority: HmacReceiptAuthority,
        expected_issuer_id: str,
        expected_issuers_by_purpose: Mapping[ReceiptPurpose, str] | None = None,
        allow_synthetic: bool = False,
        max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> None:
        if not expected_issuer_id or not expected_issuer_id.strip():
            raise ValueError("expected_issuer_id must be non-empty.")
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("max_clock_skew_seconds out of permitted bounds.")
        issuer_policy: Mapping[ReceiptPurpose, str] | None = None
        if expected_issuers_by_purpose is not None:
            if not expected_issuers_by_purpose:
                raise ValueError("expected_issuers_by_purpose must not be empty when provided.")
            copied: dict[ReceiptPurpose, str] = {}
            for purpose, issuer in expected_issuers_by_purpose.items():
                if purpose not in _VALID_RECEIPT_PURPOSES:
                    raise ValueError(f"Unsupported receipt purpose in issuer policy: '{purpose}'.")
                if not isinstance(issuer, str) or not issuer.strip():
                    raise ValueError(f"Issuer ID for purpose '{purpose}' must be non-empty.")
                copied[purpose] = issuer
            issuer_policy = MappingProxyType(copied)
        self._storage = storage
        self._receipt_authority = receipt_authority
        self._expected_issuer_id = expected_issuer_id
        self._expected_issuers_by_purpose = issuer_policy
        self._allow_synthetic = allow_synthetic
        self._max_clock_skew_seconds = max_clock_skew_seconds

    def _expected_issuer_for(self, purpose: ReceiptPurpose) -> str:
        if self._expected_issuers_by_purpose is None:
            return self._expected_issuer_id
        issuer = self._expected_issuers_by_purpose.get(purpose)
        if issuer is None:
            raise ReleaseError(
                f"No authorized issuer configured for receipt purpose '{purpose}'.",
                code="ISSUER_POLICY_MISSING_FOR_PURPOSE",
            )
        return issuer

    def __repr__(self) -> str:
        return "AuthenticatedReleasePersistence(<redacted>)"

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        """Load and structurally validate the authoritative ReleaseStoreSnapshot."""
        return self._storage.load_snapshot()

    def _verify_envelope_or_raise(
        self,
        envelope: AuthenticatedReceiptEnvelope | None,
        *,
        expected_purpose: ReceiptPurpose,
        expected_release_id: str,
        expected_payload_digest: Sha256Digest,
        evaluation_time: datetime,
        error_code: str,
    ) -> None:
        ok, errs = self._receipt_authority.verify_envelope(
            envelope,
            expected_purpose=expected_purpose,
            expected_issuer_id=self._expected_issuer_for(expected_purpose),
            expected_release_id=expected_release_id,
            expected_payload_digest=expected_payload_digest,
            evaluation_time=evaluation_time,
            allow_synthetic=self._allow_synthetic,
            max_clock_skew_seconds=self._max_clock_skew_seconds,
        )
        if not ok:
            raise ReleaseError(
                f"Authenticated persistence rejected {expected_purpose} receipt: "
                f"{', '.join(errs)}.",
                code=error_code,
            )

    def commit_authorized_snapshot(
        self,
        proposed: ReleaseStoreSnapshot,
        *,
        expected_store_revision: int,
        evaluation_time: datetime | None,
        for_production: bool = True,
        authorization_context: PersistenceAuthorizationContext | None = None,
        expected_approval_payload_digest: Sha256Digest | None = None,
        expected_deployment_payload_digest: Sha256Digest | None = None,
        expected_recovery_payload_digest: Sha256Digest | None = None,
    ) -> ReleaseStoreSnapshot:
        """Reconstruct expected contexts and authenticate every newly appended transition."""
        if for_production:
            raise ReleaseError(
                "Production publishing is disabled in T-702 Part 2B persistence boundary.",
                code="PRODUCTION_PUBLISHING_DISABLED",
            )
        if (
            evaluation_time is None
            or evaluation_time.tzinfo is None
            or evaluation_time.utcoffset() is None
        ):
            raise ReleaseError(
                "Authenticated persistence requires timezone-aware evaluation_time.",
                code="TRUSTED_EVALUATION_TIME_REQUIRED",
            )

        current = self._storage.load_snapshot()
        validated = validate_release_store_snapshot(proposed)

        if validated.snapshot_digest == current.snapshot_digest:
            return current

        if expected_store_revision != current.revision:
            raise StaleRevisionError(
                f"Release store revision conflict: expected {expected_store_revision}, "
                f"actual {current.revision}."
            )
        if validated.revision != current.revision + 1:
            raise ReleaseError(
                "Committed snapshot revision must increment by exactly 1.",
                code="RELEASE_STORE_REVISION_INVALID",
            )

        validate_snapshot_transition(current, validated)

        for rel_id, new_lc in validated.lifecycles.items():
            old_lc = current.lifecycles.get(rel_id)
            old_len = len(old_lc.audit_history) if old_lc is not None else 0
            bnd = new_lc.candidate_binding
            bnd_digest = compute_candidate_binding_digest(bnd)
            for entry in new_lc.audit_history[old_len:]:
                if (
                    entry.from_state == ReleaseState.AWAITING_APPROVAL
                    and entry.to_state == ReleaseState.APPROVED
                ):
                    if (
                        authorization_context is None
                        or not authorization_context.approval_id
                        or not authorization_context.qa_report_digest
                        or not authorization_context.qa_receipt_execution_id
                    ):
                        raise ReleaseError(
                            "Approval persistence requires authoritative authorization_context.",
                            code="AUTHORIZATION_CONTEXT_REQUIRED",
                        )
                    approval = validated.approvals.get(authorization_context.approval_id)
                    if approval is None or approval.release_id != rel_id:
                        raise ReleaseError(
                            "Persisted approval record missing or mismatched for release.",
                            code="APPROVAL_RECORD_REQUIRED",
                        )
                    if authorization_context.qa_report_digest != bnd.qa_report_digest:
                        raise ReleaseError(
                            "QA report digest does not match immutable candidate binding.",
                            code="QA_REPORT_DIGEST_MISMATCH",
                        )
                    assert entry.event is not None
                    reconstructed_appr = compute_authorization_payload_digest(
                        AuthorizationPayloadContext(
                            purpose="release_approval",
                            release_id=rel_id,
                            binding_digest=bnd_digest,
                            approval_id=approval.approval_id,
                            approval_digest=compute_approval_digest(approval),
                            qa_report_digest=authorization_context.qa_report_digest,
                            qa_receipt_execution_id=authorization_context.qa_receipt_execution_id,
                            from_state=ReleaseState.AWAITING_APPROVAL,
                            to_state=ReleaseState.APPROVED,
                            expected_lifecycle_revision=entry.revision_after - 1,
                            expected_portfolio_revision=bnd.expected_portfolio_revision,
                            event_digest=compute_event_payload_digest(entry.event),
                            policy_version=authorization_context.policy_version,
                        )
                    )
                    _check_optional_caller_digest(
                        expected_approval_payload_digest,
                        reconstructed_appr,
                    )
                    appr_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="release_approval",
                    )
                    self._verify_envelope_or_raise(
                        appr_env,
                        expected_purpose="release_approval",
                        expected_release_id=rel_id,
                        expected_payload_digest=reconstructed_appr,
                        evaluation_time=evaluation_time,
                        error_code="APPROVAL_RECEIPT_INVALID",
                    )
                elif (
                    entry.from_state == ReleaseState.APPROVED
                    and entry.to_state == ReleaseState.DEPLOYING
                ):
                    if (
                        authorization_context is None
                        or not authorization_context.approval_id
                        or not authorization_context.approval_receipt_id
                        or not authorization_context.qa_report_digest
                        or not authorization_context.qa_receipt_execution_id
                        or not authorization_context.deployment_target
                        or not authorization_context.deployment_identifier
                    ):
                        raise ReleaseError(
                            "Deployment persistence requires authoritative authorization_context.",
                            code="AUTHORIZATION_CONTEXT_REQUIRED",
                        )
                    orig_approval = validated.approvals.get(authorization_context.approval_id)
                    if orig_approval is None or orig_approval.release_id != rel_id:
                        raise ReleaseError(
                            "Original approval record missing or mismatched for deployment.",
                            code="APPROVAL_RECORD_REQUIRED",
                        )
                    appr_receipt = current.receipts.get(authorization_context.approval_receipt_id)
                    if (
                        appr_receipt is None
                        or appr_receipt.purpose != "release_approval"
                        or appr_receipt.release_id != rel_id
                    ):
                        raise ReleaseError(
                            "Deployment requires a previously persisted release_approval receipt.",
                            code="APPROVAL_RECEIPT_INVALID",
                        )
                    if authorization_context.qa_report_digest != bnd.qa_report_digest:
                        raise ReleaseError(
                            "QA report digest does not match immutable candidate binding.",
                            code="QA_REPORT_DIGEST_MISMATCH",
                        )
                    assert entry.event is not None
                    dep_rec = new_lc.deployment_record
                    if (
                        entry.event.deployment_target != authorization_context.deployment_target
                        or entry.event.deployment_identifier
                        != authorization_context.deployment_identifier
                        or dep_rec.deployment_target != authorization_context.deployment_target
                        or dep_rec.deployment_identifier
                        != authorization_context.deployment_identifier
                    ):
                        raise ReleaseError(
                            "Deployment metadata contradicts authenticated transition context.",
                            code="DEPLOYMENT_METADATA_CONTRADICTION",
                        )
                    if (
                        entry.event.target_commit_sha is not None
                        and dep_rec.target_commit_sha != entry.event.target_commit_sha
                    ):
                        raise ReleaseError(
                            "Deployment target_commit_sha contradicts authenticated event.",
                            code="DEPLOYMENT_METADATA_CONTRADICTION",
                        )
                    native_only_fields = (
                        dep_rec.repository,
                        dep_rec.branch,
                        dep_rec.base_commit_sha,
                        dep_rec.prepared_tree_sha,
                        dep_rec.deployment_plan_digest,
                        dep_rec.deployment_authorization_receipt_id,
                    )
                    native_prep_digest: Sha256Digest | None = None
                    if any(f is not None for f in native_only_fields):
                        if (
                            not all(f is not None for f in native_only_fields)
                            or dep_rec.target_commit_sha is None
                        ):
                            raise ReleaseError(
                                "Native deployment preparation metadata must be complete.",
                                code="DEPLOYMENT_METADATA_INCOMPLETE",
                            )
                        assert dep_rec.repository is not None
                        assert dep_rec.branch is not None
                        assert dep_rec.base_commit_sha is not None
                        assert dep_rec.prepared_tree_sha is not None
                        assert dep_rec.target_commit_sha is not None
                        assert dep_rec.deployment_plan_digest is not None
                        assert dep_rec.deployment_identifier is not None
                        if (
                            not is_valid_git_oid(dep_rec.base_commit_sha)
                            or not is_valid_git_oid(dep_rec.prepared_tree_sha)
                            or not is_valid_git_oid(dep_rec.target_commit_sha)
                        ):
                            raise ReleaseError(
                                "Native deployment metadata contains invalid Git OID.",
                                code="INVALID_GIT_OID",
                            )
                        if dep_rec.base_commit_sha != bnd.expected_portfolio_revision:
                            raise ReleaseError(
                                "Native base_commit_sha contradicts candidate binding revision.",
                                code="DEPLOYMENT_METADATA_CONTRADICTION",
                            )
                        native_prep_digest = compute_native_preparation_binding_digest(
                            NativeDeploymentPreparationBinding(
                                repository=dep_rec.repository,
                                branch=dep_rec.branch,
                                qualified_ref=f"refs/heads/{dep_rec.branch}",
                                base_commit_sha=dep_rec.base_commit_sha,
                                prepared_commit_sha=dep_rec.target_commit_sha,
                                prepared_tree_sha=dep_rec.prepared_tree_sha,
                                deployment_plan_digest=dep_rec.deployment_plan_digest,
                                artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
                                release_id=rel_id,
                                deployment_identifier=dep_rec.deployment_identifier,
                            )
                        )
                    reconstructed_dep = compute_authorization_payload_digest(
                        AuthorizationPayloadContext(
                            purpose="deployment_authorization",
                            release_id=rel_id,
                            binding_digest=bnd_digest,
                            approval_id=orig_approval.approval_id,
                            approval_digest=compute_approval_digest(orig_approval),
                            approval_receipt_id=appr_receipt.receipt_id,
                            qa_report_digest=authorization_context.qa_report_digest,
                            qa_receipt_execution_id=authorization_context.qa_receipt_execution_id,
                            from_state=ReleaseState.APPROVED,
                            to_state=ReleaseState.DEPLOYING,
                            expected_lifecycle_revision=entry.revision_after - 1,
                            expected_portfolio_revision=bnd.expected_portfolio_revision,
                            deployment_target=authorization_context.deployment_target,
                            deployment_identifier=authorization_context.deployment_identifier,
                            event_digest=compute_event_payload_digest(entry.event),
                            policy_version=authorization_context.policy_version,
                            native_preparation_digest=native_prep_digest,
                        )
                    )
                    _check_optional_caller_digest(
                        expected_deployment_payload_digest,
                        reconstructed_dep,
                    )
                    dep_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="deployment_authorization",
                    )
                    self._verify_envelope_or_raise(
                        dep_env,
                        expected_purpose="deployment_authorization",
                        expected_release_id=rel_id,
                        expected_payload_digest=reconstructed_dep,
                        evaluation_time=evaluation_time,
                        error_code="DEPLOYMENT_RECEIPT_INVALID",
                    )
                    if (
                        native_prep_digest is not None
                        and dep_env is not None
                        and dep_rec.deployment_authorization_receipt_id != dep_env.receipt_id
                    ):
                        raise ReleaseError(
                            "Deployment receipt ID contradicts persisted envelope.",
                            code="DEPLOYMENT_METADATA_CONTRADICTION",
                        )
                elif entry.to_state == ReleaseState.PUBLISHED:
                    if old_lc is None or old_lc.state != ReleaseState.VERIFYING:
                        raise ReleaseError(
                            "PUBLISHED persistence requires a stored VERIFYING predecessor.",
                            code="RELEASE_PUBLICATION_BYPASS_REJECTED",
                        )
                    dep = new_lc.deployment_record
                    full_ev = dep.deployment_verification_evidence
                    if full_ev is None or not dep.verification_receipt_id:
                        raise ReleaseError(
                            "PUBLISHED persistence lacks full verification evidence or receipt.",
                            code="VERIFICATION_RECEIPT_REQUIRED",
                        )
                    recomputed_ev_digest = compute_deployment_verification_digest(full_ev)
                    vr_env = validated.receipts.get(dep.verification_receipt_id)
                    self._verify_envelope_or_raise(
                        vr_env,
                        expected_purpose="deployment_verification",
                        expected_release_id=rel_id,
                        expected_payload_digest=recomputed_ev_digest,
                        evaluation_time=evaluation_time,
                        error_code="VERIFICATION_RECEIPT_INVALID",
                    )
                elif entry.to_state == ReleaseState.ROLLING_BACK:
                    rb_dep = new_lc.deployment_record
                    rb_fields = (
                        rb_dep.rollback_repository,
                        rb_dep.rollback_branch,
                        rb_dep.rollback_base_commit_sha,
                        rb_dep.rollback_commit_sha,
                        rb_dep.rollback_tree_sha,
                        rb_dep.rollback_prior_release_id,
                        rb_dep.rollback_incident_reference,
                        rb_dep.rollback_authorization_receipt_id,
                    )
                    if any(f is not None for f in rb_fields):
                        if not all(f is not None for f in rb_fields):
                            raise ReleaseError(
                                "Forward rollback intent metadata must be complete.",
                                code="DEPLOYMENT_METADATA_INCOMPLETE",
                            )
                        assert rb_dep.rollback_repository is not None
                        assert rb_dep.rollback_branch is not None
                        assert rb_dep.rollback_base_commit_sha is not None
                        assert rb_dep.rollback_commit_sha is not None
                        assert rb_dep.rollback_tree_sha is not None
                        assert rb_dep.rollback_prior_release_id is not None
                        assert rb_dep.rollback_incident_reference is not None
                        assert rb_dep.rollback_authorization_receipt_id is not None
                        if (
                            not is_valid_git_oid(rb_dep.rollback_base_commit_sha)
                            or not is_valid_git_oid(rb_dep.rollback_commit_sha)
                            or not is_valid_git_oid(rb_dep.rollback_tree_sha)
                        ):
                            raise ReleaseError(
                                "Forward rollback intent contains invalid Git OID.",
                                code="INVALID_GIT_OID",
                            )
                        if rb_dep.rollback_commit_sha == rb_dep.rollback_base_commit_sha:
                            raise ReleaseError(
                                "Forward rollback commit must differ from base HEAD.",
                                code="REF_UPDATE_NOOP_REJECTED",
                            )
                        prior_id = current.last_verified_release_id
                        if not prior_id or rb_dep.rollback_prior_release_id != prior_id:
                            raise ReleaseError(
                                "Forward rollback must target authoritative prior release.",
                                code="PRIOR_RELEASE_MISSING",
                            )
                        prior_lc = current.lifecycles.get(prior_id)
                        prior_man = current.manifests.get(prior_id)
                        if (
                            prior_lc is None
                            or prior_man is None
                            or prior_man.manifest_digest is None
                            or prior_lc.state != ReleaseState.PUBLISHED
                            or not prior_lc.deployment_record.target_commit_sha
                        ):
                            raise ReleaseError(
                                "Authoritative prior release is missing or invalid.",
                                code="PRIOR_RELEASE_MISSING",
                            )
                        rb_payload_digest = sha256_bytes(
                            canonical_release_json(
                                {
                                    "failing_release_id": rel_id,
                                    "prior_release_id": prior_id,
                                    "prior_binding_digest": prior_lc.binding_digest,
                                    "prior_manifest_digest": prior_man.manifest_digest,
                                    "original_prior_commit_sha": (
                                        prior_lc.deployment_record.target_commit_sha
                                    ),
                                    "incident_reference": rb_dep.rollback_incident_reference,
                                    "repository": rb_dep.rollback_repository,
                                    "branch": rb_dep.rollback_branch,
                                    "qualified_ref": f"refs/heads/{rb_dep.rollback_branch}",
                                    "expected_base_head_sha": rb_dep.rollback_base_commit_sha,
                                    "prepared_rollback_commit_sha": rb_dep.rollback_commit_sha,
                                    "prepared_rollback_tree_sha": rb_dep.rollback_tree_sha,
                                    "restored_artifact_digests": dict(
                                        sorted(
                                            prior_lc.candidate_binding.public_asset_digests.items()
                                        )
                                    ),
                                    "deleted_managed_paths": sorted(
                                        set(bnd.public_asset_digests)
                                        - set(prior_lc.candidate_binding.public_asset_digests)
                                    ),
                                    "failing_lifecycle_revision": (
                                        old_lc.revision if old_lc is not None else 0
                                    ),
                                    "store_revision": current.revision,
                                }
                            )
                        )
                        rb_env = validated.receipts.get(rb_dep.rollback_authorization_receipt_id)
                        self._verify_envelope_or_raise(
                            rb_env,
                            expected_purpose="recovery_verification",
                            expected_release_id=rel_id,
                            expected_payload_digest=rb_payload_digest,
                            evaluation_time=evaluation_time,
                            error_code="RECOVERY_RECEIPT_INVALID",
                        )
                elif entry.to_state == ReleaseState.RESTORED:
                    prior_id = current.last_verified_release_id
                    if not prior_id:
                        raise ReleaseError(
                            "RESTORED persistence requires an authoritative last_verified release.",
                            code="PRIOR_RELEASE_MISSING",
                        )
                    prior_lc = current.lifecycles.get(prior_id)
                    prior_man = current.manifests.get(prior_id)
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
                    prior_dep = prior_lc.deployment_record
                    if (
                        not prior_dep.deployment_target
                        or not prior_dep.deployment_identifier
                        or not prior_dep.target_commit_sha
                    ):
                        raise ReleaseError(
                            "Authoritative prior release lacks complete deployment metadata.",
                            code="PRIOR_DEPLOYMENT_METADATA_MISSING",
                        )
                    if (
                        authorization_context is None
                        or not authorization_context.incident_reference
                        or authorization_context.recovery_verification_evidence is None
                    ):
                        raise ReleaseError(
                            "RESTORED persistence requires authoritative recovery context.",
                            code="RECOVERY_CONTEXT_REQUIRED",
                        )
                    rec_ev = authorization_context.recovery_verification_evidence
                    if (
                        rec_ev.failing_release_id != rel_id
                        or rec_ev.prior_release_id != prior_id
                        or rec_ev.prior_binding_digest != prior_lc.binding_digest
                        or rec_ev.prior_manifest_digest != prior_man.manifest_digest
                        or rec_ev.deployment_target != prior_dep.deployment_target
                        or rec_ev.deployment_identifier != prior_dep.deployment_identifier
                        or rec_ev.target_commit_sha != prior_dep.target_commit_sha
                        or rec_ev.incident_reference != authorization_context.incident_reference
                    ):
                        raise ReleaseError(
                            "Recovery evidence does not match authoritative prior release.",
                            code="RECOVERY_EVIDENCE_INVALID",
                        )
                    assert entry.event is not None
                    fwd_rb_sha: str | None = None
                    fwd_rb_tree: str | None = None
                    if old_lc is not None and old_lc.deployment_record.rollback_commit_sha:
                        old_rb = old_lc.deployment_record
                        fwd_rb_sha = old_rb.rollback_commit_sha
                        fwd_rb_tree = old_rb.rollback_tree_sha
                        if (
                            rec_ev.forward_rollback_commit_sha != fwd_rb_sha
                            or rec_ev.forward_rollback_tree_sha != fwd_rb_tree
                            or rec_ev.incident_reference != old_rb.rollback_incident_reference
                        ):
                            raise ReleaseError(
                                "Recovery evidence must match persisted forward rollback commit.",
                                code="RECOVERY_EVIDENCE_INVALID",
                            )
                    reconstructed_rec = compute_recovery_payload_digest(
                        RecoveryPayloadContext(
                            failing_release_id=rel_id,
                            prior_release_id=prior_id,
                            prior_binding_digest=prior_lc.binding_digest,
                            prior_manifest_digest=prior_man.manifest_digest,
                            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
                            event_digest=compute_event_payload_digest(entry.event),
                            expected_lifecycle_revision=entry.revision_after - 1,
                            incident_reference=authorization_context.incident_reference,
                            deployment_target=prior_dep.deployment_target,
                            deployment_identifier=prior_dep.deployment_identifier,
                            target_commit_sha=prior_dep.target_commit_sha,
                            forward_rollback_commit_sha=fwd_rb_sha,
                            forward_rollback_tree_sha=fwd_rb_tree,
                        )
                    )
                    _check_optional_caller_digest(
                        expected_recovery_payload_digest,
                        reconstructed_rec,
                    )
                    rec_env = _find_new_receipt_for_purpose(
                        current,
                        validated,
                        release_id=rel_id,
                        purpose="recovery_verification",
                    )
                    self._verify_envelope_or_raise(
                        rec_env,
                        expected_purpose="recovery_verification",
                        expected_release_id=rel_id,
                        expected_payload_digest=reconstructed_rec,
                        evaluation_time=evaluation_time,
                        error_code="RECOVERY_RECEIPT_INVALID",
                    )
                if not (
                    entry.from_state == ReleaseState.APPROVED
                    and entry.to_state == ReleaseState.DEPLOYING
                ):
                    old_dep = old_lc.deployment_record if old_lc is not None else None
                    new_dep = new_lc.deployment_record
                    old_native = (
                        (
                            old_dep.repository,
                            old_dep.branch,
                            old_dep.base_commit_sha,
                            old_dep.prepared_tree_sha,
                            old_dep.deployment_plan_digest,
                            old_dep.deployment_authorization_receipt_id,
                        )
                        if old_dep is not None
                        else (None, None, None, None, None, None)
                    )
                    new_native = (
                        new_dep.repository,
                        new_dep.branch,
                        new_dep.base_commit_sha,
                        new_dep.prepared_tree_sha,
                        new_dep.deployment_plan_digest,
                        new_dep.deployment_authorization_receipt_id,
                    )
                    if new_native != old_native:
                        raise ReleaseError(
                            "Native deployment metadata cannot be introduced or altered "
                            "outside APPROVED -> DEPLOYING.",
                            code="DEPLOYMENT_METADATA_IMMUTABLE",
                        )
                if entry.to_state != ReleaseState.ROLLING_BACK:
                    old_rb_dep = old_lc.deployment_record if old_lc is not None else None
                    new_rb_dep = new_lc.deployment_record
                    old_rb_tuple = (
                        (
                            old_rb_dep.rollback_repository,
                            old_rb_dep.rollback_branch,
                            old_rb_dep.rollback_base_commit_sha,
                            old_rb_dep.rollback_commit_sha,
                            old_rb_dep.rollback_tree_sha,
                            old_rb_dep.rollback_prior_release_id,
                            old_rb_dep.rollback_incident_reference,
                            old_rb_dep.rollback_authorization_receipt_id,
                            old_rb_dep.rollback_deleted_managed_paths,
                        )
                        if old_rb_dep is not None
                        else (None, None, None, None, None, None, None, None, ())
                    )
                    new_rb_tuple = (
                        new_rb_dep.rollback_repository,
                        new_rb_dep.rollback_branch,
                        new_rb_dep.rollback_base_commit_sha,
                        new_rb_dep.rollback_commit_sha,
                        new_rb_dep.rollback_tree_sha,
                        new_rb_dep.rollback_prior_release_id,
                        new_rb_dep.rollback_incident_reference,
                        new_rb_dep.rollback_authorization_receipt_id,
                        new_rb_dep.rollback_deleted_managed_paths,
                    )
                    if new_rb_tuple != old_rb_tuple:
                        raise ReleaseError(
                            "Forward rollback intent metadata cannot be introduced or altered "
                            "outside transition to ROLLING_BACK.",
                            code="DEPLOYMENT_METADATA_IMMUTABLE",
                        )

        # Independently verify any newly promoted last_verified_release_id receipt.
        if (
            validated.last_verified_release_id is not None
            and validated.last_verified_release_id != current.last_verified_release_id
        ):
            lv_id = validated.last_verified_release_id
            lv_lc = validated.lifecycles[lv_id]
            lv_ev = lv_lc.deployment_record.deployment_verification_evidence
            lv_rcpt_id = lv_lc.deployment_record.verification_receipt_id
            if lv_ev is None or not lv_rcpt_id:
                raise ReleaseError(
                    "Promoted last_verified_release_id lacks complete verification evidence.",
                    code="VERIFICATION_RECEIPT_REQUIRED",
                )
            self._verify_envelope_or_raise(
                validated.receipts.get(lv_rcpt_id),
                expected_purpose="deployment_verification",
                expected_release_id=lv_id,
                expected_payload_digest=compute_deployment_verification_digest(lv_ev),
                evaluation_time=evaluation_time,
                error_code="VERIFICATION_RECEIPT_INVALID",
            )

        return self._storage.commit_snapshot(
            validated,
            expected_revision=expected_store_revision,
        )

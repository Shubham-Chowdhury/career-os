"""Versioned durable release persistence contract and fixture adapters (`MOD-08`, `T-702`)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Annotated, Final, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.errors import ReleaseError, StaleRevisionError, StorageError
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.release.approval import ReleaseApprovalSubmission
from careeros.release.models import (
    PERMITTED_TRANSITIONS,
    ReleaseManifestV2,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    sha256_bytes,
    verify_manifest_integrity,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope
from careeros.release.state_machine import (
    ReleaseLifecycleRecord,
    compute_event_payload_digest,
)

RELEASE_STORE_SCHEMA_VERSION: Final[Literal["1.0.0"]] = "1.0.0"
_RELEASE_ID_PATTERN = r"^rel_[a-zA-Z0-9_-]{3,64}$"


class ReleaseStoreSnapshot(StrictBaseModel):
    """Cohesive, digest-verified release store state (separate from VaultStateBundle 1.0.0)."""

    schema_version: Literal["1.0.0"] = RELEASE_STORE_SCHEMA_VERSION
    revision: StrictInt = Field(default=0, ge=0)
    pending_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)] | None = None
    last_verified_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)] | None = None
    recovery_required: StrictBool = False
    recovery_reason: StrictStr | None = Field(default=None, max_length=300)
    manifests: dict[StrictStr, ReleaseManifestV2] = Field(default_factory=dict)
    lifecycles: dict[StrictStr, ReleaseLifecycleRecord] = Field(default_factory=dict)
    approvals: dict[StrictStr, ReleaseApprovalSubmission] = Field(default_factory=dict)
    receipts: dict[StrictStr, AuthenticatedReceiptEnvelope] = Field(default_factory=dict)
    updated_at: UtcDatetime
    snapshot_digest: Sha256Digest


def compute_release_store_digest(snapshot: ReleaseStoreSnapshot) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a ReleaseStoreSnapshot excluding `snapshot_digest`."""
    payload = snapshot.model_dump(mode="json", warnings="error", exclude={"snapshot_digest"})
    return sha256_bytes(canonical_release_json(payload))


def build_release_store_snapshot(
    *,
    revision: int,
    updated_at: UtcDatetime,
    pending_release_id: str | None = None,
    last_verified_release_id: str | None = None,
    recovery_required: bool = False,
    recovery_reason: str | None = None,
    manifests: dict[str, ReleaseManifestV2] | None = None,
    lifecycles: dict[str, ReleaseLifecycleRecord] | None = None,
    approvals: dict[str, ReleaseApprovalSubmission] | None = None,
    receipts: dict[str, AuthenticatedReceiptEnvelope] | None = None,
) -> ReleaseStoreSnapshot:
    """Construct and seal a ReleaseStoreSnapshot with its canonical SHA-256 digest."""
    placeholder = f"sha256:{'0' * 64}"
    draft = ReleaseStoreSnapshot(
        revision=revision,
        pending_release_id=pending_release_id,
        last_verified_release_id=last_verified_release_id,
        recovery_required=recovery_required,
        recovery_reason=recovery_reason,
        manifests=manifests or {},
        lifecycles=lifecycles or {},
        approvals=approvals or {},
        receipts=receipts or {},
        updated_at=updated_at,
        snapshot_digest=placeholder,
    )
    digest = compute_release_store_digest(draft)
    return draft.model_copy(update={"snapshot_digest": digest})


def validate_release_audit_history(lifecycle: ReleaseLifecycleRecord) -> None:
    """Validate contiguous audit history, transition chain, timestamps, and event digests."""
    history = lifecycle.audit_history
    if not history:
        if lifecycle.state != ReleaseState.DRAFT or lifecycle.revision != 0:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' has empty audit history for non-DRAFT state.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        if lifecycle.processed_event_digests:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' has orphaned processed event digests.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        return

    if history[0].from_state != ReleaseState.DRAFT:
        raise ReleaseError(
            f"Lifecycle '{lifecycle.release_id}' audit history must begin from DRAFT.",
            code="RELEASE_AUDIT_HISTORY_INVALID",
        )

    expected_state = ReleaseState.DRAFT
    prev_time = lifecycle.created_at
    seen_event_ids: set[str] = set()
    for idx, entry in enumerate(history, start=1):
        if entry.sequence != idx or entry.revision_after != idx:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' audit sequence/revision gap at entry {idx}.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        if entry.event_id in seen_event_ids:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' contains duplicate event_id in audit log.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        seen_event_ids.add(entry.event_id)
        if entry.from_state != expected_state:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' broken audit state chain at entry {idx}.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        if entry.to_state not in PERMITTED_TRANSITIONS.get(entry.from_state, frozenset()):
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' illegal audit transition at entry {idx}.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        if entry.occurred_at < prev_time:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' non-monotonic audit timestamp at entry {idx}.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        persisted_digest = lifecycle.processed_event_digests.get(entry.event_id)
        if persisted_digest != entry.event_digest:
            raise ReleaseError(
                f"Lifecycle '{lifecycle.release_id}' event digest mismatch for '{entry.event_id}'.",
                code="RELEASE_AUDIT_HISTORY_INVALID",
            )
        if entry.event is not None:
            if (
                entry.event.event_id != entry.event_id
                or entry.event.release_id != lifecycle.release_id
                or entry.event.from_state != entry.from_state
                or entry.event.to_state != entry.to_state
                or entry.event.occurred_at != entry.occurred_at
                or entry.event.actor != entry.actor
                or entry.event.reason != entry.reason
                or entry.event.expected_revision + 1 != entry.revision_after
                or compute_event_payload_digest(entry.event) != entry.event_digest
            ):
                raise ReleaseError(
                    f"Lifecycle '{lifecycle.release_id}' event payload mismatch at entry {idx}.",
                    code="RELEASE_AUDIT_EVENT_TAMPERED",
                )
        expected_state = entry.to_state
        prev_time = entry.occurred_at

    if len(lifecycle.processed_event_digests) != len(seen_event_ids):
        raise ReleaseError(
            f"Lifecycle '{lifecycle.release_id}' has orphaned processed event digests.",
            code="RELEASE_AUDIT_HISTORY_INVALID",
        )
    if history[-1].revision_after != lifecycle.revision:
        raise ReleaseError(
            f"Lifecycle '{lifecycle.release_id}' final audit revision does not match record.",
            code="RELEASE_AUDIT_HISTORY_INVALID",
        )
    if history[-1].to_state != lifecycle.state:
        raise ReleaseError(
            f"Lifecycle '{lifecycle.release_id}' final audit state does not match record.",
            code="RELEASE_AUDIT_HISTORY_INVALID",
        )
    if history[-1].occurred_at != lifecycle.updated_at:
        raise ReleaseError(
            f"Lifecycle '{lifecycle.release_id}' final audit timestamp does not match updated_at.",
            code="RELEASE_AUDIT_HISTORY_INVALID",
        )


def validate_release_store_snapshot(snapshot: ReleaseStoreSnapshot) -> ReleaseStoreSnapshot:
    """Validate digest integrity, audit chains, bindings, and cross-record references."""
    try:
        validated = ReleaseStoreSnapshot.model_validate(
            snapshot.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError) as exc:
        raise ReleaseError(
            "Release store snapshot failed schema validation.",
            code="RELEASE_STORE_CORRUPT",
        ) from exc

    if validated.snapshot_digest != compute_release_store_digest(validated):
        raise ReleaseError(
            "Release store snapshot_digest mismatch.",
            code="RELEASE_STORE_DIGEST_MISMATCH",
        )

    for rel_id, manifest in validated.manifests.items():
        if manifest.release_id != rel_id:
            raise ReleaseError(
                "Manifest key does not match manifest release_id.",
                code="RELEASE_STORE_CORRUPT",
            )
        ok, _ = verify_manifest_integrity(manifest)
        if not ok:
            raise ReleaseError(
                f"Persisted manifest '{rel_id}' failed integrity check.",
                code="RELEASE_STORE_MANIFEST_INVALID",
            )

    for rel_id, lifecycle in validated.lifecycles.items():
        if lifecycle.release_id != rel_id:
            raise ReleaseError(
                "Lifecycle key does not match lifecycle release_id.",
                code="RELEASE_STORE_CORRUPT",
            )
        if lifecycle.binding_digest != compute_candidate_binding_digest(
            lifecycle.candidate_binding
        ):
            raise ReleaseError(
                f"Persisted lifecycle '{rel_id}' binding_digest mismatch.",
                code="CANDIDATE_BINDING_TAMPERED",
            )
        validate_release_audit_history(lifecycle)
        associated_manifest = validated.manifests.get(rel_id)
        if associated_manifest is not None:
            bnd = lifecycle.candidate_binding
            if (
                associated_manifest.input_snapshot_digest != bnd.input_snapshot_digest
                or associated_manifest.expected_portfolio_revision
                != bnd.expected_portfolio_revision
                or associated_manifest.approved_content_digest != bnd.approved_content_digest
                or associated_manifest.cv_pdf_digest != bnd.cv_pdf_digest
                or dict(sorted(associated_manifest.public_asset_digests.items()))
                != dict(sorted(bnd.public_asset_digests.items()))
            ):
                raise ReleaseError(
                    f"Persisted manifest '{rel_id}' does not match lifecycle candidate binding.",
                    code="RELEASE_STORE_CROSS_RECORD_MISMATCH",
                )

    for appr_id, approval in validated.approvals.items():
        if approval.approval_id != appr_id:
            raise ReleaseError(
                "Approval key does not match approval_id.",
                code="RELEASE_STORE_CORRUPT",
            )
        associated_lifecycle = validated.lifecycles.get(approval.release_id)
        if associated_lifecycle is None:
            raise ReleaseError(
                f"Persisted approval '{appr_id}' references unknown lifecycle.",
                code="RELEASE_STORE_REFERENCE_MISSING",
            )
        bnd = associated_lifecycle.candidate_binding
        if (
            approval.input_snapshot_digest != bnd.input_snapshot_digest
            or approval.expected_portfolio_revision != bnd.expected_portfolio_revision
            or approval.approved_content_digest != bnd.approved_content_digest
            or approval.cv_pdf_digest != bnd.cv_pdf_digest
            or dict(sorted(approval.public_asset_digests.items()))
            != dict(sorted(bnd.public_asset_digests.items()))
            or approval.qa_report_digest != bnd.qa_report_digest
        ):
            raise ReleaseError(
                f"Persisted approval '{appr_id}' does not match lifecycle candidate binding.",
                code="RELEASE_STORE_CROSS_RECORD_MISMATCH",
            )

    for rcpt_id, envelope in validated.receipts.items():
        if envelope.receipt_id != rcpt_id:
            raise ReleaseError(
                "Receipt key does not match receipt_id.",
                code="RELEASE_STORE_CORRUPT",
            )
        if envelope.release_id not in validated.lifecycles:
            raise ReleaseError(
                f"Persisted receipt '{rcpt_id}' references unknown lifecycle.",
                code="RELEASE_STORE_REFERENCE_MISSING",
            )

    if validated.pending_release_id and validated.pending_release_id not in validated.lifecycles:
        raise ReleaseError(
            "pending_release_id references unknown lifecycle.",
            code="RELEASE_STORE_REFERENCE_MISSING",
        )
    if validated.last_verified_release_id:
        lv_id = validated.last_verified_release_id
        lv_manifest = validated.manifests.get(lv_id)
        lv_lifecycle = validated.lifecycles.get(lv_id)
        if lv_manifest is None or lv_lifecycle is None:
            raise ReleaseError(
                "last_verified_release_id references unknown manifest or lifecycle.",
                code="RELEASE_STORE_REFERENCE_MISSING",
            )
        if lv_lifecycle.state != ReleaseState.PUBLISHED:
            raise ReleaseError(
                "last_verified_release_id must reference a PUBLISHED release lifecycle.",
                code="LAST_VERIFIED_RELEASE_NOT_PUBLISHED",
            )
        dep = lv_lifecycle.deployment_record
        live = dep.live_verification_evidence
        full_ev = dep.deployment_verification_evidence
        if (
            not dep.deployment_identifier
            or not dep.deployment_target
            or not dep.target_commit_sha
            or live is None
            or full_ev is None
            or dep.verification_evidence_digest is None
            or not dep.verifier_id
            or not dep.verification_receipt_id
            or live.site_http_status != 200
            or live.cv_http_status != 200
            or live.cv_live_sha256 != lv_lifecycle.candidate_binding.cv_pdf_digest
        ):
            raise ReleaseError(
                "last_verified_release_id lacks complete verified publication evidence.",
                code="LAST_VERIFIED_RELEASE_UNVERIFIED",
            )
        lv_bnd = lv_lifecycle.candidate_binding
        recomputed_ev_digest = compute_deployment_verification_digest(full_ev)
        if (
            dep.verification_evidence_digest != recomputed_ev_digest
            or full_ev.release_id != lv_id
            or full_ev.binding_digest != lv_lifecycle.binding_digest
            or full_ev.expected_source_revision != lv_bnd.expected_portfolio_revision
            or full_ev.expected_content_digest != lv_bnd.approved_content_digest
            or full_ev.observed_content_digest != lv_bnd.approved_content_digest
            or full_ev.expected_cv_sha256 != lv_bnd.cv_pdf_digest
            or dict(sorted(full_ev.observed_artifact_digests.items()))
            != dict(sorted(lv_bnd.public_asset_digests.items()))
            or full_ev.deployment_target != dep.deployment_target
            or full_ev.deployment_identifier != dep.deployment_identifier
            or full_ev.target_commit_sha != dep.target_commit_sha
            or full_ev.site_http_status != live.site_http_status
            or full_ev.cv_http_status != live.cv_http_status
            or full_ev.observed_cv_sha256 != live.cv_live_sha256
            or full_ev.verified_at != live.verified_at
            or full_ev.verifier_id != dep.verifier_id
        ):
            raise ReleaseError(
                "last_verified_release_id verification evidence is inconsistent or tampered.",
                code="LAST_VERIFIED_RELEASE_UNVERIFIED",
            )
        vr_env = validated.receipts.get(dep.verification_receipt_id)
        if (
            vr_env is None
            or vr_env.purpose != "deployment_verification"
            or vr_env.release_id != lv_id
            or vr_env.payload_digest != dep.verification_evidence_digest
        ):
            raise ReleaseError(
                "last_verified_release_id lacks valid persisted deployment_verification receipt.",
                code="LAST_VERIFIED_RELEASE_UNVERIFIED",
            )
    return validated


def validate_snapshot_transition(
    current: ReleaseStoreSnapshot,
    proposed: ReleaseStoreSnapshot,
) -> None:
    """Enforce append-only lifecycle history, immutability, and no fabricated publications."""
    if proposed.updated_at < current.updated_at:
        raise ReleaseError(
            "Proposed release store snapshot timestamp regresses.",
            code="RELEASE_STORE_TIMESTAMP_REGRESSION",
        )

    for rel_id, old_lc in current.lifecycles.items():
        new_lc = proposed.lifecycles.get(rel_id)
        if new_lc is None:
            raise ReleaseError(
                f"Cannot delete existing release lifecycle '{rel_id}'.",
                code="RELEASE_LIFECYCLE_DELETED",
            )
        if (
            new_lc.release_id != old_lc.release_id
            or new_lc.created_at != old_lc.created_at
            or new_lc.candidate_binding != old_lc.candidate_binding
            or new_lc.binding_digest != old_lc.binding_digest
        ):
            raise ReleaseError(
                f"Immutable fields of lifecycle '{rel_id}' cannot be modified.",
                code="RELEASE_LIFECYCLE_IMMUTABLE",
            )
        old_len = len(old_lc.audit_history)
        if len(new_lc.audit_history) < old_len:
            raise ReleaseError(
                f"Audit history truncation detected for lifecycle '{rel_id}'.",
                code="RELEASE_AUDIT_TRUNCATED",
            )
        if new_lc.audit_history[:old_len] != old_lc.audit_history:
            raise ReleaseError(
                f"Historical audit entries modified or reordered for lifecycle '{rel_id}'.",
                code="RELEASE_AUDIT_REWRITTEN",
            )
        for ev_id, ev_dig in old_lc.processed_event_digests.items():
            if new_lc.processed_event_digests.get(ev_id) != ev_dig:
                raise ReleaseError(
                    f"Processed event digest altered or removed for '{rel_id}:{ev_id}'.",
                    code="RELEASE_AUDIT_REWRITTEN",
                )
        for appended in new_lc.audit_history[old_len:]:
            if appended.event is None:
                raise ReleaseError(
                    f"Newly appended audit entry in '{rel_id}' lacks canonical event payload.",
                    code="RELEASE_AUDIT_EVENT_MISSING",
                )
        expected_rev = old_lc.revision + (len(new_lc.audit_history) - old_len)
        if new_lc.revision != expected_rev:
            raise ReleaseError(
                f"Lifecycle '{rel_id}' revision does not match appended audit entries.",
                code="RELEASE_STORE_REVISION_INVALID",
            )
        if len(new_lc.audit_history) == old_len and new_lc != old_lc:
            raise ReleaseError(
                f"Lifecycle '{rel_id}' mutated without a recorded state transition.",
                code="RELEASE_LIFECYCLE_IMMUTABLE",
            )
        old_dep = old_lc.deployment_record
        new_dep = new_lc.deployment_record
        if (
            (
                old_dep.deployment_target is not None
                and new_dep.deployment_target != old_dep.deployment_target
            )
            or (
                old_dep.deployment_identifier is not None
                and new_dep.deployment_identifier != old_dep.deployment_identifier
            )
            or (
                old_dep.target_commit_sha is not None
                and new_dep.target_commit_sha != old_dep.target_commit_sha
            )
            or (old_dep.repository is not None and new_dep.repository != old_dep.repository)
            or (old_dep.branch is not None and new_dep.branch != old_dep.branch)
            or (
                old_dep.base_commit_sha is not None
                and new_dep.base_commit_sha != old_dep.base_commit_sha
            )
            or (
                old_dep.prepared_tree_sha is not None
                and new_dep.prepared_tree_sha != old_dep.prepared_tree_sha
            )
            or (
                old_dep.deployment_plan_digest is not None
                and new_dep.deployment_plan_digest != old_dep.deployment_plan_digest
            )
            or (
                old_dep.deployment_authorization_receipt_id is not None
                and new_dep.deployment_authorization_receipt_id
                != old_dep.deployment_authorization_receipt_id
            )
            or (
                old_dep.rollback_repository is not None
                and new_dep.rollback_repository != old_dep.rollback_repository
            )
            or (
                old_dep.rollback_branch is not None
                and new_dep.rollback_branch != old_dep.rollback_branch
            )
            or (
                old_dep.rollback_base_commit_sha is not None
                and new_dep.rollback_base_commit_sha != old_dep.rollback_base_commit_sha
            )
            or (
                old_dep.rollback_commit_sha is not None
                and new_dep.rollback_commit_sha != old_dep.rollback_commit_sha
            )
            or (
                old_dep.rollback_tree_sha is not None
                and new_dep.rollback_tree_sha != old_dep.rollback_tree_sha
            )
            or (
                old_dep.rollback_prior_release_id is not None
                and new_dep.rollback_prior_release_id != old_dep.rollback_prior_release_id
            )
            or (
                old_dep.rollback_incident_reference is not None
                and new_dep.rollback_incident_reference != old_dep.rollback_incident_reference
            )
            or (
                old_dep.rollback_authorization_receipt_id is not None
                and new_dep.rollback_authorization_receipt_id
                != old_dep.rollback_authorization_receipt_id
            )
            or (
                bool(old_dep.rollback_deleted_managed_paths)
                and new_dep.rollback_deleted_managed_paths != old_dep.rollback_deleted_managed_paths
            )
        ):
            raise ReleaseError(
                f"Established deployment metadata modified for lifecycle '{rel_id}'.",
                code="DEPLOYMENT_METADATA_IMMUTABLE",
            )

    for rel_id, new_lc in proposed.lifecycles.items():
        if rel_id not in current.lifecycles and new_lc.state in {
            ReleaseState.PUBLISHED,
            ReleaseState.RESTORED,
        }:
            raise ReleaseError(
                f"Cannot insert preconstructed '{new_lc.state.value}' lifecycle '{rel_id}'.",
                code="RELEASE_STORE_FABRICATED_LIFECYCLE",
            )

    for rcpt_id, old_env in current.receipts.items():
        new_env = proposed.receipts.get(rcpt_id)
        if new_env is None or new_env != old_env:
            raise ReleaseError(
                f"Existing signed receipt '{rcpt_id}' cannot be deleted or replaced.",
                code="RELEASE_RECEIPT_IMMUTABLE",
            )

    for appr_id, old_appr in current.approvals.items():
        new_appr = proposed.approvals.get(appr_id)
        if new_appr is None or new_appr != old_appr:
            raise ReleaseError(
                f"Existing approval record '{appr_id}' cannot be deleted or replaced.",
                code="RELEASE_APPROVAL_IMMUTABLE",
            )

    for man_id, old_man in current.manifests.items():
        new_man = proposed.manifests.get(man_id)
        if new_man is None or new_man != old_man:
            raise ReleaseError(
                f"Existing release manifest '{man_id}' cannot be deleted or replaced.",
                code="RELEASE_MANIFEST_IMMUTABLE",
            )

    if proposed.last_verified_release_id != current.last_verified_release_id:
        lv_id = proposed.last_verified_release_id
        if lv_id is None:
            raise ReleaseError(
                "Cannot clear established last_verified_release_id.",
                code="LAST_VERIFIED_POINTER_PROTECTED",
            )
        prior_lc = current.lifecycles.get(lv_id)
        if prior_lc is None or prior_lc.state != ReleaseState.VERIFYING:
            raise ReleaseError(
                "last_verified_release_id may only advance from a stored VERIFYING lifecycle.",
                code="RELEASE_PUBLICATION_BYPASS_REJECTED",
            )


def commit_published_release(
    storage: ReleaseStorage,
    *,
    expected_store_revision: int,
    release_id: str,
    published_lifecycle: ReleaseLifecycleRecord,
    manifest: ReleaseManifestV2,
    verification_receipt: AuthenticatedReceiptEnvelope,
    updated_at: UtcDatetime,
) -> ReleaseStoreSnapshot:
    """Atomically advance last_verified_release_id from a stored VERIFYING lifecycle."""
    current = storage.load_snapshot()
    if expected_store_revision != current.revision:
        raise StaleRevisionError(
            f"Release store revision conflict: expected {expected_store_revision}, "
            f"actual {current.revision}."
        )
    if published_lifecycle.release_id != release_id or manifest.release_id != release_id:
        raise ReleaseError(
            "Published lifecycle and manifest release_id must match.",
            code="RELEASE_ID_MISMATCH",
        )
    if published_lifecycle.state != ReleaseState.PUBLISHED:
        raise ReleaseError(
            "Only a verified PUBLISHED lifecycle may advance last_verified_release_id.",
            code="LAST_VERIFIED_RELEASE_NOT_PUBLISHED",
        )
    predecessor = current.lifecycles.get(release_id)
    if predecessor is None or predecessor.state != ReleaseState.VERIFYING:
        raise ReleaseError(
            "Publication requires an existing VERIFYING predecessor lifecycle in storage.",
            code="RELEASE_PUBLICATION_BYPASS_REJECTED",
        )
    new_lifecycles = dict(current.lifecycles)
    new_lifecycles[release_id] = published_lifecycle
    new_manifests = dict(current.manifests)
    new_manifests[release_id] = manifest
    new_receipts = dict(current.receipts)
    new_receipts[verification_receipt.receipt_id] = verification_receipt
    next_pending = None if current.pending_release_id == release_id else current.pending_release_id
    next_snapshot = build_release_store_snapshot(
        revision=current.revision + 1,
        updated_at=updated_at,
        pending_release_id=next_pending,
        last_verified_release_id=release_id,
        recovery_required=current.recovery_required,
        recovery_reason=current.recovery_reason,
        manifests=new_manifests,
        lifecycles=new_lifecycles,
        approvals=dict(current.approvals),
        receipts=new_receipts,
    )
    return storage.commit_snapshot(next_snapshot, expected_revision=expected_store_revision)


class ReleaseStorage(Protocol):
    """Atomic compare-and-swap persistence interface for CareerOS release state."""

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        """Load and validate the current cohesive ReleaseStoreSnapshot."""
        ...

    def commit_snapshot(
        self,
        snapshot: ReleaseStoreSnapshot,
        *,
        expected_revision: int,
    ) -> ReleaseStoreSnapshot:
        """Atomically commit snapshot iff current revision equals expected_revision."""
        ...


class InMemoryReleaseStorage:
    """Deterministic in-memory ReleaseStorage adapter for synthetic integration tests."""

    def __init__(self, initial: ReleaseStoreSnapshot) -> None:
        self._raw = validate_release_store_snapshot(initial).model_dump_json()

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        return validate_release_store_snapshot(ReleaseStoreSnapshot.model_validate_json(self._raw))

    def commit_snapshot(
        self,
        snapshot: ReleaseStoreSnapshot,
        *,
        expected_revision: int,
    ) -> ReleaseStoreSnapshot:
        current = self.load_snapshot()
        validated = validate_release_store_snapshot(snapshot)
        if validated.snapshot_digest == current.snapshot_digest:
            return current
        if expected_revision != current.revision:
            raise StaleRevisionError(
                f"Release store revision conflict: expected {expected_revision}, "
                f"actual {current.revision}."
            )
        if validated.revision != current.revision + 1:
            raise ReleaseError(
                "Committed snapshot revision must increment by exactly 1.",
                code="RELEASE_STORE_REVISION_INVALID",
            )
        validate_snapshot_transition(current, validated)
        self._raw = validated.model_dump_json()
        return self.load_snapshot()


class FileReleaseStorage:
    """Isolated single-host fixture adapter with exclusive lockfile and atomic rename.

    Not a substitute for distributed/cloud concurrency locking (e.g., GitHub ref CAS).
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock_path = path.with_suffix(f"{path.suffix}.lock")

    def _acquire_lock(self) -> int:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            return os.open(
                str(self._lock_path),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            )
        except FileExistsError as exc:
            raise StorageError("Release store lock is currently held.") from exc

    def _release_lock(self, fd: int) -> None:
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(self._lock_path)
            except FileNotFoundError:
                pass

    def load_snapshot(self) -> ReleaseStoreSnapshot:
        if not self._path.is_file():
            raise StorageError("Release store file is not initialized.")
        try:
            raw = self._path.read_text(encoding="utf-8")
            return validate_release_store_snapshot(ReleaseStoreSnapshot.model_validate_json(raw))
        except ValidationError as exc:
            raise ReleaseError(
                "Persisted release store JSON failed validation.",
                code="RELEASE_STORE_CORRUPT",
            ) from exc

    def initialize(self, initial: ReleaseStoreSnapshot) -> ReleaseStoreSnapshot:
        fd = self._acquire_lock()
        try:
            if self._path.exists():
                raise StorageError("Release store already initialized.")
            validated = validate_release_store_snapshot(initial)
            self._atomic_write(validated.model_dump_json())
            return validated
        finally:
            self._release_lock(fd)

    def commit_snapshot(
        self,
        snapshot: ReleaseStoreSnapshot,
        *,
        expected_revision: int,
    ) -> ReleaseStoreSnapshot:
        fd = self._acquire_lock()
        try:
            current = self.load_snapshot()
            validated = validate_release_store_snapshot(snapshot)
            if validated.snapshot_digest == current.snapshot_digest:
                return current
            if expected_revision != current.revision:
                raise StaleRevisionError(
                    f"Release store revision conflict: expected {expected_revision}, "
                    f"actual {current.revision}."
                )
            if validated.revision != current.revision + 1:
                raise ReleaseError(
                    "Committed snapshot revision must increment by exactly 1.",
                    code="RELEASE_STORE_REVISION_INVALID",
                )
            validate_snapshot_transition(current, validated)
            self._atomic_write(validated.model_dump_json())
            return validated
        finally:
            self._release_lock(fd)

    def _atomic_write(self, content: str) -> None:
        tmp_fd, tmp_name = tempfile.mkstemp(dir=str(self._path.parent), suffix=".tmp")
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise

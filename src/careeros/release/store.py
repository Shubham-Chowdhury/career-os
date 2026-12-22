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
    sha256_bytes,
    verify_manifest_integrity,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope
from careeros.release.state_machine import ReleaseLifecycleRecord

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
        live = lv_lifecycle.deployment_record.live_verification_evidence
        if (
            not lv_lifecycle.deployment_record.deployment_identifier
            or live is None
            or live.site_http_status != 200
            or live.cv_http_status != 200
            or live.cv_live_sha256 != lv_lifecycle.candidate_binding.cv_pdf_digest
        ):
            raise ReleaseError(
                "last_verified_release_id lacks valid verified publication evidence.",
                code="LAST_VERIFIED_RELEASE_UNVERIFIED",
            )
    return validated


def commit_published_release(
    storage: ReleaseStorage,
    *,
    expected_store_revision: int,
    release_id: str,
    published_lifecycle: ReleaseLifecycleRecord,
    manifest: ReleaseManifestV2,
    updated_at: UtcDatetime,
) -> ReleaseStoreSnapshot:
    """Atomically record a verified PUBLISHED release and advance last_verified_release_id."""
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
    new_lifecycles = dict(current.lifecycles)
    new_lifecycles[release_id] = published_lifecycle
    new_manifests = dict(current.manifests)
    new_manifests[release_id] = manifest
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
        receipts=dict(current.receipts),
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

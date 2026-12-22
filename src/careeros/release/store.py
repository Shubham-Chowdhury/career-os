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
    ReleaseManifestV2,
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


def validate_release_store_snapshot(snapshot: ReleaseStoreSnapshot) -> ReleaseStoreSnapshot:
    """Validate digest integrity, manifests, lifecycle bindings, and cross-references."""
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

    if validated.pending_release_id and validated.pending_release_id not in validated.lifecycles:
        raise ReleaseError(
            "pending_release_id references unknown lifecycle.",
            code="RELEASE_STORE_REFERENCE_MISSING",
        )
    if (
        validated.last_verified_release_id
        and validated.last_verified_release_id not in validated.manifests
    ):
        raise ReleaseError(
            "last_verified_release_id references unknown manifest.",
            code="RELEASE_STORE_REFERENCE_MISSING",
        )
    return validated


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

"""Vault storage abstraction plus in-memory and atomic file-backed adapters (`MOD-03`)."""

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.change_detection import SyncState
from careeros.collectors.models import CollectionContinuationState
from careeros.errors import (
    KnowledgeValidationError,
    StaleRevisionError,
    StorageError,
    VaultUninitializedError,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot, migrate_snapshot_payload
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.vault.models import (
    ALLOWED_VAULT_WRITE_PATHS,
    VAULT_PATH_CHECKPOINT,
    VAULT_PATH_CONTINUATION,
    VAULT_PATH_EXECUTION_STATE,
    VAULT_PATH_KNOWLEDGE,
    VAULT_PATH_MANIFEST,
    VAULT_PATH_SYNC_STATE,
    ExecutionStateRecord,
    VaultRevisionHandle,
    VaultStateBundle,
    VaultStateManifest,
    migrate_vault_payload,
)


def _manifest_digest(manifest: VaultStateManifest) -> str:
    encoded = json.dumps(
        manifest.model_dump(mode="json", warnings="error"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def validate_vault_write_paths(paths: set[str] | frozenset[str]) -> None:
    """Reject any write path outside the explicitly permitted `state/*.json` allowlist."""
    disallowed = sorted(p for p in paths if p not in ALLOWED_VAULT_WRITE_PATHS)
    if disallowed:
        raise StorageError(f"Unapproved vault write path rejected: '{disallowed[0]}'.")


def decode_bundle_from_files(raw_files: dict[str, str]) -> VaultStateBundle:
    """Parse, migrate-check, and cross-validate a complete vault state bundle."""
    missing = [p for p in ALLOWED_VAULT_WRITE_PATHS if p not in raw_files]
    if missing:
        raise StorageError(f"Vault bundle missing required file: '{missing[0]}'.")

    parsed: dict[str, Any] = {}
    for path in ALLOWED_VAULT_WRITE_PATHS:
        try:
            loaded = json.loads(raw_files[path])
        except json.JSONDecodeError as exc:
            raise KnowledgeValidationError(f"Corrupt JSON in vault file '{path}'.") from exc
        if path == VAULT_PATH_KNOWLEDGE:
            if not isinstance(loaded, dict):
                raise KnowledgeValidationError(f"Vault file '{path}' must be a JSON object.")
            parsed[path] = migrate_snapshot_payload(loaded)
        elif path in (VAULT_PATH_SYNC_STATE, VAULT_PATH_CHECKPOINT):
            if not isinstance(loaded, dict):
                raise KnowledgeValidationError(f"Vault file '{path}' must be a JSON object.")
            parsed[path] = loaded
        else:
            parsed[path] = migrate_vault_payload(path, loaded)

    cont_raw = parsed[VAULT_PATH_CONTINUATION].get("continuation")
    try:
        continuation = (
            CollectionContinuationState.model_validate(cont_raw) if cont_raw is not None else None
        )
        return VaultStateBundle(
            knowledge=KnowledgeSnapshot.model_validate(parsed[VAULT_PATH_KNOWLEDGE]),
            sync_state=SyncState.model_validate(parsed[VAULT_PATH_SYNC_STATE]),
            continuation=continuation,
            checkpoint=SynchronisationCheckpoint.model_validate(parsed[VAULT_PATH_CHECKPOINT]),
            execution_state=ExecutionStateRecord.model_validate(parsed[VAULT_PATH_EXECUTION_STATE]),
            manifest=VaultStateManifest.model_validate(parsed[VAULT_PATH_MANIFEST]),
        )
    except ValidationError as exc:
        raise KnowledgeValidationError(
            "Vault state bundle failed schema or digest validation."
        ) from exc


class VaultStorage(Protocol):
    """Consistent revision-checked persistence interface for Career Vault state."""

    def load_bundle(self) -> tuple[VaultStateBundle, VaultRevisionHandle]:
        """Load and validate a cohesive VaultStateBundle and its revision handle."""
        ...

    def commit_bundle(
        self,
        bundle: VaultStateBundle,
        *,
        expected_revision: str,
    ) -> VaultRevisionHandle:
        """Atomically commit an updated VaultStateBundle iff revision matches."""
        ...


class InMemoryVaultStorage:
    """Deterministic in-memory VaultStorage adapter for mocked integration tests."""

    def __init__(self, initial_bundle: VaultStateBundle | None = None) -> None:
        self._files: dict[str, str] | None = (
            initial_bundle.all_files() if initial_bundle is not None else None
        )
        self._revision_counter: int = (
            initial_bundle.manifest.revision if initial_bundle is not None else 0
        )

    def load_bundle(self) -> tuple[VaultStateBundle, VaultRevisionHandle]:
        if self._files is None:
            raise VaultUninitializedError("Vault state is not initialized.")
        bundle = decode_bundle_from_files(self._files)
        return bundle, VaultRevisionHandle(
            revision_id=str(self._revision_counter),
            manifest_digest=_manifest_digest(bundle.manifest),
        )

    def commit_bundle(
        self,
        bundle: VaultStateBundle,
        *,
        expected_revision: str,
    ) -> VaultRevisionHandle:
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to commit.") from exc

        if self._files is None:
            if expected_revision != "0":
                raise StaleRevisionError(
                    f"Revision conflict: expected '{expected_revision}', vault uninitialized."
                )
            committed = validated.with_updated_manifest(
                revision=0, updated_at=validated.manifest.updated_at
            )
            self._files = committed.all_files()
            self._revision_counter = 0
            return VaultRevisionHandle(
                revision_id="0",
                manifest_digest=_manifest_digest(committed.manifest),
            )

        current_bundle, current_handle = self.load_bundle()
        if expected_revision != current_handle.revision_id:
            raise StaleRevisionError(
                f"Revision conflict: expected '{expected_revision}', "
                f"found '{current_handle.revision_id}'."
            )

        if validated.canonical_data_files() == current_bundle.canonical_data_files():
            return current_handle

        next_rev = self._revision_counter + 1
        committed = validated.with_updated_manifest(
            revision=next_rev, updated_at=validated.manifest.updated_at
        )
        new_files = committed.all_files()
        validate_vault_write_paths(set(new_files))
        self._files = new_files
        self._revision_counter = next_rev
        return VaultRevisionHandle(
            revision_id=str(next_rev),
            manifest_digest=_manifest_digest(committed.manifest),
        )


class FileVaultStorage:
    """Non-concurrent directory-backed VaultStorage fixture for isolated Linux CI tests."""

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir

    def _read_files(self) -> dict[str, str] | None:
        state_dir = self._root / "state"
        if not state_dir.exists() or not any(state_dir.iterdir()):
            return None
        raw_files: dict[str, str] = {}
        for rel_path in ALLOWED_VAULT_WRITE_PATHS:
            target = self._root / rel_path
            if not target.exists():
                raise StorageError(f"Vault bundle missing required file: '{rel_path}'.")
            try:
                raw_files[rel_path] = target.read_text(encoding="utf-8")
            except OSError as exc:
                raise StorageError(f"Failed to read vault file '{rel_path}'.") from exc
        return raw_files

    def load_bundle(self) -> tuple[VaultStateBundle, VaultRevisionHandle]:
        raw_files = self._read_files()
        if raw_files is None:
            raise VaultUninitializedError("Vault state is not initialized.")
        bundle = decode_bundle_from_files(raw_files)
        return bundle, VaultRevisionHandle(
            revision_id=str(bundle.manifest.revision),
            manifest_digest=_manifest_digest(bundle.manifest),
        )

    def commit_bundle(
        self,
        bundle: VaultStateBundle,
        *,
        expected_revision: str,
    ) -> VaultRevisionHandle:
        try:
            validated = VaultStateBundle.model_validate(
                bundle.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid vault bundle provided to commit.") from exc

        existing_files = self._read_files()
        if existing_files is None:
            if expected_revision != "0":
                raise StaleRevisionError(
                    f"Revision conflict: expected '{expected_revision}', vault uninitialized."
                )
            committed = validated.with_updated_manifest(
                revision=0, updated_at=validated.manifest.updated_at
            )
        else:
            current_bundle = decode_bundle_from_files(existing_files)
            if expected_revision != str(current_bundle.manifest.revision):
                raise StaleRevisionError(
                    f"Revision conflict: expected '{expected_revision}', "
                    f"found '{current_bundle.manifest.revision}'."
                )
            if validated.canonical_data_files() == current_bundle.canonical_data_files():
                return VaultRevisionHandle(
                    revision_id=str(current_bundle.manifest.revision),
                    manifest_digest=_manifest_digest(current_bundle.manifest),
                )
            committed = validated.with_updated_manifest(
                revision=current_bundle.manifest.revision + 1,
                updated_at=validated.manifest.updated_at,
            )

        files_to_write = committed.all_files()
        validate_vault_write_paths(set(files_to_write))
        ordered_paths = [p for p in sorted(files_to_write) if p != VAULT_PATH_MANIFEST]
        ordered_paths.append(VAULT_PATH_MANIFEST)
        for rel_path in ordered_paths:
            content = files_to_write[rel_path]
            dest = self._root / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=str(dest.parent), prefix=f".{dest.stem}_", suffix=".tmp"
            )
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(content)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_path, dest)
            except OSError as exc:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
                raise StorageError(f"Failed to persist vault file '{rel_path}'.") from exc

        return VaultRevisionHandle(
            revision_id=str(committed.manifest.revision),
            manifest_digest=_manifest_digest(committed.manifest),
        )

"""JSON storage interface and atomic filesystem implementation for hosted CI runners."""

import json
import os
import tempfile
from pathlib import Path
from typing import Protocol

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.errors import (
    KnowledgeValidationError,
    StaleRevisionError,
    StorageError,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot, migrate_snapshot_payload


class KnowledgeStorage(Protocol):
    """Abstract storage interface for loading and saving KnowledgeSnapshot."""

    def load(self) -> KnowledgeSnapshot:
        """Load and validate a KnowledgeSnapshot."""
        ...

    def save(
        self,
        snapshot: KnowledgeSnapshot,
        *,
        expected_revision: int | None = None,
    ) -> KnowledgeSnapshot:
        """Persist a KnowledgeSnapshot with optional conditional revision checking."""
        ...


class JsonFileKnowledgeStorage:
    """Atomic single-file JSON storage adapter for isolated Linux CI execution."""

    def __init__(self, path: Path) -> None:
        self._path = path

    @property
    def path(self) -> Path:
        """Return configured storage file path."""
        return self._path

    def load(self) -> KnowledgeSnapshot:
        """Load, migrate-check, and validate a KnowledgeSnapshot from JSON."""
        if not self._path.exists():
            raise StorageError(f"Knowledge store file does not exist: '{self._path.name}'.")
        try:
            raw_text = self._path.read_text(encoding="utf-8")
            raw_data = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            raise StorageError(f"Failed to read valid JSON from '{self._path.name}'.") from exc

        if not isinstance(raw_data, dict):
            raise KnowledgeValidationError("Snapshot JSON root must be a JSON object.")

        migrated = migrate_snapshot_payload(raw_data)
        try:
            return KnowledgeSnapshot.model_validate(migrated)
        except ValidationError as exc:
            first = exc.errors()[0]
            loc = ".".join(str(part) for part in first.get("loc", ()))
            detail = f"field '{loc}'" if loc else "snapshot"
            raise KnowledgeValidationError(f"Invalid snapshot data ({detail}).") from exc

    def save(
        self,
        snapshot: KnowledgeSnapshot,
        *,
        expected_revision: int | None = None,
    ) -> KnowledgeSnapshot:
        """Atomically persist a validated snapshot with revision & unchanged-content checks."""
        try:
            validated = KnowledgeSnapshot.model_validate(
                snapshot.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid snapshot provided to storage.save().") from exc
        snapshot = validated
        if self._path.exists():
            existing = self.load()
            if expected_revision is not None and existing.revision != expected_revision:
                raise StaleRevisionError(
                    f"Revision conflict: expected {expected_revision}, found {existing.revision}."
                )
            existing_payload = existing.canonical_payload(for_digest=False)
            incoming_payload = snapshot.canonical_payload(for_digest=False)
            existing_payload.pop("revision", None)
            incoming_payload.pop("revision", None)
            if existing_payload == incoming_payload:
                return existing
            next_revision = existing.revision + 1
        else:
            if expected_revision not in (None, 0):
                raise StaleRevisionError(
                    f"Revision conflict: expected {expected_revision}, but store does not exist."
                )
            next_revision = snapshot.revision

        persisted = snapshot.model_copy(update={"revision": next_revision})
        payload = persisted.canonical_json()

        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._path.parent),
            prefix=f".{self._path.stem}_",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self._path)
        except OSError as exc:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise StorageError(f"Failed to persist snapshot to '{self._path.name}'.") from exc

        return persisted

"""Versioned Career Vault storage contracts and manifest validation (`MOD-03`)."""

import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from pydantic import (
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticSerializationError

from careeros.change_detection import NonEmpty, SyncState
from careeros.collectors.models import CollectionContinuationState
from careeros.errors import KnowledgeValidationError, SchemaMigrationError
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.models.run import TriggerType

VAULT_SCHEMA_VERSION = "1.0.0"

VAULT_PATH_KNOWLEDGE = "state/knowledge_snapshot.json"
VAULT_PATH_SYNC_STATE = "state/repository_sync_state.json"
VAULT_PATH_CONTINUATION = "state/collection_continuation.json"
VAULT_PATH_CHECKPOINT = "state/synchronisation_checkpoint.json"
VAULT_PATH_EXECUTION_STATE = "state/execution_state.json"
VAULT_PATH_MANIFEST = "state/vault_manifest.json"
VAULT_CERTIFICATES_RAW_PREFIX = "certificates/raw/"

VAULT_DATA_PATHS: tuple[str, ...] = (
    VAULT_PATH_KNOWLEDGE,
    VAULT_PATH_SYNC_STATE,
    VAULT_PATH_CONTINUATION,
    VAULT_PATH_CHECKPOINT,
    VAULT_PATH_EXECUTION_STATE,
)

ALLOWED_VAULT_WRITE_PATHS: frozenset[str] = frozenset((*VAULT_DATA_PATHS, VAULT_PATH_MANIFEST))


def _sha256_text(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def migrate_vault_payload(path: str, payload: Any) -> dict[str, Any]:
    """Validate and migration-check a decoded vault JSON object."""
    if not isinstance(payload, dict):
        raise SchemaMigrationError(f"Vault file '{path}' must decode to a JSON object.")
    version = payload.get("schema_version")
    if version != VAULT_SCHEMA_VERSION:
        raise SchemaMigrationError(f"Unsupported vault schema_version in '{path}'.")
    return payload


class ExecutionStateRecord(StrictBaseModel):
    """Operational execution state persisted at `state/execution_state.json`."""

    schema_version: NonEmpty = VAULT_SCHEMA_VERSION
    run_id: StrictStr = Field(pattern=r"^run_[a-zA-Z0-9_-]{3,64}$")
    status: Literal["initialized", "idle", "partial", "completed", "failed"] = "initialized"
    last_trigger: TriggerType | None = None
    last_collection_completed_at: UtcDatetime | None = None
    pending_continuation: StrictBool = False
    inaccessible_node_ids: tuple[StrictStr, ...] = ()
    last_error_code: StrictStr | None = None
    updated_at: UtcDatetime

    @field_validator("schema_version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if value != VAULT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported execution_state schema_version: '{value}'.")
        return value


class VaultStateManifest(StrictBaseModel):
    """Integrity manifest binding all canonical vault state files to SHA-256 digests."""

    schema_version: NonEmpty = VAULT_SCHEMA_VERSION
    revision: StrictInt = Field(default=0, ge=0)
    file_digests: dict[StrictStr, Sha256Digest]
    updated_at: UtcDatetime

    @field_validator("schema_version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if value != VAULT_SCHEMA_VERSION:
            raise ValueError(f"Unsupported vault_manifest schema_version: '{value}'.")
        return value


class VaultRevisionHandle(StrictBaseModel):
    """Authoritative revision token (revision counter or immutable Git commit SHA)."""

    revision_id: NonEmpty
    manifest_digest: Sha256Digest


class VaultStateBundle(StrictBaseModel):
    """Cohesive, digest-verified bundle of all Career Vault canonical state files."""

    knowledge: KnowledgeSnapshot
    sync_state: SyncState
    continuation: CollectionContinuationState | None = None
    checkpoint: SynchronisationCheckpoint
    execution_state: ExecutionStateRecord
    manifest: VaultStateManifest

    def canonical_data_files(self) -> dict[str, str]:
        """Serialize all 5 data files to deterministic canonical JSON strings."""
        cont_payload: dict[str, Any] = {
            "schema_version": VAULT_SCHEMA_VERSION,
            "continuation": (
                self.continuation.model_dump(mode="json", warnings="error")
                if self.continuation is not None
                else None
            ),
        }
        return {
            VAULT_PATH_KNOWLEDGE: self.knowledge.canonical_json(),
            VAULT_PATH_SYNC_STATE: _canonical_json(
                self.sync_state.model_dump(mode="json", warnings="error")
            ),
            VAULT_PATH_CONTINUATION: _canonical_json(cont_payload),
            VAULT_PATH_CHECKPOINT: _canonical_json(
                self.checkpoint.model_dump(mode="json", warnings="error")
            ),
            VAULT_PATH_EXECUTION_STATE: _canonical_json(
                self.execution_state.model_dump(mode="json", warnings="error")
            ),
        }

    def compute_file_digests(self) -> dict[str, str]:
        """Compute SHA-256 digests for all 5 canonical data files."""
        return {path: _sha256_text(text) for path, text in self.canonical_data_files().items()}

    def all_files(self) -> dict[str, str]:
        """Return all 6 state files including `state/vault_manifest.json`."""
        files = self.canonical_data_files()
        files[VAULT_PATH_MANIFEST] = _canonical_json(
            self.manifest.model_dump(mode="json", warnings="error")
        )
        return files

    @model_validator(mode="after")
    def _verify_manifest_digests(self) -> "VaultStateBundle":
        expected = self.compute_file_digests()
        if self.manifest.file_digests != expected:
            raise ValueError("Vault manifest file_digests do not match canonical state payloads.")
        return self

    @classmethod
    def build_validated(
        cls,
        *,
        knowledge: KnowledgeSnapshot,
        sync_state: SyncState,
        continuation: CollectionContinuationState | None,
        checkpoint: SynchronisationCheckpoint,
        execution_state: ExecutionStateRecord,
        revision: int,
        updated_at: datetime,
    ) -> "VaultStateBundle":
        """Validate all components, compute manifest digests, and return a validated bundle."""
        try:
            k_val = KnowledgeSnapshot.model_validate(
                knowledge.model_dump(mode="python", warnings="error")
            )
            s_val = SyncState.model_validate(
                sync_state.model_dump(mode="python", warnings="error")
            )
            c_val = (
                CollectionContinuationState.model_validate(
                    continuation.model_dump(mode="python", warnings="error")
                )
                if continuation is not None
                else None
            )
            cp_val = SynchronisationCheckpoint.model_validate(
                checkpoint.model_dump(mode="python", warnings="error")
            )
            ex_val = ExecutionStateRecord.model_validate(
                execution_state.model_dump(mode="python", warnings="error")
            )
            cont_payload: dict[str, Any] = {
                "schema_version": VAULT_SCHEMA_VERSION,
                "continuation": (
                    c_val.model_dump(mode="json", warnings="error") if c_val is not None else None
                ),
            }
            digests = {
                VAULT_PATH_KNOWLEDGE: _sha256_text(k_val.canonical_json()),
                VAULT_PATH_SYNC_STATE: _sha256_text(
                    _canonical_json(s_val.model_dump(mode="json", warnings="error"))
                ),
                VAULT_PATH_CONTINUATION: _sha256_text(_canonical_json(cont_payload)),
                VAULT_PATH_CHECKPOINT: _sha256_text(
                    _canonical_json(cp_val.model_dump(mode="json", warnings="error"))
                ),
                VAULT_PATH_EXECUTION_STATE: _sha256_text(
                    _canonical_json(ex_val.model_dump(mode="json", warnings="error"))
                ),
            }
            manifest = VaultStateManifest(
                schema_version=VAULT_SCHEMA_VERSION,
                revision=revision,
                file_digests=digests,
                updated_at=updated_at,
            )
            return cls.model_validate(
                {
                    "knowledge": k_val,
                    "sync_state": s_val,
                    "continuation": c_val,
                    "checkpoint": cp_val,
                    "execution_state": ex_val,
                    "manifest": manifest,
                }
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Vault state bundle failed validation.") from exc

    def with_updated_manifest(self, *, revision: int, updated_at: datetime) -> "VaultStateBundle":
        """Return a new fully validated VaultStateBundle with recomputed manifest digests."""
        return self.build_validated(
            knowledge=self.knowledge,
            sync_state=self.sync_state,
            continuation=self.continuation,
            checkpoint=self.checkpoint,
            execution_state=self.execution_state,
            revision=revision,
            updated_at=updated_at,
        )

    @classmethod
    def empty(cls, *, now: datetime, run_id: str = "run_init_000") -> "VaultStateBundle":
        """Construct a fully validated initial empty vault state bundle."""
        return cls.build_validated(
            knowledge=KnowledgeSnapshot(),
            sync_state=SyncState(),
            continuation=None,
            checkpoint=SynchronisationCheckpoint(),
            execution_state=ExecutionStateRecord(
                run_id=run_id,
                status="initialized",
                updated_at=now,
            ),
            revision=0,
            updated_at=now,
        )

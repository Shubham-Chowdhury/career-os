"""Tests for snapshot validation, JSON storage, and change detection (REQ-DAT-001, REQ-NFR-003)."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from careeros.errors import (
    KnowledgeValidationError,
    SchemaMigrationError,
    StaleRevisionError,
    StorageError,
)
from careeros.knowledge import (
    JsonFileKnowledgeStorage,
    KnowledgeSnapshot,
    PrivacyClassification,
    ProvenanceSource,
    SynchronisationRun,
    compare_snapshots,
    export_json_schemas,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.diff import ChangeKind
from careeros.knowledge.snapshot import migrate_snapshot_payload

TS = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)


def test_snapshot_rejects_duplicate_ids_and_dangling_references() -> None:
    """REQ-DAT-001: Duplicate IDs and dangling references fail snapshot validation."""
    snap = build_synthetic_demo_snapshot()
    with pytest.raises(ValidationError, match="Duplicate entity ID"):
        KnowledgeSnapshot.model_validate(
            {
                **snap.model_dump(mode="python"),
                "skills": [snap.skills[0], snap.skills[0]],
            }
        )

    bad_proj = snap.projects[0].model_copy(update={"repo_ids": ["repo_nonexistent"]})
    with pytest.raises(ValidationError, match="Dangling reference"):
        KnowledgeSnapshot.model_validate(
            {
                **snap.model_dump(mode="python"),
                "projects": [bad_proj.model_dump(mode="python")],
            }
        )


def test_snapshot_canonical_digest_is_order_independent_and_excludes_sync_runs() -> None:
    """REQ-DAT-001: Reordered repositories yield identical digest; sync_runs excluded."""
    snap = build_synthetic_demo_snapshot()
    reordered = snap.model_copy(update={"repositories": list(reversed(snap.repositories))})
    assert snap.compute_digest() == reordered.compute_digest()

    with_run = snap.model_copy(
        update={
            "sync_runs": [
                SynchronisationRun(
                    id="run_volatile_01",
                    trigger="schedule",
                    started_at=TS,
                    status="completed",
                    provenance=ProvenanceSource.SYSTEM,
                    created_at=TS,
                    updated_at=TS,
                )
            ]
        }
    )
    assert snap.compute_digest() == with_run.compute_digest()


def test_storage_save_load_stale_revision_and_unchanged_detection(tmp_path: Path) -> None:
    """REQ-NFR-001: Atomic JSON storage handles revisions, missing/bad files, and no-op saves."""
    store_path = tmp_path / "vault.json"
    storage = JsonFileKnowledgeStorage(store_path)

    with pytest.raises(StorageError):
        storage.load()

    snap = build_synthetic_demo_snapshot()
    saved = storage.save(snap)
    assert saved.revision == 1
    loaded = storage.load()
    assert loaded.compute_digest() == snap.compute_digest()

    # Unchanged content does not bump revision
    saved_again = storage.save(snap, expected_revision=1)
    assert saved_again.revision == 1

    # Stale expected_revision is rejected
    with pytest.raises(StaleRevisionError):
        storage.save(snap, expected_revision=99)

    # Corrupt JSON fails without crashing
    store_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(StorageError):
        storage.load()

    # Non-object JSON fails KnowledgeValidationError
    store_path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(KnowledgeValidationError):
        storage.load()


def test_schema_export_and_migration_rejection() -> None:
    """TEST-020: Schema export works and unsupported versions fail without downgrade."""
    schemas = export_json_schemas()
    assert "KnowledgeSnapshot" in schemas
    assert "properties" in schemas["KnowledgeSnapshot"]

    with pytest.raises(SchemaMigrationError):
        migrate_snapshot_payload({"schema_version": "2.0.0"})
    with pytest.raises(SchemaMigrationError):
        migrate_snapshot_payload({"schema_version": "0.9.0"})


def test_change_detection_handles_partial_scans_archival_and_evidence_invalidation() -> None:
    """REQ-NFR-003: Diff detects archival, partial scans, and claim invalidation."""
    prev = build_synthetic_demo_snapshot()

    # Partial inventory missing proj_internal_grades does NOT mark it REMOVED
    partial_curr = prev.model_copy(
        update={
            "projects": [prev.projects[0]],
            "evidence": [
                e.model_copy(update={"source_digest": "sha256:" + "b" * 64})
                if e.id == "ev_synth_01"
                else e
                for e in prev.evidence
            ],
        }
    )
    partial_diff = compare_snapshots(prev, partial_curr, complete_inventory=False)
    by_id = {c.entity_id: c for c in partial_diff.changes}
    assert by_id["proj_internal_grades"].change == ChangeKind.MISSING_FROM_PARTIAL_SCAN
    assert partial_diff.invalidated_claim_ids == ["claim_synth_01"]

    # Complete inventory with archival & visibility change
    archived_curr = prev.model_copy(
        update={
            "projects": [
                prev.projects[0].model_copy(
                    update={"privacy_tier": PrivacyClassification.PRIVATE, "archived": True}
                ),
                prev.projects[1],
            ]
        }
    )
    full_diff = compare_snapshots(prev, archived_curr, complete_inventory=True)
    assert full_diff.visibility_changes == ["proj_telemetry"]
    full_by_id = {c.entity_id: c for c in full_diff.changes}
    assert full_by_id["proj_telemetry"].change == ChangeKind.ARCHIVED


def test_storage_revision_increment_missing_expected_revision_and_invalid_schema(
    tmp_path: Path,
) -> None:
    """Cover storage.path, missing-store revision mismatch, increment, and bad JSON."""
    store_path = tmp_path / "kb.json"
    storage = JsonFileKnowledgeStorage(store_path)
    assert storage.path == store_path

    snap = build_synthetic_demo_snapshot()
    with pytest.raises(StaleRevisionError):
        storage.save(snap, expected_revision=1)

    saved1 = storage.save(snap)
    assert saved1.revision == snap.revision

    # Modifying a real schema-defined entity field increments revision and persists cleanly
    updated_project = saved1.projects[0].model_copy(update={"title": "Updated Telemetry Pipeline"})
    updated = KnowledgeSnapshot.model_validate(
        {
            **saved1.model_dump(mode="python"),
            "projects": [updated_project, *saved1.projects[1:]],
        }
    )
    saved2 = storage.save(updated, expected_revision=saved1.revision)
    assert saved2.revision == saved1.revision + 1
    reloaded = storage.load()
    assert reloaded.projects[0].title == "Updated Telemetry Pipeline"

    # Defensive validation catches unvalidated model_copy mutations in save()
    bad_copy = saved2.model_copy(update={"projects": ["not-a-project"]})
    with pytest.raises(KnowledgeValidationError):
        storage.save(bad_copy)

    # Invalid snapshot fields on load raise KnowledgeValidationError
    store_path.write_text('{"schema_version": "1.0.0", "unknown": true}', encoding="utf-8")
    with pytest.raises(KnowledgeValidationError):
        storage.load()


def test_storage_non_dict_root_and_atomic_write_oserror_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover non-object JSON root on load and temp-file cleanup on OSError during save."""
    import os

    store_path = tmp_path / "kb_err.json"
    storage = JsonFileKnowledgeStorage(store_path)

    store_path.write_text("[]", encoding="utf-8")
    with pytest.raises(KnowledgeValidationError):
        storage.load()

    snap = build_synthetic_demo_snapshot()

    def _fail_replace(src: object, dst: object) -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr(os, "replace", _fail_replace)
    clean_path = tmp_path / "kb_fail.json"
    clean_storage = JsonFileKnowledgeStorage(clean_path)
    with pytest.raises(StorageError):
        clean_storage.save(snap)
    assert list(tmp_path.glob("*.tmp")) == []


def test_f020_privacy_canary_not_leaked_in_serialization_errors_or_warnings(
    tmp_path: Path,
) -> None:
    """F-020: Serialization errors emit 0 warnings, hide canary values, and preserve store."""
    import warnings

    store_path = tmp_path / "kb_canary.json"
    storage = JsonFileKnowledgeStorage(store_path)
    snap = build_synthetic_demo_snapshot()
    saved = storage.save(snap)

    canary = "SYNTHETIC_CANARY_PII_DO_NOT_LEAK_777"
    corrupted = saved.model_copy(update={"projects": [canary]})

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(KnowledgeValidationError) as exc_info:
            storage.save(corrupted)

    assert caught == []
    assert canary not in str(exc_info.value)
    assert canary not in exc_info.value.message
    reloaded = storage.load()
    assert reloaded.compute_digest() == saved.compute_digest()

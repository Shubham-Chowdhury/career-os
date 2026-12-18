"""Tests for CareerOS Knowledge Base CLI commands (REQ-CON-001, REQ-NFR-002)."""

import io
import json
from pathlib import Path

from careeros.cli import main
from careeros.knowledge import JsonFileKnowledgeStorage
from careeros.knowledge.demo import build_synthetic_demo_snapshot


def test_cli_knowledge_demo_outputs_valid_public_projection_without_private_leaks() -> None:
    """CLI knowledge demo builds snapshot, detects diff, and excludes private/confidential data."""
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(["knowledge", "demo"], stdout=out, stderr=err)
    assert exit_code == 0
    raw = out.getvalue()
    payload = json.loads(raw)
    assert payload["status"] == "ok"
    assert payload["synthetic_demo"] is True
    assert payload["digest_changed"] is True
    assert payload["visibility_changes"] == ["proj_telemetry"]
    assert "proj_internal_grades" not in raw
    assert "SYNTH-STU-999" not in raw
    assert "alex.synth@example.invalid" not in raw


def test_cli_knowledge_validate_and_inspect_with_temp_store(tmp_path: Path) -> None:
    """CLI knowledge validate and inspect read a hosted temp JSON file cleanly."""
    store_path = tmp_path / "demo_vault.json"
    storage = JsonFileKnowledgeStorage(store_path)
    storage.save(build_synthetic_demo_snapshot())

    out_val = io.StringIO()
    assert main(["knowledge", "validate", "--input", str(store_path)], stdout=out_val) == 0
    val_data = json.loads(out_val.getvalue())
    assert val_data["status"] == "valid"
    assert val_data["digest"].startswith("sha256:")

    out_insp = io.StringIO()
    assert main(["knowledge", "inspect", "--input", str(store_path)], stdout=out_insp) == 0
    insp_data = json.loads(out_insp.getvalue())
    assert insp_data["entity_counts"]["projects"] == 2


def test_cli_knowledge_export_schemas() -> None:
    """CLI knowledge export-schemas outputs KnowledgeSnapshot JSON Schema."""
    out = io.StringIO()
    assert main(["knowledge", "export-schemas"], stdout=out) == 0
    schemas = json.loads(out.getvalue())
    assert "KnowledgeSnapshot" in schemas


def test_cli_knowledge_missing_file_returns_nonzero_storage_error(tmp_path: Path) -> None:
    """CLI knowledge validate fails cleanly on missing file."""
    missing = tmp_path / "does_not_exist.json"
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(["knowledge", "validate", "--input", str(missing)], stdout=out, stderr=err)
    assert exit_code == 2
    payload = json.loads(out.getvalue())
    assert payload["error_code"] == "STORAGE_ERROR"

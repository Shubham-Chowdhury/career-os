"""Tests for CareerOS CLI entry point (REQ-CON-001, REQ-NFR-002)."""

import io
import json

import pytest

from careeros import __version__
from careeros.cli import main


def test_cli_help_succeeds_into_injected_stdout() -> None:
    """CLI --help exits 0 and writes usage to injected stdout."""
    out = io.StringIO()
    err = io.StringIO()
    assert main(["--help"], stdout=out, stderr=err) == 0
    assert "careeros" in out.getvalue()
    assert err.getvalue() == ""


def test_cli_version_outputs_package_version_into_injected_stdout() -> None:
    """CLI --version outputs current package version to injected stdout and exits 0."""
    out = io.StringIO()
    err = io.StringIO()
    assert main(["--version"], stdout=out, stderr=err) == 0
    assert __version__ in out.getvalue()


def test_cli_check_due_valid_json_output() -> None:
    """CLI check-due returns valid structured RunResult JSON."""
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(
        [
            "check-due",
            "--now",
            "2026-12-17T02:00:00Z",
            "--last-reconciled",
            "2026-12-07T02:00:00Z",
            "--run-id",
            "run_test_001",
        ],
        stdout=out,
        stderr=err,
    )
    assert exit_code == 0
    payload = json.loads(out.getvalue())
    assert payload["status"] == "evaluated"
    assert payload["run_id"] == "run_test_001"
    assert payload["reconciliation_due"] is True
    assert payload["reason"] == "interval_elapsed"
    assert payload["elapsed_hours"] == 240.0


def test_cli_invalid_naive_timestamp_returns_nonzero_and_json_error() -> None:
    """CLI rejects naive timestamp with non-zero exit and structured error."""
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(["check-due", "--now", "2026-12-17T02:00:00"], stdout=out, stderr=err)
    assert exit_code == 2
    payload = json.loads(out.getvalue())
    assert payload["status"] == "error"
    assert payload["error_code"] == "INPUT_VALIDATION_ERROR"


def test_cli_invalid_run_id_returns_input_validation_error() -> None:
    """CLI rejects malformed --run-id with exit code 2 and INPUT_VALIDATION_ERROR."""
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(
        ["check-due", "--now", "2026-12-17T02:00:00Z", "--run-id", "bad"],
        stdout=out,
        stderr=err,
    )
    assert exit_code == 2
    payload = json.loads(out.getvalue())
    assert payload["error_code"] == "INPUT_VALIDATION_ERROR"


def test_cli_privacy_canary_not_echoed_on_malformed_json() -> None:
    """REQ-NFR-002: Sensitive marker in malformed input is never echoed in logs/errors."""
    canary = "CANARY_SECRET_999111"
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(
        [
            "check-due",
            "--now",
            "2026-12-17T02:00:00Z",
            "--checkpoint-json",
            f'{{"unexpected_secret": "{canary}"}}',
        ],
        stdout=out,
        stderr=err,
    )
    assert exit_code == 2
    assert canary not in out.getvalue()
    assert canary not in err.getvalue()


def test_cli_unexpected_exception_returns_generic_message(monkeypatch: pytest.MonkeyPatch) -> None:
    """REQ-NFR-002: Raw exception messages and tracebacks are never exposed to CLI user."""

    def _boom(**_: object) -> object:
        raise RuntimeError("INTERNAL_SENSITIVE_DETAIL_XYZ")

    monkeypatch.setattr("careeros.cli.evaluate_reconciliation_due", _boom)
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(["check-due", "--now", "2026-12-17T02:00:00Z"], stdout=out, stderr=err)
    assert exit_code == 1
    assert "INTERNAL_SENSITIVE_DETAIL_XYZ" not in out.getvalue()
    assert "INTERNAL_SENSITIVE_DETAIL_XYZ" not in err.getvalue()
    assert "Traceback" not in out.getvalue()
    assert "Traceback" not in err.getvalue()
    payload = json.loads(out.getvalue())
    assert payload["error_code"] == "EXECUTION_ERROR"


def test_cli_unsupported_mode_rejected_without_leaking_secrets() -> None:
    """CLI rejects publish mode in Phase 2 (even with --preview) and emits no secrets."""
    out = io.StringIO()
    err = io.StringIO()
    exit_code = main(
        ["check-due", "--now", "2026-12-17T02:00:00Z", "--preview", "--mode", "publish"],
        stdout=out,
        stderr=err,
    )
    assert exit_code == 2
    payload = json.loads(out.getvalue())
    assert payload["error_code"] == "UNSUPPORTED_OPERATION"
    assert "TOKEN" not in out.getvalue()
    assert "KEY" not in out.getvalue()

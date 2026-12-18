"""Tests for CareerOS typed data contracts (TEST-004, REQ-DAT-001)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from careeros.models import (
    EvaluationStatus,
    ReasonCode,
    RunResult,
    SynchronisationCheckpoint,
    TriggerType,
)


def test_valid_checkpoint_and_json_roundtrip() -> None:
    """TEST-004: Valid checkpoint serialises and deserialises cleanly."""
    ts = datetime(2026, 12, 7, 2, 0, 0, tzinfo=UTC)
    checkpoint = SynchronisationCheckpoint(
        last_attempted_execution=ts,
        last_successful_full_reconciliation=ts,
        last_verified_working_release="rel_20261207_020000",
    )
    raw_json = checkpoint.model_dump_json()
    restored = SynchronisationCheckpoint.model_validate_json(raw_json)
    assert restored == checkpoint


def test_invalid_naive_timestamp_rejected() -> None:
    """TEST-004: Timezone-naive timestamps are rejected by UtcDatetime."""
    with pytest.raises(ValidationError):
        SynchronisationCheckpoint(
            last_successful_full_reconciliation=datetime(2026, 12, 7, 2, 0, 0)
        )


def test_offset_timestamp_normalised_to_utc() -> None:
    """TEST-004: Non-UTC aware offsets are normalised to UTC."""
    plus_five = timezone(timedelta(hours=5))
    checkpoint = SynchronisationCheckpoint(
        last_successful_full_reconciliation=datetime(2026, 12, 7, 7, 0, 0, tzinfo=plus_five)
    )
    assert checkpoint.last_successful_full_reconciliation == datetime(
        2026, 12, 7, 2, 0, 0, tzinfo=UTC
    )


def test_unknown_fields_forbidden() -> None:
    """TEST-004: Extra unexpected fields are strictly rejected."""
    with pytest.raises(ValidationError):
        SynchronisationCheckpoint.model_validate({"unexpected_field": "nope"})


@pytest.mark.parametrize("bad_version", ["v1", "0.9.0", "2.0.0", "1.1.0", ""])
def test_unsupported_and_malformed_schema_version_rejected(bad_version: str) -> None:
    """TEST-004: Syntactically valid unsupported and malformed versions are rejected."""
    with pytest.raises(ValidationError):
        SynchronisationCheckpoint(schema_version=bad_version)
    with pytest.raises(ValidationError):
        RunResult.model_validate(
            {
                "schema_version": bad_version,
                "run_id": "run_001",
                "trigger": TriggerType.SCHEDULE,
                "evaluated_at": datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
                "reconciliation_due": True,
                "reason": ReasonCode.FIRST_EXECUTION,
                "checkpoint": {},
            }
        )


@pytest.mark.parametrize("bad_release", ["", "bad", "123_abc", "rel_!invalid"])
def test_invalid_release_identifier_rejected(bad_release: str) -> None:
    """TEST-004: Empty or malformed release identifiers are rejected."""
    with pytest.raises(ValidationError):
        SynchronisationCheckpoint(pending_candidate_release=bad_release)


@pytest.mark.parametrize("bad_elapsed", [float("nan"), float("inf"), float("-inf"), True, "240"])
def test_non_finite_and_invalid_elapsed_hours_rejected(bad_elapsed: object) -> None:
    """TEST-004: Non-finite floats, bools, and numeric strings are rejected."""
    with pytest.raises(ValidationError):
        RunResult.model_validate(
            {
                "run_id": "run_001",
                "trigger": TriggerType.SCHEDULE,
                "evaluated_at": datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
                "reconciliation_due": True,
                "reason": ReasonCode.INTERVAL_ELAPSED,
                "elapsed_hours": bad_elapsed,
                "checkpoint": {},
            }
        )


def test_invalid_run_result_status_rejected() -> None:
    """TEST-004: Invalid enum status on RunResult is rejected."""
    with pytest.raises(ValidationError):
        RunResult.model_validate(
            {
                "run_id": "run_001",
                "trigger": TriggerType.SCHEDULE,
                "evaluated_at": datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
                "reconciliation_due": True,
                "reason": ReasonCode.FIRST_EXECUTION,
                "checkpoint": {},
                "status": "unknown_status",
            }
        )


def test_run_result_roundtrip() -> None:
    """TEST-004: RunResult serialises and validates round-trip."""
    result = RunResult(
        run_id="run_20261217T020000Z",
        trigger=TriggerType.SCHEDULE,
        evaluated_at=datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
        reconciliation_due=False,
        reason=ReasonCode.INTERVAL_NOT_ELAPSED,
        elapsed_hours=120.0,
        checkpoint=SynchronisationCheckpoint(),
        status=EvaluationStatus.EVALUATED,
    )
    assert RunResult.model_validate_json(result.model_dump_json()) == result

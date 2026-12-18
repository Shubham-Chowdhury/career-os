"""Tests for 240-hour deterministic scheduling (TEST-022..TEST-032, REQ-CON-007)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from careeros.errors import ConfigValidationError, InputValidationError, InvalidCheckpointError
from careeros.models import ReasonCode, SynchronisationCheckpoint, TriggerType
from careeros.scheduling import evaluate_reconciliation_due


def test_first_execution_is_due() -> None:
    """TEST-030: First-ever execution (no prior reconciliation) is due."""
    now = datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC)
    result = evaluate_reconciliation_due(now=now, checkpoint=SynchronisationCheckpoint())
    assert result.reconciliation_due is True
    assert result.reason == ReasonCode.FIRST_EXECUTION
    assert result.elapsed_hours is None


def test_239_hours_59_minutes_not_due() -> None:
    """TEST-022: 239h 59m elapsed is not due."""
    last = datetime(2026, 12, 7, 2, 0, 0, tzinfo=UTC)
    now = last + timedelta(hours=239, minutes=59)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    result = evaluate_reconciliation_due(now=now, checkpoint=cp)
    assert result.reconciliation_due is False
    assert result.reason == ReasonCode.INTERVAL_NOT_ELAPSED
    assert result.elapsed_hours == pytest.approx(239 + 59 / 60, rel=1e-6)


def test_exactly_240_hours_is_due() -> None:
    """TEST-023: Exactly 240 elapsed hours is due."""
    last = datetime(2026, 12, 7, 2, 0, 0, tzinfo=UTC)
    now = last + timedelta(hours=240)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    result = evaluate_reconciliation_due(now=now, checkpoint=cp)
    assert result.reconciliation_due is True
    assert result.reason == ReasonCode.INTERVAL_ELAPSED
    assert result.elapsed_hours == 240.0


def test_delayed_execution_above_240_hours_is_due() -> None:
    """TEST-024: Delayed execution (> 240h) triggers one due reconciliation."""
    last = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    now = last + timedelta(hours=265)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    result = evaluate_reconciliation_due(now=now, checkpoint=cp)
    assert result.reconciliation_due is True
    assert result.reason == ReasonCode.INTERVAL_ELAPSED
    assert result.elapsed_hours == 265.0


def test_month_boundary_uses_elapsed_hours_not_calendar_days() -> None:
    """TEST-025: 240h across Jan 28 -> Feb 7 triggers accurately."""
    last = datetime(2026, 1, 28, 12, 0, 0, tzinfo=UTC)
    now = datetime(2026, 2, 7, 12, 0, 0, tzinfo=UTC)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    result = evaluate_reconciliation_due(now=now, checkpoint=cp)
    assert result.reconciliation_due is True
    assert result.elapsed_hours == 240.0


def test_leap_year_boundary_respects_exact_240_hours() -> None:
    """TEST-026: 240h across Feb 29, 2028 leap day triggers on Mar 5, not Mar 6."""
    last = datetime(2028, 2, 24, 0, 0, 0, tzinfo=UTC)
    now_not_due = datetime(2028, 3, 4, 23, 59, 0, tzinfo=UTC)
    now_due = datetime(2028, 3, 5, 0, 0, 0, tzinfo=UTC)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)

    assert evaluate_reconciliation_due(now=now_not_due, checkpoint=cp).reconciliation_due is False
    assert evaluate_reconciliation_due(now=now_due, checkpoint=cp).reconciliation_due is True


def test_equivalent_timezone_offsets_produce_identical_result() -> None:
    """REQ-CON-007: Different offsets representing the same instant match UTC."""
    plus_five_thirty = timezone(timedelta(hours=5, minutes=30))
    last_utc = datetime(2026, 12, 7, 2, 0, 0, tzinfo=UTC)
    now_local = datetime(2026, 12, 17, 7, 30, 0, tzinfo=plus_five_thirty)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last_utc)
    result = evaluate_reconciliation_due(now=now_local, checkpoint=cp)
    assert result.reconciliation_due is True
    assert result.elapsed_hours == 240.0


def test_naive_now_timestamp_rejected() -> None:
    """REQ-CON-007: Timezone-naive evaluation timestamp raises InputValidationError."""
    with pytest.raises(InputValidationError):
        evaluate_reconciliation_due(
            now=datetime(2026, 12, 17, 2, 0, 0),
            checkpoint=SynchronisationCheckpoint(),
        )


def test_future_checkpoint_rejected() -> None:
    """TEST-027: Checkpoint in the future relative to now raises InvalidCheckpointError."""
    now = datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC)
    future = now + timedelta(minutes=1)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=future)
    with pytest.raises(InvalidCheckpointError):
        evaluate_reconciliation_due(now=now, checkpoint=cp)


def test_manual_preview_bypasses_interval_without_mutating_checkpoint() -> None:
    """REQ-CON-007: Manual preview runs when < 240h and leaves checkpoint intact."""
    last = datetime(2026, 12, 16, 2, 0, 0, tzinfo=UTC)
    now = datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    result = evaluate_reconciliation_due(
        now=now,
        checkpoint=cp,
        trigger=TriggerType.MANUAL_PREVIEW,
    )
    assert result.reconciliation_due is True
    assert result.reason == ReasonCode.MANUAL_PREVIEW
    assert result.checkpoint.last_successful_full_reconciliation == last


def test_repeated_identical_input_is_deterministic() -> None:
    """TEST-032: Repeated identical inputs yield identical RunResult."""
    now = datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC)
    last = datetime(2026, 12, 7, 2, 0, 0, tzinfo=UTC)
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last)
    first = evaluate_reconciliation_due(now=now, checkpoint=cp)
    second = evaluate_reconciliation_due(now=now, checkpoint=cp)
    assert first == second


@pytest.mark.parametrize("bad_interval", [0, -1, 8761, True, 240.0])
def test_invalid_interval_rejected(bad_interval: object) -> None:
    """REQ-CON-007: Invalid or bool/float intervals raise ConfigValidationError."""
    with pytest.raises(ConfigValidationError):
        evaluate_reconciliation_due(
            now=datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
            checkpoint=SynchronisationCheckpoint(),
            interval_hours=bad_interval,  # type: ignore[arg-type]
        )


def test_raw_string_trigger_rejected() -> None:
    """REQ-DAT-001: Raw string trigger bypassing TriggerType enum is rejected."""
    with pytest.raises(InputValidationError):
        evaluate_reconciliation_due(
            now=datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC),
            checkpoint=SynchronisationCheckpoint(),
            trigger="schedule",  # type: ignore[arg-type]
        )


def test_explicit_production_run_id_accepted_and_invalid_rejected() -> None:
    """REQ-NFR-004: Explicit controller run_id accepted; malformed run_id rejected."""
    now = datetime(2026, 12, 17, 2, 0, 0, tzinfo=UTC)
    ok = evaluate_reconciliation_due(
        now=now,
        checkpoint=SynchronisationCheckpoint(),
        run_id="run_gh_987654_1",
    )
    assert ok.run_id == "run_gh_987654_1"

    with pytest.raises(InputValidationError):
        evaluate_reconciliation_due(
            now=now,
            checkpoint=SynchronisationCheckpoint(),
            run_id="",
        )

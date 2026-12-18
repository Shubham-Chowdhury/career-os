"""Deterministic, pure-function 240-hour reconciliation scheduling engine.

Distinction of scheduling & execution semantics:
A. Automatic reconciliation being due (evaluated here via elapsed UTC hours).
B. Manual preview being permitted (evaluated here without mutating checkpoints).
C. Reconciliation actually executing (handled by future Phase 3+ controller).
D. Successful reconciliation being persisted (handled by future vault state writer).

Note on run_id:
When run_id is omitted, this evaluator generates a deterministic synthetic ID
(`run_YYYYMMDDTHHMMSSZ`) suitable for repeatable evaluation tests. Production
executions MUST supply an explicit unique execution ID from the controller
(e.g., incorporating GitHub workflow run ID and attempt).
"""

from datetime import UTC, datetime, timedelta

from pydantic import ValidationError

from careeros.errors import ConfigValidationError, InputValidationError, InvalidCheckpointError
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import (
    DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    MAX_RECONCILIATION_INTERVAL_HOURS,
    MIN_RECONCILIATION_INTERVAL_HOURS,
    SCHEMA_VERSION,
)
from careeros.models.run import EvaluationStatus, ReasonCode, RunResult, TriggerType


def _normalise_utc(dt: datetime, field_name: str) -> datetime:
    if not isinstance(dt, datetime):
        raise InputValidationError(f"'{field_name}' must be a datetime instance.")
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise InputValidationError(
            f"'{field_name}' must be timezone-aware; naive datetimes are rejected."
        )
    return dt.astimezone(UTC)


def _check_not_future(dt: datetime | None, field_name: str, now_utc: datetime) -> datetime | None:
    if dt is None:
        return None
    dt_utc = _normalise_utc(dt, field_name)
    if (now_utc - dt_utc).total_seconds() < 0:
        raise InvalidCheckpointError(
            f"{field_name} is in the future relative to evaluation time."
        )
    return dt_utc


def evaluate_reconciliation_due(
    *,
    now: datetime,
    checkpoint: SynchronisationCheckpoint,
    interval_hours: int = DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    trigger: TriggerType = TriggerType.SCHEDULE,
    run_id: str | None = None,
) -> RunResult:
    """Evaluate whether a full reconciliation is due using UTC elapsed hours.

    Strictly pure: no network access, no filesystem writes, no API calls, and no
    reliance on system clock time. Does not execute reconciliation or mutate state.
    """
    if isinstance(interval_hours, bool) or not isinstance(interval_hours, int):
        raise ConfigValidationError("reconciliation_interval_hours must be an integer.")
    if (
        interval_hours < MIN_RECONCILIATION_INTERVAL_HOURS
        or interval_hours > MAX_RECONCILIATION_INTERVAL_HOURS
    ):
        raise ConfigValidationError(
            f"reconciliation_interval_hours must be between "
            f"{MIN_RECONCILIATION_INTERVAL_HOURS} and {MAX_RECONCILIATION_INTERVAL_HOURS}."
        )
    if not isinstance(trigger, TriggerType):
        raise InputValidationError("trigger must be a valid TriggerType member.")

    now_utc = _normalise_utc(now, "now")
    resolved_run_id = run_id if run_id is not None else f"run_{now_utc.strftime('%Y%m%dT%H%M%SZ')}"

    _check_not_future(checkpoint.last_attempted_execution, "last_attempted_execution", now_utc)
    _check_not_future(
        checkpoint.last_successful_publication, "last_successful_publication", now_utc
    )
    last_utc = _check_not_future(
        checkpoint.last_successful_full_reconciliation,
        "last_successful_full_reconciliation",
        now_utc,
    )

    elapsed_hours: float | None = None
    if last_utc is not None:
        elapsed = now_utc - last_utc
        elapsed_hours = round(elapsed.total_seconds() / 3600.0, 6)

    if trigger == TriggerType.MANUAL_PREVIEW:
        reconciliation_due = True
        reason = ReasonCode.MANUAL_PREVIEW
    elif last_utc is None:
        reconciliation_due = True
        reason = ReasonCode.FIRST_EXECUTION
    else:
        reconciliation_due = (now_utc - last_utc) >= timedelta(hours=interval_hours)
        reason = (
            ReasonCode.INTERVAL_ELAPSED if reconciliation_due else ReasonCode.INTERVAL_NOT_ELAPSED
        )

    try:
        return RunResult(
            schema_version=SCHEMA_VERSION,
            run_id=resolved_run_id,
            trigger=trigger,
            evaluated_at=now_utc,
            reconciliation_due=reconciliation_due,
            reason=reason,
            elapsed_hours=elapsed_hours,
            checkpoint=checkpoint,
            status=EvaluationStatus.EVALUATED,
        )
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(part) for part in first.get("loc", ()))
        detail = f"field '{loc}'" if loc else "scheduling parameter"
        raise InputValidationError(f"Invalid scheduling parameter ({detail}).") from exc

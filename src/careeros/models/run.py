"""Scheduling evaluation and run result contracts."""

from enum import StrEnum

from pydantic import Field

from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import (
    SCHEMA_VERSION,
    FiniteNonNegativeFloat,
    StrictBaseModel,
    SupportedSchemaVersion,
    UtcDatetime,
)


class TriggerType(StrEnum):
    """Supported execution triggers for scheduling evaluation."""

    SCHEDULE = "schedule"
    MANUAL_PREVIEW = "manual_preview"
    WORKFLOW_DISPATCH = "workflow_dispatch"


class EvaluationStatus(StrEnum):
    """Outcome status of a scheduling evaluation."""

    EVALUATED = "evaluated"
    ERROR = "error"


class ReasonCode(StrEnum):
    """Deterministic reason code explaining the scheduling decision."""

    FIRST_EXECUTION = "first_execution"
    INTERVAL_ELAPSED = "interval_elapsed"
    INTERVAL_NOT_ELAPSED = "interval_not_elapsed"
    MANUAL_PREVIEW = "manual_preview"
    INVALID_CHECKPOINT = "invalid_checkpoint"
    INVALID_INPUT = "invalid_input"
    UNSUPPORTED_MODE = "unsupported_mode"


class RunResult(StrictBaseModel):
    """Structured output contract for a CareerOS scheduling evaluation."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    run_id: str = Field(pattern=r"^run_[a-zA-Z0-9_-]{3,64}$")
    trigger: TriggerType
    evaluated_at: UtcDatetime
    reconciliation_due: bool
    reason: ReasonCode
    elapsed_hours: FiniteNonNegativeFloat | None = None
    checkpoint: SynchronisationCheckpoint
    status: EvaluationStatus = EvaluationStatus.EVALUATED
    error_code: str | None = None
    error_message: str | None = None

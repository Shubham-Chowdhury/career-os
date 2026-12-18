"""Typed Pydantic v2 data contracts for CareerOS."""

from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import SCHEMA_VERSION, StrictBaseModel, UtcDatetime
from careeros.models.run import EvaluationStatus, ReasonCode, RunResult, TriggerType

__all__ = [
    "EvaluationStatus",
    "ReasonCode",
    "RunResult",
    "SCHEMA_VERSION",
    "StrictBaseModel",
    "SynchronisationCheckpoint",
    "TriggerType",
    "UtcDatetime",
]

"""Strict typed contracts for automated scheduling and pipeline coordination (`T-703`)."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.errors import InputValidationError
from careeros.models.common import (
    DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    MAX_RECONCILIATION_INTERVAL_HOURS,
    MIN_RECONCILIATION_INTERVAL_HOURS,
    StrictBaseModel,
    UtcDatetime,
)
from careeros.models.run import RunResult, TriggerType
from careeros.release.models import ReleaseState

_DIGITS_RE = re.compile(r"^[0-9]{1,24}$")
_RUN_ID_PATTERN = r"^run_[a-zA-Z0-9_-]{3,64}$"


class PipelineMode(StrEnum):
    """Supported manual and scheduled workflow execution modes."""

    PREVIEW = "preview"
    RECONCILE_ONLY = "reconcile_only"
    APPROVE = "approve"
    PUBLISH = "publish"
    ROLLBACK = "rollback"


class PipelineAction(StrEnum):
    """Explicit controller decision/outcome states (distinct from execution completion)."""

    NOT_DUE = "not_due"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    CONTINUATION_REQUIRED = "continuation_required"
    AWAITING_APPROVAL = "awaiting_approval"
    RESUME_DEPLOYMENT = "resume_deployment"
    RECOVERY_REQUIRED = "recovery_required"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"


class PipelineRequest(StrictBaseModel):
    """Validated request describing a scheduled or manual pipeline invocation."""

    run_id: StrictStr = Field(pattern=_RUN_ID_PATTERN)
    mode: PipelineMode = PipelineMode.PREVIEW
    trigger: TriggerType = TriggerType.MANUAL_PREVIEW
    now: UtcDatetime
    interval_hours: StrictInt = Field(
        default=DEFAULT_RECONCILIATION_INTERVAL_HOURS,
        ge=MIN_RECONCILIATION_INTERVAL_HOURS,
        le=MAX_RECONCILIATION_INTERVAL_HOURS,
    )
    target_release_id: StrictStr | None = Field(default=None, max_length=128)
    for_production: StrictBool = True


class PipelineEligibility(StrictBaseModel):
    """Pure eligibility evaluation reusing `evaluate_reconciliation_due()`."""

    run_id: StrictStr = Field(pattern=_RUN_ID_PATTERN)
    mode: PipelineMode
    trigger: TriggerType
    scheduling: RunResult
    action: PipelineAction
    expensive_processing_required: StrictBool
    reason_code: StrictStr
    pending_continuation: StrictBool = False
    recovery_required: StrictBool = False
    pending_release_state: ReleaseState | None = None
    has_last_verified_release: StrictBool = False


class PipelineExecutionReport(StrictBaseModel):
    """Sanitized, privacy-safe report describing a pipeline evaluation or execution."""

    run_id: StrictStr = Field(pattern=_RUN_ID_PATTERN)
    mode: PipelineMode
    trigger: TriggerType
    evaluated_at: UtcDatetime
    action: PipelineAction
    status: Literal["completed", "skipped", "blocked", "failed"]
    reason_code: StrictStr
    expensive_processing_executed: StrictBool = False
    checkpoint_advanced: StrictBool = False
    reconciliation_complete: StrictBool = False
    release_id: StrictStr | None = None
    last_verified_release_id: StrictStr | None = None
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    production_publishing_enabled: StrictBool = False
    summary: dict[StrictStr, StrictStr | StrictBool | StrictInt | None] = Field(
        default_factory=dict
    )


def build_github_run_id(github_run_id: str, github_run_attempt: str) -> str:
    """Build an explicit unique execution ID from GitHub Actions run ID and attempt."""
    rid = github_run_id.strip()
    attempt = github_run_attempt.strip()
    if not _DIGITS_RE.fullmatch(rid) or not _DIGITS_RE.fullmatch(attempt):
        raise InputValidationError(
            "github_run_id and github_run_attempt must be non-empty numeric strings."
        )
    return f"run_gh_{rid}_{attempt}"

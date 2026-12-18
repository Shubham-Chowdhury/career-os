"""Runtime configuration contract for CareerOS."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, StrictBool, StrictInt, ValidationError, model_validator

from careeros.errors import ConfigValidationError, UnsupportedOperationError
from careeros.models.common import (
    DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    SCHEMA_VERSION,
    IntervalHours,
    StrictBaseModel,
    SupportedSchemaVersion,
)


class ExecutionMode(StrEnum):
    """Supported and reserved execution modes."""

    CHECK_DUE = "check_due"
    PREVIEW = "preview"
    PUBLISH = "publish"
    ROLLBACK = "rollback"


_PHASE2_ALLOWED_MODES = frozenset({ExecutionMode.CHECK_DUE, ExecutionMode.PREVIEW})


class RuntimeConfig(StrictBaseModel):
    """Validated runtime configuration with safe non-publishing defaults."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    mode: ExecutionMode = ExecutionMode.CHECK_DUE
    reconciliation_interval_hours: IntervalHours = DEFAULT_RECONCILIATION_INTERVAL_HOURS
    publication_enabled: Literal[False] = False
    external_inference_enabled: Literal[False] = False
    max_runtime_seconds: StrictInt = Field(default=600, ge=10, le=3600)
    max_api_requests: StrictInt = Field(default=30, ge=0, le=1000)
    github_token_present: StrictBool = False
    gemini_api_key_present: StrictBool = False

    @model_validator(mode="after")
    def _reject_unsupported_phase2_modes(self) -> "RuntimeConfig":
        if self.mode not in _PHASE2_ALLOWED_MODES:
            raise UnsupportedOperationError(
                f"Execution mode '{self.mode}' is not authorised in Phase 2."
            )
        return self


def load_runtime_config(raw: dict[str, Any] | None = None) -> RuntimeConfig:
    """Validate and construct a RuntimeConfig from a mapping or defaults."""
    data = raw if raw is not None else {}
    try:
        return RuntimeConfig.model_validate(data)
    except UnsupportedOperationError:
        raise
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(part) for part in first.get("loc", ()))
        detail = f"field '{loc}'" if loc else "configuration"
        raise ConfigValidationError(f"Invalid runtime configuration ({detail}).") from exc

"""Common model metadata, strict base configuration, schema versions, and UTC validation."""

import re
from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictFloat, StrictInt

SCHEMA_VERSION = "1.0.0"
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({SCHEMA_VERSION})

MIN_RECONCILIATION_INTERVAL_HOURS = 1
MAX_RECONCILIATION_INTERVAL_HOURS = 8760
DEFAULT_RECONCILIATION_INTERVAL_HOURS = 240

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def ensure_supported_schema_version(value: str) -> str:
    """Validate semver format and enforce explicit supported schema version membership."""
    if not _SEMVER_RE.match(value):
        raise ValueError(f"Malformed schema_version '{value}'; expected MAJOR.MINOR.PATCH.")
    if value not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
        raise ValueError(f"Unsupported schema_version '{value}'; supported: {supported}.")
    return value


def ensure_utc_datetime(value: datetime) -> datetime:
    """Validate that a datetime is timezone-aware and normalise it to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timezone-naive datetime is not permitted; provide an explicit offset.")
    return value.astimezone(UTC)


SupportedSchemaVersion = Annotated[str, AfterValidator(ensure_supported_schema_version)]
UtcDatetime = Annotated[datetime, AfterValidator(ensure_utc_datetime)]
IntervalHours = Annotated[
    StrictInt,
    Field(ge=MIN_RECONCILIATION_INTERVAL_HOURS, le=MAX_RECONCILIATION_INTERVAL_HOURS),
]
FiniteNonNegativeFloat = Annotated[StrictFloat, Field(ge=0.0, allow_inf_nan=False)]


class StrictBaseModel(BaseModel):
    """Immutable, extra-forbidding base model for all CareerOS contracts."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

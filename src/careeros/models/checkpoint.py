"""Synchronisation checkpoint contract."""

from pydantic import Field

from careeros.models.common import (
    SCHEMA_VERSION,
    StrictBaseModel,
    SupportedSchemaVersion,
    UtcDatetime,
)


class SynchronisationCheckpoint(StrictBaseModel):
    """Canonical state checkpoint tracking execution, reconciliation, and release refs."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    last_attempted_execution: UtcDatetime | None = None
    last_successful_full_reconciliation: UtcDatetime | None = None
    last_successful_publication: UtcDatetime | None = None
    pending_candidate_release: str | None = Field(
        default=None,
        pattern=r"^[a-z]+_[a-zA-Z0-9_-]{3,64}$",
    )
    last_verified_working_release: str | None = Field(
        default=None,
        pattern=r"^[a-z]+_[a-zA-Z0-9_-]{3,64}$",
    )

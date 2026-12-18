"""Tests for CareerOS runtime configuration (REQ-CON-002, REQ-CON-007, REQ-CON-008)."""

import pytest

from careeros.config import (
    ExecutionMode,
    load_runtime_config,
)
from careeros.errors import ConfigValidationError, UnsupportedOperationError
from careeros.models.common import DEFAULT_RECONCILIATION_INTERVAL_HOURS


def test_valid_default_configuration() -> None:
    """TEST-019 / REQ-CON-002: Default configuration disables publication and AI."""
    config = load_runtime_config()
    assert config.mode == ExecutionMode.CHECK_DUE
    assert config.reconciliation_interval_hours == DEFAULT_RECONCILIATION_INTERVAL_HOURS == 240
    assert config.publication_enabled is False
    assert config.external_inference_enabled is False
    assert config.github_token_present is False
    assert config.gemini_api_key_present is False


@pytest.mark.parametrize("bad_interval", [0, -10, 8761, True, False, 240.0, "240"])
def test_invalid_interval_rejected(bad_interval: object) -> None:
    """REQ-CON-007: Non-int, bool, float, str, and out-of-range intervals fail."""
    with pytest.raises(ConfigValidationError):
        load_runtime_config({"reconciliation_interval_hours": bad_interval})


@pytest.mark.parametrize("bad_version", ["2.0.0", "0.9.0", "v1", ""])
def test_unsupported_schema_version_rejected(bad_version: str) -> None:
    """REQ-DAT-001: Unsupported or malformed schema_version fails config validation."""
    with pytest.raises(ConfigValidationError):
        load_runtime_config({"schema_version": bad_version})


def test_publication_and_external_inference_cannot_be_enabled_in_phase2() -> None:
    """REQ-CON-002 / REQ-CON-008: Live publication and external AI remain disabled."""
    with pytest.raises(ConfigValidationError):
        load_runtime_config({"publication_enabled": True})
    with pytest.raises(ConfigValidationError):
        load_runtime_config({"external_inference_enabled": True})


@pytest.mark.parametrize("mode", ["publish", "rollback"])
def test_unsupported_operation_modes_rejected(mode: str) -> None:
    """REQ-CON-001: Unsupported live modes fail explicitly in Phase 2."""
    with pytest.raises(UnsupportedOperationError):
        load_runtime_config({"mode": mode})

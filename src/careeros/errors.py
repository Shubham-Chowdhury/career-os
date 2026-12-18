"""Minimal exception hierarchy for CareerOS."""


class CareerOSError(Exception):
    """Base exception for CareerOS with a machine-readable error code."""

    default_code = "CAREEROS_ERROR"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code or self.default_code
        self.message = message


class ConfigValidationError(CareerOSError):
    """Raised when runtime configuration fails validation."""

    default_code = "CONFIG_VALIDATION_ERROR"


class InputValidationError(CareerOSError):
    """Raised when caller or CLI inputs are malformed."""

    default_code = "INPUT_VALIDATION_ERROR"


class InvalidCheckpointError(CareerOSError):
    """Raised when a synchronisation checkpoint is inconsistent or in the future."""

    default_code = "INVALID_CHECKPOINT"


class UnsupportedOperationError(CareerOSError):
    """Raised when an operation mode is not authorised in the current phase."""

    default_code = "UNSUPPORTED_OPERATION"


class ExecutionError(CareerOSError):
    """Raised on unexpected execution failures."""

    default_code = "EXECUTION_ERROR"

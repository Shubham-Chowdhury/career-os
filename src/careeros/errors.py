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


class KnowledgeValidationError(CareerOSError):
    """Raised when knowledge-base entities or cross-references fail validation."""

    default_code = "KNOWLEDGE_VALIDATION_ERROR"


class PrivacyViolationError(CareerOSError):
    """Raised when an operation attempts unapproved or unsafe data disclosure."""

    default_code = "PRIVACY_VIOLATION"


class StorageError(CareerOSError):
    """Raised on knowledge-base storage read/write failures."""

    default_code = "STORAGE_ERROR"


class CertificateProcessingError(CareerOSError):
    """Raised when certificate ingestion or OCR processing fails."""

    default_code = "CERTIFICATE_PROCESSING_ERROR"


class CertificateQuarantineError(CertificateProcessingError):
    """Raised when a certificate input violates safety or format policies."""

    default_code = "CERTIFICATE_QUARANTINE_ERROR"


class InferenceError(CareerOSError):
    """Raised when AI inference configuration, transport, or grounding fails."""

    default_code = "INFERENCE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        requests_used: int = 0,
    ) -> None:
        super().__init__(message, code=code)
        self.requests_used = requests_used


class RankingError(CareerOSError):
    """Raised when ranking policy, weights, or preference constraints are invalid."""

    default_code = "RANKING_ERROR"


class LearningError(CareerOSError):
    """Raised when preference learning, dataset, artifact, or lifecycle checks fail."""

    default_code = "LEARNING_ERROR"


class CVRenderingError(CareerOSError):
    """Raised when CV PDF/DOCX rendering, pagination, or validation fails."""

    default_code = "CV_RENDERING_ERROR"


class VaultUninitializedError(StorageError):
    """Raised when a prepared vault store has no CareerOS state files yet."""

    default_code = "VAULT_UNINITIALIZED"


class StaleRevisionError(StorageError):
    """Raised when a conditional storage update fails due to revision mismatch."""

    default_code = "STALE_REVISION"


class SchemaMigrationError(CareerOSError):
    """Raised when a record or snapshot schema version cannot be migrated."""

    default_code = "SCHEMA_MIGRATION_ERROR"


class GitHubCollectorError(CareerOSError):
    """Base error for GitHub collector and transport failures."""

    default_code = "GITHUB_COLLECTOR_ERROR"


class TransportSecurityError(GitHubCollectorError):
    """Raised when an untrusted scheme, origin, or redirect is encountered."""

    default_code = "TRANSPORT_SECURITY_ERROR"


class GitHubAuthError(GitHubCollectorError):
    """Raised on HTTP 401 authentication failure (never retried)."""

    default_code = "GITHUB_AUTH_ERROR"


class GitHubPermissionError(GitHubCollectorError):
    """Raised on non-rate-limit HTTP 403 permission denial (never retried)."""

    default_code = "GITHUB_PERMISSION_ERROR"


class GitHubRateLimitError(GitHubCollectorError):
    """Raised when primary or secondary GitHub rate limits are exhausted."""

    default_code = "GITHUB_RATE_LIMIT"


class GitHubBudgetExhaustedError(GitHubCollectorError):
    """Raised when configured request or byte collection budgets are exhausted."""

    default_code = "GITHUB_BUDGET_EXHAUSTED"


class GitHubResponseError(GitHubCollectorError):
    """Raised on invalid JSON, unexpected schema, base64 error, or pagination loop."""

    default_code = "GITHUB_RESPONSE_ERROR"


class GitHubNotFoundError(GitHubCollectorError):
    """Raised on HTTP 404 when a required repository, branch, or resource is inaccessible."""

    default_code = "GITHUB_NOT_FOUND"


class CVGenerationError(CareerOSError):
    """Raised when CV composition, privacy disclosure, or budgeting fails."""

    default_code = "CV_GENERATION_ERROR"


class CVValidationError(CVGenerationError):
    """Raised when a CV request or candidate document fails structural/safety validation."""

    default_code = "CV_VALIDATION_ERROR"


class PortfolioError(CareerOSError):
    """Raised when portfolio discovery, merge, validation, or patch planning fails."""

    default_code = "PORTFOLIO_ERROR"


class QAValidationError(CareerOSError):
    """Raised when QA contract construction, binding, or verification fails."""

    default_code = "QA_VALIDATION_ERROR"


class ReleaseError(CareerOSError):
    """Raised when release manifest, state-machine, or approval invariants fail."""

    default_code = "RELEASE_ERROR"

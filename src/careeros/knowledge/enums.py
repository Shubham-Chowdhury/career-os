"""Enumerations for the Career Knowledge Base (`MOD-03`)."""

from enum import StrEnum


class PrivacyClassification(StrEnum):
    """Mandatory five-tier privacy classification (UNKNOWN defaults to RESTRICTED)."""

    PUBLIC_APPROVED = "PUBLIC_APPROVED"
    PRIVATE = "PRIVATE"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    UNKNOWN = "UNKNOWN"


class ProvenanceSource(StrEnum):
    """Origin of a knowledge-base record."""

    OWNER_MANUAL = "owner_manual"
    GITHUB_API = "github_api"
    OCR_PIPELINE = "ocr_pipeline"
    AI_PROPOSAL = "ai_proposal"
    SYSTEM = "system"


class EvidenceSourceType(StrEnum):
    """Supported evidence source categories."""

    GITHUB_REPOSITORY = "github_repository"
    GIT_COMMIT = "git_commit"
    REPOSITORY_FILE = "repository_file"
    RELEASE_METADATA = "release_metadata"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    TEST_RESULT = "test_result"
    CERTIFICATE_DOCUMENT = "certificate_document"
    OWNER_RECORD = "owner_record"
    CREDENTIAL_ISSUER = "credential_issuer"
    EXISTING_CV = "existing_cv"
    EXISTING_PORTFOLIO = "existing_portfolio"


class VerificationState(StrEnum):
    """Distinct verification states separating extraction from independent confirmation."""

    EXTRACTED = "extracted"
    INFERRED = "inferred"
    OWNER_CONFIRMED = "owner_confirmed"
    SOURCE_SUPPORTED = "source_supported"
    ISSUER_VERIFIED = "issuer_verified"
    UNKNOWN = "unknown"
    DISPUTED = "disputed"
    REVOKED = "revoked"


class ContributionScope(StrEnum):
    """Separates project implementation evidence from individual contribution evidence."""

    PROJECT_IMPLEMENTATION = "project_implementation"
    INDIVIDUAL_CONTRIBUTION = "individual_contribution"
    UNSPECIFIED = "unspecified"


class PublicationDestination(StrEnum):
    """Scoped destinations for publication approvals."""

    PUBLIC_PORTFOLIO = "public_portfolio"
    PUBLIC_CV = "public_cv"
    PRIVATE_CV = "private_cv"

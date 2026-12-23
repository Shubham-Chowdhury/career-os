"""Authoritative deployment verification evidence contract (`REL-F08`, `MOD-08`, `T-702`)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal, Protocol

from pydantic import Field, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    canonical_release_json,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    sha256_bytes,
    validate_asset_path_map,
)
from careeros.release.receipts import DEFAULT_MAX_CLOCK_SKEW_SECONDS, MAX_CLOCK_SKEW_SECONDS

_RELEASE_ID_PATTERN = r"^rel_[a-zA-Z0-9_-]{3,64}$"

__all__ = [
    "DeploymentVerificationEvidence",
    "DeploymentVerifierProtocol",
    "RecoveryVerificationEvidence",
    "RecoveryVerifierProtocol",
    "SyntheticDeploymentVerifier",
    "SyntheticRecoveryVerifier",
    "compute_deployment_verification_digest",
    "compute_recovery_verification_digest",
    "verify_deployment_evidence",
    "verify_recovery_evidence",
]


class DeploymentVerifierProtocol(Protocol):
    """Independent verifier authenticating post-deployment live/synthetic evidence."""

    def verify_deployment(
        self,
        evidence: DeploymentVerificationEvidence,
        *,
        expected_binding: CandidateApprovalBinding,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
        expected_deployment_target: str,
    ) -> bool: ...


class SyntheticDeploymentVerifier:
    """Deterministic synthetic deployment verifier for tests (never performs live HTTP)."""

    def __init__(self, *, verifier_id: str, accept: bool = True) -> None:
        self._verifier_id = verifier_id
        self._accept = accept

    def verify_deployment(
        self,
        evidence: DeploymentVerificationEvidence,
        *,
        expected_binding: CandidateApprovalBinding,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
        expected_deployment_target: str,
    ) -> bool:
        if not self._accept:
            return False
        if evidence.evidence_classification != "synthetic":
            return False
        if evidence.verifier_id != self._verifier_id:
            return False
        if evidence.release_id != expected_binding.release_id:
            return False
        if evidence.binding_digest != compute_candidate_binding_digest(expected_binding):
            return False
        if evidence.deployment_identifier != expected_deployment_identifier:
            return False
        if evidence.target_commit_sha != expected_target_commit_sha:
            return False
        if evidence.deployment_target != expected_deployment_target:
            return False
        return True


def verify_deployment_evidence(
    evidence: DeploymentVerificationEvidence | None,
    *,
    expected_binding: CandidateApprovalBinding,
    expected_deployment_identifier: str | None,
    expected_target_commit_sha: str | None,
    expected_deployment_target: str | None,
    verifier: DeploymentVerifierProtocol | None,
    evaluation_time: datetime | None,
    allow_synthetic: bool = False,
    max_verification_age_hours: int = 24,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
) -> tuple[bool, list[str]]:
    """Fail-closed validation of authoritative deployment verification evidence (`REL-F08`)."""
    errors: list[str] = []

    if evaluation_time is None or (
        evaluation_time.tzinfo is None or evaluation_time.utcoffset() is None
    ):
        return False, ["trusted_evaluation_time_required"]
    if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
        return False, ["invalid_clock_skew"]
    if max_verification_age_hours < 1 or max_verification_age_hours > 168:
        return False, ["invalid_verification_age_window"]

    if evidence is None:
        return False, ["deployment_verification_evidence_required"]

    try:
        validated = DeploymentVerificationEvidence.model_validate(
            evidence.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return False, ["deployment_verification_schema_invalid"]

    if not expected_deployment_identifier:
        errors.append("expected_deployment_identifier_required")
    elif validated.deployment_identifier != expected_deployment_identifier:
        errors.append("deployment_identifier_mismatch")

    if not expected_target_commit_sha:
        errors.append("expected_target_commit_sha_required")
    elif validated.target_commit_sha != expected_target_commit_sha:
        errors.append("target_commit_sha_mismatch")

    if not expected_deployment_target:
        errors.append("expected_deployment_target_required")
    elif validated.deployment_target != expected_deployment_target:
        errors.append("deployment_target_mismatch")

    expected_binding_digest = compute_candidate_binding_digest(expected_binding)
    if validated.release_id != expected_binding.release_id:
        errors.append("deployment_release_id_mismatch")
    if validated.binding_digest != expected_binding_digest:
        errors.append("deployment_binding_digest_mismatch")
    if validated.expected_source_revision != expected_binding.expected_portfolio_revision:
        errors.append("deployment_source_revision_mismatch")

    if validated.expected_content_digest != expected_binding.approved_content_digest:
        errors.append("deployment_expected_content_digest_mismatch")
    if validated.observed_content_digest != expected_binding.approved_content_digest:
        errors.append("deployment_observed_content_digest_mismatch")

    if validated.expected_cv_sha256 != expected_binding.cv_pdf_digest:
        errors.append("deployment_expected_cv_digest_mismatch")
    if validated.observed_cv_sha256 != expected_binding.cv_pdf_digest:
        errors.append("deployment_observed_cv_digest_mismatch")

    if validated.site_http_status != 200 or validated.cv_http_status != 200:
        errors.append("deployment_http_not_200")

    ok_paths, path_err = validate_asset_path_map(validated.observed_artifact_digests)
    if not ok_paths:
        errors.append(f"observed_artifact_path_invalid:{path_err}")
    elif dict(sorted(validated.observed_artifact_digests.items())) != dict(
        sorted(expected_binding.public_asset_digests.items())
    ):
        errors.append("deployment_artifact_inventory_mismatch")

    if not allow_synthetic and validated.evidence_classification != "production":
        errors.append("synthetic_deployment_evidence_not_production_authorized")

    elapsed = (evaluation_time - validated.verified_at).total_seconds()
    if elapsed < -max_clock_skew_seconds:
        errors.append("deployment_verification_in_future")
    elif elapsed > max_verification_age_hours * 3600:
        errors.append("deployment_verification_stale")

    if verifier is None:
        errors.append("deployment_verifier_required")
    elif (
        expected_deployment_identifier and expected_target_commit_sha and expected_deployment_target
    ):
        try:
            verified = verifier.verify_deployment(
                validated,
                expected_binding=expected_binding,
                expected_deployment_identifier=expected_deployment_identifier,
                expected_target_commit_sha=expected_target_commit_sha,
                expected_deployment_target=expected_deployment_target,
            )
        except Exception:
            errors.append("deployment_verifier_error")
        else:
            if not verified:
                errors.append("deployment_verifier_rejected")

    return not errors, sorted(set(errors))


class RecoveryVerificationEvidence(StrictBaseModel):
    """Non-circular recovery verification evidence bound to failing & authoritative prior."""

    failing_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    prior_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    prior_binding_digest: Sha256Digest
    prior_manifest_digest: Sha256Digest
    incident_reference: NonEmptyStr = Field(max_length=128)
    deployment_target: NonEmptyStr = Field(max_length=128)
    target_commit_sha: NonEmptyStr = Field(max_length=128)
    deployment_identifier: NonEmptyStr = Field(max_length=128)
    observed_content_digest: Sha256Digest
    observed_cv_sha256: Sha256Digest
    observed_artifact_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    site_http_status: StrictInt = Field(ge=100, le=599)
    cv_http_status: StrictInt = Field(ge=100, le=599)
    verified_at: UtcDatetime
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    verifier_id: NonEmptyStr = Field(max_length=128)
    forward_rollback_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    forward_rollback_tree_sha: StrictStr | None = Field(default=None, max_length=128)


def compute_recovery_verification_digest(
    evidence: RecoveryVerificationEvidence,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest of RecoveryVerificationEvidence.

    Excludes forward rollback fields when None for legacy receipt compatibility.
    """
    exclude: set[str] = set()
    if evidence.forward_rollback_commit_sha is None:
        exclude.add("forward_rollback_commit_sha")
    if evidence.forward_rollback_tree_sha is None:
        exclude.add("forward_rollback_tree_sha")
    payload = evidence.model_dump(mode="json", warnings="error", exclude=exclude)
    return sha256_bytes(canonical_release_json(payload))


class RecoveryVerifierProtocol(Protocol):
    """Independent verifier authenticating post-recovery live/synthetic evidence."""

    def verify_recovery(
        self,
        evidence: RecoveryVerificationEvidence,
        *,
        expected_failing_release_id: str,
        expected_prior_binding: CandidateApprovalBinding,
        expected_prior_manifest_digest: Sha256Digest,
        expected_deployment_target: str,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
    ) -> bool: ...


class SyntheticRecoveryVerifier:
    """Deterministic synthetic recovery verifier for tests (never performs live HTTP)."""

    def __init__(self, *, verifier_id: str, accept: bool = True) -> None:
        self._verifier_id = verifier_id
        self._accept = accept

    def verify_recovery(
        self,
        evidence: RecoveryVerificationEvidence,
        *,
        expected_failing_release_id: str,
        expected_prior_binding: CandidateApprovalBinding,
        expected_prior_manifest_digest: Sha256Digest,
        expected_deployment_target: str,
        expected_deployment_identifier: str,
        expected_target_commit_sha: str,
    ) -> bool:
        if not self._accept:
            return False
        if evidence.evidence_classification != "synthetic":
            return False
        if evidence.verifier_id != self._verifier_id:
            return False
        if evidence.failing_release_id != expected_failing_release_id:
            return False
        if evidence.prior_release_id != expected_prior_binding.release_id:
            return False
        if evidence.prior_binding_digest != compute_candidate_binding_digest(
            expected_prior_binding
        ):
            return False
        if evidence.prior_manifest_digest != expected_prior_manifest_digest:
            return False
        if evidence.deployment_target != expected_deployment_target:
            return False
        if evidence.deployment_identifier != expected_deployment_identifier:
            return False
        if evidence.target_commit_sha != expected_target_commit_sha:
            return False
        return True


def verify_recovery_evidence(
    evidence: RecoveryVerificationEvidence | None,
    *,
    expected_failing_release_id: str,
    expected_prior_binding: CandidateApprovalBinding,
    expected_prior_manifest_digest: Sha256Digest,
    expected_deployment_target: str | None,
    expected_deployment_identifier: str | None,
    expected_target_commit_sha: str | None,
    verifier: RecoveryVerifierProtocol | None,
    evaluation_time: datetime | None,
    allow_synthetic: bool = False,
    max_verification_age_hours: int = 24,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
) -> tuple[bool, list[str]]:
    """Fail-closed validation of authoritative recovery verification evidence (`REL-P03`)."""
    errors: list[str] = []

    if evaluation_time is None or (
        evaluation_time.tzinfo is None or evaluation_time.utcoffset() is None
    ):
        return False, ["trusted_evaluation_time_required"]
    if max_clock_skew_seconds < 0 or max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS:
        return False, ["invalid_clock_skew"]
    if max_verification_age_hours < 1 or max_verification_age_hours > 168:
        return False, ["invalid_verification_age_window"]
    if evidence is None:
        return False, ["recovery_verification_evidence_required"]

    try:
        validated = RecoveryVerificationEvidence.model_validate(
            evidence.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return False, ["recovery_verification_schema_invalid"]

    if not expected_deployment_target:
        errors.append("expected_deployment_target_required")
    elif validated.deployment_target != expected_deployment_target:
        errors.append("recovery_deployment_target_mismatch")

    if not expected_deployment_identifier:
        errors.append("expected_deployment_identifier_required")
    elif validated.deployment_identifier != expected_deployment_identifier:
        errors.append("recovery_deployment_identifier_mismatch")

    if not expected_target_commit_sha:
        errors.append("expected_target_commit_sha_required")
    elif validated.target_commit_sha != expected_target_commit_sha:
        errors.append("recovery_target_commit_sha_mismatch")

    if validated.failing_release_id != expected_failing_release_id:
        errors.append("recovery_failing_release_id_mismatch")
    if validated.prior_release_id != expected_prior_binding.release_id:
        errors.append("recovery_prior_release_id_mismatch")
    if validated.prior_binding_digest != compute_candidate_binding_digest(expected_prior_binding):
        errors.append("recovery_prior_binding_digest_mismatch")
    if validated.prior_manifest_digest != expected_prior_manifest_digest:
        errors.append("recovery_prior_manifest_digest_mismatch")
    if validated.observed_content_digest != expected_prior_binding.approved_content_digest:
        errors.append("recovery_content_digest_mismatch")
    if validated.observed_cv_sha256 != expected_prior_binding.cv_pdf_digest:
        errors.append("recovery_cv_digest_mismatch")
    if validated.site_http_status != 200 or validated.cv_http_status != 200:
        errors.append("recovery_http_not_200")

    ok_paths, path_err = validate_asset_path_map(validated.observed_artifact_digests)
    if not ok_paths:
        errors.append(f"observed_artifact_path_invalid:{path_err}")
    elif dict(sorted(validated.observed_artifact_digests.items())) != dict(
        sorted(expected_prior_binding.public_asset_digests.items())
    ):
        errors.append("recovery_artifact_inventory_mismatch")

    if not allow_synthetic and validated.evidence_classification != "production":
        errors.append("synthetic_recovery_evidence_not_production_authorized")

    elapsed = (evaluation_time - validated.verified_at).total_seconds()
    if elapsed < -max_clock_skew_seconds:
        errors.append("recovery_verification_in_future")
    elif elapsed > max_verification_age_hours * 3600:
        errors.append("recovery_verification_stale")

    if verifier is None:
        errors.append("recovery_verifier_required")
    elif (
        expected_deployment_target and expected_deployment_identifier and expected_target_commit_sha
    ):
        try:
            verified = verifier.verify_recovery(
                validated,
                expected_failing_release_id=expected_failing_release_id,
                expected_prior_binding=expected_prior_binding,
                expected_prior_manifest_digest=expected_prior_manifest_digest,
                expected_deployment_target=expected_deployment_target,
                expected_deployment_identifier=expected_deployment_identifier,
                expected_target_commit_sha=expected_target_commit_sha,
            )
        except Exception:
            errors.append("recovery_verifier_error")
        else:
            if not verified:
                errors.append("recovery_verifier_rejected")

    return not errors, sorted(set(errors))

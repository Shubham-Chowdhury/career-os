"""Release lifecycle states, 12-field manifest, and integrity helpers (`MOD-08`, `T-702` Part 1)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Annotated, Any, Final, Literal

from pydantic import Field, StrictInt, StrictStr, ValidationError, model_validator
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.knowledge.entities import ReleaseManifest as KnowledgeReleaseManifest
from careeros.knowledge.enums import ProvenanceSource
from careeros.models.common import StrictBaseModel, UtcDatetime

RELEASE_MANIFEST_SCHEMA_VERSION: Final[Literal["2.0.0"]] = "2.0.0"

_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z]:")
_RELEASE_ID_PATTERN: Final[str] = r"^rel_[a-zA-Z0-9_-]{3,64}$"
_FORBIDDEN_ASSET_PREFIXES: Final[frozenset[str]] = frozenset(
    {".git", ".github", ".env", "node_modules"}
)


class ReleaseState(StrEnum):
    """Formal 13-state release lifecycle defined in `docs/DEPLOYMENT.md`."""

    DRAFT = "DRAFT"
    VALIDATING = "VALIDATING"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    DEPLOYING = "DEPLOYING"
    VERIFYING = "VERIFYING"
    PUBLISHED = "PUBLISHED"
    REJECTED = "REJECTED"
    ROLLING_BACK = "ROLLING_BACK"
    RESTORED = "RESTORED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    SUPERSEDED = "SUPERSEDED"


TERMINAL_STATES: Final[frozenset[ReleaseState]] = frozenset(
    {
        ReleaseState.VALIDATION_FAILED,
        ReleaseState.REJECTED,
        ReleaseState.SUPERSEDED,
        ReleaseState.PUBLISHED,
        ReleaseState.RESTORED,
    }
)

PERMITTED_TRANSITIONS: Final[dict[ReleaseState, frozenset[ReleaseState]]] = {
    ReleaseState.DRAFT: frozenset({ReleaseState.VALIDATING}),
    ReleaseState.VALIDATING: frozenset(
        {
            ReleaseState.VALIDATION_FAILED,
            ReleaseState.AWAITING_APPROVAL,
            ReleaseState.APPROVED,
        }
    ),
    ReleaseState.VALIDATION_FAILED: frozenset(),
    ReleaseState.AWAITING_APPROVAL: frozenset(
        {
            ReleaseState.APPROVED,
            ReleaseState.REJECTED,
            ReleaseState.SUPERSEDED,
        }
    ),
    ReleaseState.APPROVED: frozenset({ReleaseState.DEPLOYING, ReleaseState.SUPERSEDED}),
    ReleaseState.DEPLOYING: frozenset({ReleaseState.VERIFYING, ReleaseState.ROLLING_BACK}),
    ReleaseState.VERIFYING: frozenset({ReleaseState.PUBLISHED, ReleaseState.ROLLING_BACK}),
    ReleaseState.PUBLISHED: frozenset(),
    ReleaseState.REJECTED: frozenset(),
    ReleaseState.ROLLING_BACK: frozenset({ReleaseState.RESTORED, ReleaseState.RECOVERY_REQUIRED}),
    ReleaseState.RESTORED: frozenset(),
    ReleaseState.RECOVERY_REQUIRED: frozenset({ReleaseState.RESTORED}),
    ReleaseState.SUPERSEDED: frozenset(),
}


def canonical_release_json(payload: dict[str, Any]) -> bytes:
    """Serialize a release payload deterministically to UTF-8 canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_bytes(raw: bytes) -> Sha256Digest:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def validate_safe_public_asset_path(raw_path: str) -> tuple[bool, str | None]:
    """Validate a repository-relative public asset path against traversal and unsafe prefixes."""
    if not raw_path or any(ch == "\x00" or ch == "\\" or ord(ch) < 32 for ch in raw_path):
        return False, "invalid_asset_path"
    if _WINDOWS_DRIVE_RE.match(raw_path):
        return False, "windows_drive_asset_path"
    if raw_path.startswith("/"):
        return False, "absolute_asset_path"
    posix = PurePosixPath(raw_path)
    if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
        return False, "asset_path_traversal"
    if not posix.parts or posix.parts[0].lower() in _FORBIDDEN_ASSET_PREFIXES:
        return False, "forbidden_asset_prefix"
    return True, None


class LiveVerificationEvidence(StrictBaseModel):
    """Post-deployment live HTTP and CV digest verification evidence."""

    verified_at: UtcDatetime
    site_http_status: StrictInt = Field(ge=100, le=599)
    cv_http_status: StrictInt = Field(ge=100, le=599)
    cv_live_sha256: Sha256Digest


class CandidateApprovalBinding(StrictBaseModel):
    """Immutable candidate approval binding separated from mutable deployment records."""

    release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    previous_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)] | None = None
    input_snapshot_digest: Sha256Digest
    expected_portfolio_revision: NonEmptyStr = Field(max_length=128)
    approved_content_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest
    public_asset_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    rendering_tool_versions: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    qa_report_digest: Sha256Digest
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"

    @model_validator(mode="after")
    def _validate_asset_paths(self) -> CandidateApprovalBinding:
        for asset_path in self.public_asset_digests:
            ok, reason = validate_safe_public_asset_path(asset_path)
            if not ok:
                raise ValueError(f"Unsafe public asset path '{asset_path}': {reason}")
        return self


def compute_candidate_binding_digest(binding: CandidateApprovalBinding) -> Sha256Digest:
    """Compute canonical SHA-256 digest of an immutable candidate approval binding."""
    payload = binding.model_dump(mode="json", warnings="error")
    return _sha256_bytes(canonical_release_json(payload))


class DeploymentRecord(StrictBaseModel):
    """Mutable deployment/verification execution state stored separately from approval binding."""

    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    target_commit_sha: StrictStr | None = Field(default=None, max_length=128)
    live_verification_evidence: LiveVerificationEvidence | None = None
    updated_at: UtcDatetime | None = None


class ReleaseManifestV2(StrictBaseModel):
    """Complete 12-field release manifest contract (`docs/DEPLOYMENT.md` §2).

    Digest integrity verifies canonical consistency only; it does NOT establish issuer
    authenticity without an independent trusted verifier.
    """

    schema_version: Literal["2.0.0"] = RELEASE_MANIFEST_SCHEMA_VERSION
    # 12 documented fields:
    release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)]
    previous_release_id: Annotated[str, Field(pattern=_RELEASE_ID_PATTERN)] | None = None
    input_snapshot_digest: Sha256Digest
    expected_portfolio_revision: NonEmptyStr = Field(max_length=128)
    approved_content_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest | None = None
    public_asset_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    rendering_tool_versions: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    approval_identity_or_policy: StrictStr | None = Field(default=None, max_length=128)
    validation_results: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    live_verification_evidence: LiveVerificationEvidence | None = None
    # Integrity metadata:
    manifest_digest: Sha256Digest | None = None

    @model_validator(mode="after")
    def _validate_paths(self) -> ReleaseManifestV2:
        for asset_path in self.public_asset_digests:
            ok, reason = validate_safe_public_asset_path(asset_path)
            if not ok:
                raise ValueError(f"Unsafe public asset path '{asset_path}': {reason}")
        return self

    def to_knowledge_manifest(
        self,
        *,
        state: ReleaseState,
        recorded_at: datetime,
        provenance: ProvenanceSource = ProvenanceSource.SYSTEM,
        approval_id: str | None = None,
    ) -> KnowledgeReleaseManifest:
        """Project into the existing `knowledge.entities.ReleaseManifest` contract."""
        return KnowledgeReleaseManifest(
            id=self.release_id,
            previous_release_id=self.previous_release_id,
            input_snapshot_digest=self.input_snapshot_digest,
            approved_content_digest=self.approved_content_digest,
            approval_id=approval_id,
            cv_pdf_digest=self.cv_pdf_digest,
            state=state.value,
            provenance=provenance,
            created_at=recorded_at,
            updated_at=recorded_at,
        )


def compute_manifest_digest(manifest: ReleaseManifestV2) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a ReleaseManifestV2 excluding `manifest_digest`."""
    payload = manifest.model_dump(mode="json", warnings="error", exclude={"manifest_digest"})
    return _sha256_bytes(canonical_release_json(payload))


def verify_manifest_integrity(
    manifest: ReleaseManifestV2,
    *,
    artifact_bytes: dict[str, bytes] | None = None,
) -> tuple[bool, list[str]]:
    """Verify canonical manifest digest, unsafe asset paths, and optional artifact bytes."""
    try:
        validated = ReleaseManifestV2.model_validate(
            manifest.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return False, ["manifest_schema_invalid"]

    errors: list[str] = []
    if validated.manifest_digest is None:
        errors.append("manifest_digest_missing")
    else:
        recomputed = compute_manifest_digest(validated)
        if validated.manifest_digest != recomputed:
            errors.append("manifest_digest_mismatch")

    if artifact_bytes is not None:
        for path, expected_digest in sorted(validated.public_asset_digests.items()):
            raw = artifact_bytes.get(path)
            if raw is None:
                errors.append(f"artifact_bytes_missing:{path}")
            elif _sha256_bytes(raw) != expected_digest:
                errors.append(f"artifact_bytes_mismatch:{path}")

    return not errors, sorted(set(errors))


def validate_manifest_for_stage(
    manifest: ReleaseManifestV2,
    stage: ReleaseState,
    *,
    artifact_bytes: dict[str, bytes] | None = None,
) -> tuple[bool, list[str]]:
    """Enforce stage-dependent manifest requirements without fabricating future-stage fields."""
    _, errors = verify_manifest_integrity(manifest, artifact_bytes=artifact_bytes)

    if stage == ReleaseState.DRAFT:
        if manifest.deployment_identifier is not None:
            errors.append("premature_deployment_identifier")
        if manifest.live_verification_evidence is not None:
            errors.append("premature_live_verification_evidence")

    if stage in {
        ReleaseState.VALIDATING,
        ReleaseState.AWAITING_APPROVAL,
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
        ReleaseState.VERIFYING,
        ReleaseState.PUBLISHED,
    }:
        if manifest.cv_pdf_digest is None:
            errors.append("cv_pdf_digest_required")
        if not manifest.rendering_tool_versions:
            errors.append("rendering_tool_versions_required")

    if stage in {
        ReleaseState.AWAITING_APPROVAL,
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
        ReleaseState.VERIFYING,
        ReleaseState.PUBLISHED,
    }:
        if not manifest.validation_results:
            errors.append("validation_results_required")

    if stage in {
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
        ReleaseState.VERIFYING,
        ReleaseState.PUBLISHED,
    }:
        if not manifest.approval_identity_or_policy:
            errors.append("approval_identity_or_policy_required")

    if stage in {ReleaseState.DEPLOYING, ReleaseState.VERIFYING, ReleaseState.PUBLISHED}:
        if not manifest.deployment_identifier:
            errors.append("deployment_identifier_required")

    if stage in {
        ReleaseState.VALIDATING,
        ReleaseState.AWAITING_APPROVAL,
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
    }:
        if manifest.live_verification_evidence is not None:
            errors.append("premature_live_verification_evidence")

    if stage == ReleaseState.PUBLISHED:
        live = manifest.live_verification_evidence
        if live is None:
            errors.append("live_verification_evidence_required")
        else:
            if live.site_http_status != 200 or live.cv_http_status != 200:
                errors.append("live_verification_http_not_200")
            if manifest.cv_pdf_digest is not None and live.cv_live_sha256 != manifest.cv_pdf_digest:
                errors.append("live_cv_digest_mismatch")

    return not errors, sorted(set(errors))

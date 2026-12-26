"""Read-only candidate preview and mandatory trusted authorization (`MOD-08`, `T-702`)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Annotated, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    QAReport,
    QAReportBindings,
    ReceiptVerifierProtocol,
    TrustedExecutionReceipt,
    verify_trusted_qa_report,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
    sha256_bytes,
    validate_safe_public_asset_path,
    verify_artifact_inventory,
)
from careeros.release.receipts import AuthenticatedReceiptEnvelope, HmacReceiptAuthority
from careeros.release.state_machine import AuthenticatedTransitionToken


class ReleaseApprovalPolicy(StrictBaseModel):
    """Release approval policy defaulting to manual approval (`OQ-07` unresolved)."""

    manual_approval_required: StrictBool = True
    allowed_approvers: frozenset[StrictStr] = Field(default_factory=frozenset)
    require_production_qa: StrictBool = True
    max_approval_age_hours: StrictInt = Field(default=168, ge=1, le=2400)
    revoked_approval_ids: frozenset[StrictStr] = Field(default_factory=frozenset)
    allowed_deployment_targets: frozenset[StrictStr] = Field(default_factory=frozenset)


class TrustedAuthorizationContext(StrictBaseModel):
    """Trusted orchestration clock and authoritative path/target policy (`REL-F03`, `REL-F04`)."""

    evaluation_time: UtcDatetime
    policy_version: NonEmptyStr = Field(default="1.0.0", max_length=64)
    designated_cv_path: NonEmptyStr = Field(max_length=256)
    designated_content_path: NonEmptyStr = Field(max_length=256)
    expected_deployment_target: StrictStr | None = Field(default=None, max_length=128)
    max_clock_skew_seconds: StrictInt = Field(default=60, ge=0, le=300)


class NativeDeploymentPreparationBinding(StrictBaseModel):
    """Canonical native Git preparation binding signed inside deployment authorization."""

    repository: NonEmptyStr = Field(max_length=200)
    branch: NonEmptyStr = Field(max_length=128)
    qualified_ref: NonEmptyStr = Field(max_length=200)
    base_commit_sha: NonEmptyStr = Field(max_length=128)
    prepared_commit_sha: NonEmptyStr = Field(max_length=128)
    prepared_tree_sha: NonEmptyStr = Field(max_length=128)
    deployment_plan_digest: Sha256Digest
    artifact_digests: dict[StrictStr, Sha256Digest]
    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    deployment_identifier: NonEmptyStr = Field(max_length=128)


def compute_native_preparation_binding_digest(
    binding: NativeDeploymentPreparationBinding,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest of NativeDeploymentPreparationBinding."""
    payload = binding.model_dump(mode="json", warnings="error")
    return sha256_bytes(canonical_release_json(payload))


class AuthorizationPayloadContext(StrictBaseModel):
    """Exact non-circular operation context signed inside transition receipts (`REL-F01`)."""

    purpose: Literal["release_approval", "deployment_authorization"]
    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    binding_digest: Sha256Digest
    approval_id: StrictStr | None = Field(default=None, max_length=128)
    approval_digest: Sha256Digest | None = None
    approval_receipt_id: StrictStr | None = Field(default=None, max_length=128)
    qa_report_digest: Sha256Digest
    qa_receipt_execution_id: StrictStr = Field(max_length=128)
    from_state: ReleaseState
    to_state: ReleaseState
    expected_lifecycle_revision: StrictInt = Field(ge=0)
    expected_portfolio_revision: NonEmptyStr = Field(max_length=128)
    deployment_target: StrictStr | None = Field(default=None, max_length=128)
    deployment_identifier: StrictStr | None = Field(default=None, max_length=128)
    event_digest: Sha256Digest | None = None
    policy_version: NonEmptyStr = Field(default="1.0.0", max_length=64)
    native_preparation_digest: Sha256Digest | None = None


def compute_authorization_payload_digest(context: AuthorizationPayloadContext) -> Sha256Digest:
    """Compute canonical SHA-256 digest of exact operation authorization context.

    Omits `native_preparation_digest` when None to preserve exact canonical compatibility
    with historical legacy/synthetic signed receipts.
    """
    exclude: set[str] = set()
    if context.native_preparation_digest is None:
        exclude.add("native_preparation_digest")
    payload = context.model_dump(mode="json", warnings="error", exclude=exclude)
    return sha256_bytes(canonical_release_json(payload))


def verify_designated_artifact_bytes(
    binding: CandidateApprovalBinding,
    *,
    artifact_bytes: dict[str, bytes] | None,
    designated_cv_path: str,
    designated_content_path: str,
    expected_content_bytes: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify exact inventory, actual CV bytes, and canonical portfolio bytes.

    `expected_content_bytes`, when provided, acts ONLY as an additional constraint and never
    substitutes for the actual bytes at `artifact_bytes[designated_content_path]`.
    """
    try:
        validated_binding = CandidateApprovalBinding.model_validate(
            binding.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return False, ["candidate_binding_schema_invalid"]

    _, errors = verify_artifact_inventory(
        validated_binding.public_asset_digests,
        artifact_bytes,
        require_bytes=True,
    )
    if artifact_bytes is None:
        return False, errors

    if designated_cv_path == designated_content_path:
        errors.append("designated_paths_must_be_distinct")

    ok_cv_p, cv_reason = validate_safe_public_asset_path(designated_cv_path)
    if not ok_cv_p:
        errors.append(f"designated_cv_path_invalid:{cv_reason}")
    else:
        cv_raw = artifact_bytes.get(designated_cv_path)
        if cv_raw is None or sha256_bytes(cv_raw) != validated_binding.cv_pdf_digest:
            errors.append("designated_cv_bytes_mismatch")

    ok_cnt_p, cnt_reason = validate_safe_public_asset_path(designated_content_path)
    if not ok_cnt_p:
        errors.append(f"designated_content_path_invalid:{cnt_reason}")
    else:
        actual_cnt_raw = artifact_bytes.get(designated_content_path)
        if actual_cnt_raw is None:
            errors.append("designated_content_bytes_missing")
        else:
            try:
                parsed_content = PortfolioContent.model_validate_json(
                    actual_cnt_raw.decode("utf-8")
                )
            except (UnicodeDecodeError, ValidationError):
                errors.append("designated_content_schema_invalid")
            else:
                if parsed_content.compute_digest() != validated_binding.approved_content_digest:
                    errors.append("designated_content_canonical_digest_mismatch")
            if expected_content_bytes is not None and sha256_bytes(
                expected_content_bytes
            ) != sha256_bytes(actual_cnt_raw):
                errors.append("expected_content_bytes_mismatch")

    return not errors, sorted(set(errors))


def _check_required_qa_bindings(
    qa_report: QAReport,
    binding: CandidateApprovalBinding,
) -> list[str]:
    """Reject absent or mismatched authoritative QA bindings for combined candidates."""
    errors: list[str] = []
    b = qa_report.bindings
    if b.snapshot_digest != binding.input_snapshot_digest:
        errors.append("qa_snapshot_digest_mismatch")
    if b.source_revision is None:
        errors.append("qa_source_revision_missing")
    elif b.source_revision != binding.expected_portfolio_revision:
        errors.append("qa_source_revision_mismatch")
    if b.portfolio_content_digest is None:
        errors.append("qa_portfolio_content_digest_missing")
    elif b.portfolio_content_digest != binding.approved_content_digest:
        errors.append("qa_portfolio_content_digest_mismatch")
    if b.public_cv_pdf_digest is None:
        errors.append("qa_public_cv_pdf_digest_missing")
    elif b.public_cv_pdf_digest != binding.cv_pdf_digest:
        errors.append("qa_public_cv_pdf_digest_mismatch")
    return errors


class CandidatePreview(StrictBaseModel):
    """Deterministic, read-only candidate preview bound to exact immutable digests."""

    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    input_snapshot_digest: Sha256Digest
    expected_portfolio_revision: NonEmptyStr = Field(max_length=128)
    approved_content_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest
    public_asset_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    qa_report_digest: Sha256Digest
    binding_digest: Sha256Digest
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    manual_approval_required: StrictBool = True
    release_ready: StrictBool = False
    preview_digest: Sha256Digest


def compute_preview_digest(preview_without_digest: dict[str, object]) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a CandidatePreview payload."""
    return f"sha256:{hashlib.sha256(canonical_release_json(preview_without_digest)).hexdigest()}"


class ReleaseApprovalSubmission(StrictBaseModel):
    """Caller-supplied approval submission (never trusted without `ApprovalVerifierProtocol`)."""

    approval_id: Annotated[str, Field(pattern=r"^appr_[a-zA-Z0-9_-]{3,64}$")]
    release_id: Annotated[str, Field(pattern=r"^rel_[a-zA-Z0-9_-]{3,64}$")]
    approver: NonEmptyStr = Field(max_length=128)
    decision: Literal["approved", "rejected"]
    input_snapshot_digest: Sha256Digest
    expected_portfolio_revision: NonEmptyStr = Field(max_length=128)
    approved_content_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest
    public_asset_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)
    qa_report_digest: Sha256Digest
    approved_at: UtcDatetime
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"


def compute_approval_digest(approval: ReleaseApprovalSubmission) -> Sha256Digest:
    """Compute canonical SHA-256 digest of a ReleaseApprovalSubmission."""
    return sha256_bytes(canonical_release_json(approval.model_dump(mode="json", warnings="error")))


class ApprovalVerifierProtocol(Protocol):
    """Trusted interface authenticating approval issuer identity outside caller control."""

    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool: ...


def build_candidate_preview(
    *,
    binding: CandidateApprovalBinding,
    qa_report: QAReport,
    policy: ReleaseApprovalPolicy | None = None,
) -> CandidatePreview:
    """Build a read-only synthetic candidate preview without any publication side effects."""
    eff_policy = policy or ReleaseApprovalPolicy()
    binding_digest = compute_candidate_binding_digest(binding)
    payload: dict[str, object] = {
        "release_id": binding.release_id,
        "input_snapshot_digest": binding.input_snapshot_digest,
        "expected_portfolio_revision": binding.expected_portfolio_revision,
        "approved_content_digest": binding.approved_content_digest,
        "cv_pdf_digest": binding.cv_pdf_digest,
        "public_asset_digests": dict(sorted(binding.public_asset_digests.items())),
        "qa_report_digest": qa_report.report_digest,
        "binding_digest": binding_digest,
        "evidence_classification": qa_report.evidence_classification,
        "manual_approval_required": eff_policy.manual_approval_required,
        "release_ready": False,
    }
    return CandidatePreview(
        release_id=binding.release_id,
        input_snapshot_digest=binding.input_snapshot_digest,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        approved_content_digest=binding.approved_content_digest,
        cv_pdf_digest=binding.cv_pdf_digest,
        public_asset_digests=dict(sorted(binding.public_asset_digests.items())),
        qa_report_digest=qa_report.report_digest,
        binding_digest=binding_digest,
        evidence_classification=qa_report.evidence_classification,
        manual_approval_required=eff_policy.manual_approval_required,
        release_ready=False,
        preview_digest=compute_preview_digest(payload),
    )


def verify_release_approval(
    *,
    binding: CandidateApprovalBinding,
    current_state: ReleaseState,
    current_portfolio_revision: str,
    qa_report: QAReport | None,
    approval: ReleaseApprovalSubmission | None,
    policy: ReleaseApprovalPolicy,
    issuer_verifier: ApprovalVerifierProtocol | None,
    evaluation_time: datetime,
    for_production: bool = True,
    expected_qa_bindings: QAReportBindings | None = None,
    execution_receipt: TrustedExecutionReceipt | None = None,
    receipt_verifier: ReceiptVerifierProtocol | None = None,
    artifact_bytes: dict[str, bytes] | None = None,
    require_artifact_bytes: bool = False,
) -> tuple[bool, list[str]]:
    """Fail-closed verification of release approval against exact candidate bindings & QA."""
    errors: list[str] = []

    if current_state != ReleaseState.AWAITING_APPROVAL:
        errors.append("release_not_approvable_state")

    if current_portfolio_revision != binding.expected_portfolio_revision:
        errors.append("portfolio_revision_changed")

    _, inv_errors = verify_artifact_inventory(
        binding.public_asset_digests,
        artifact_bytes,
        require_bytes=require_artifact_bytes,
    )
    errors.extend(inv_errors)

    if qa_report is None:
        errors.append("qa_report_missing")
    else:
        if qa_report.report_digest != binding.qa_report_digest:
            errors.append("qa_report_digest_mismatch")
        if qa_report.bindings.snapshot_digest != binding.input_snapshot_digest:
            errors.append("qa_snapshot_digest_mismatch")
        if not qa_report.core_qa_passed:
            errors.append("qa_core_not_passed")
        if for_production and policy.require_production_qa:
            if qa_report.evidence_classification != "production":
                errors.append("synthetic_qa_not_production_authorized")
            if not qa_report.release_ready:
                errors.append("qa_release_ready_false")
        if (
            expected_qa_bindings is not None
            or execution_receipt is not None
            or receipt_verifier is not None
        ):
            if expected_qa_bindings is None:
                errors.append("expected_qa_bindings_missing")
            else:
                _, qa_receipt_errors = verify_trusted_qa_report(
                    qa_report,
                    expected_bindings=expected_qa_bindings,
                    execution_receipt=execution_receipt,
                    receipt_verifier=receipt_verifier,
                    expected_candidate_id=binding.release_id,
                    allow_synthetic=not for_production,
                )
                errors.extend(qa_receipt_errors)

    if approval is None:
        errors.append("approval_missing")
        return False, sorted(set(errors))

    if approval.decision != "approved":
        errors.append("approval_not_granted")
    if approval.approval_id in policy.revoked_approval_ids:
        errors.append("approval_revoked")

    if approval.release_id != binding.release_id:
        errors.append("approval_release_id_mismatch")
    if approval.input_snapshot_digest != binding.input_snapshot_digest:
        errors.append("approval_snapshot_digest_mismatch")
    if approval.expected_portfolio_revision != binding.expected_portfolio_revision:
        errors.append("approval_portfolio_revision_mismatch")
    if approval.approved_content_digest != binding.approved_content_digest:
        errors.append("approval_content_digest_mismatch")
    if approval.cv_pdf_digest != binding.cv_pdf_digest:
        errors.append("approval_cv_digest_mismatch")
    if dict(sorted(approval.public_asset_digests.items())) != dict(
        sorted(binding.public_asset_digests.items())
    ):
        errors.append("approval_asset_digests_mismatch")
    if approval.qa_report_digest != binding.qa_report_digest:
        errors.append("approval_qa_digest_mismatch")

    if approval.approver not in policy.allowed_approvers:
        errors.append("unauthorized_approver")

    elapsed = (evaluation_time - approval.approved_at).total_seconds()
    if elapsed < 0:
        errors.append("approval_timestamp_in_future")
    elif elapsed > policy.max_approval_age_hours * 3600:
        errors.append("approval_stale")

    if for_production and approval.evidence_classification != "production":
        errors.append("synthetic_approval_not_production_authorized")

    if issuer_verifier is None:
        errors.append("approval_issuer_verifier_missing")
    else:
        try:
            verified = issuer_verifier.verify_approval_issuer(approval, expected_binding=binding)
        except Exception:
            errors.append("approval_issuer_verifier_error")
        else:
            if not verified:
                errors.append("approval_issuer_verification_failed")

    return not errors, sorted(set(errors))


def authorize_approval_transition(
    *,
    binding: CandidateApprovalBinding,
    current_state: ReleaseState,
    current_portfolio_revision: str,
    qa_report: QAReport | None,
    approval: ReleaseApprovalSubmission | None,
    policy: ReleaseApprovalPolicy,
    issuer_verifier: ApprovalVerifierProtocol | None,
    expected_qa_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None,
    receipt_verifier: ReceiptVerifierProtocol | None,
    artifact_bytes: dict[str, bytes] | None,
    authority: HmacReceiptAuthority,
    key_id: str,
    issuer_id: str,
    auth_context: TrustedAuthorizationContext | None,
    expected_lifecycle_revision: int | None,
    event_digest: Sha256Digest | None = None,
    expected_content_bytes: bytes | None = None,
    ttl_minutes: int = 30,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, list[str]]:
    """Verify full approval, authoritative QA bindings, actual bytes, and operation context."""
    if for_production:
        return None, ["production_publishing_disabled"]
    if auth_context is None:
        return None, ["trusted_auth_context_required"]
    if expected_lifecycle_revision is None or expected_lifecycle_revision < 0:
        return None, ["expected_lifecycle_revision_required"]

    eff_time = auth_context.evaluation_time
    ok, errors = verify_release_approval(
        binding=binding,
        current_state=current_state,
        current_portfolio_revision=current_portfolio_revision,
        qa_report=qa_report,
        approval=approval,
        policy=policy,
        issuer_verifier=issuer_verifier,
        evaluation_time=eff_time,
        for_production=False,
        expected_qa_bindings=expected_qa_bindings,
        execution_receipt=execution_receipt,
        receipt_verifier=receipt_verifier,
        artifact_bytes=artifact_bytes,
        require_artifact_bytes=True,
    )
    if qa_report is not None:
        errors.extend(_check_required_qa_bindings(qa_report, binding))

    _, byte_errors = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=artifact_bytes,
        designated_cv_path=auth_context.designated_cv_path,
        designated_content_path=auth_context.designated_content_path,
        expected_content_bytes=expected_content_bytes,
    )
    errors.extend(byte_errors)

    if errors or not ok or approval is None or qa_report is None or execution_receipt is None:
        return None, sorted(set(errors))

    binding_digest = compute_candidate_binding_digest(binding)
    op_ctx = AuthorizationPayloadContext(
        purpose="release_approval",
        release_id=binding.release_id,
        binding_digest=binding_digest,
        approval_id=approval.approval_id,
        approval_digest=compute_approval_digest(approval),
        qa_report_digest=qa_report.report_digest,
        qa_receipt_execution_id=execution_receipt.execution_id,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        expected_lifecycle_revision=expected_lifecycle_revision,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        event_digest=event_digest,
        policy_version=auth_context.policy_version,
    )
    payload_digest = compute_authorization_payload_digest(op_ctx)
    envelope = authority.issue_receipt(
        receipt_id=f"rcpt_appr_{approval.approval_id.removeprefix('appr_')}",
        purpose="release_approval",
        issuer_id=issuer_id,
        key_id=key_id,
        release_id=binding.release_id,
        payload_digest=payload_digest,
        evidence_classification="synthetic",
        issued_at=eff_time,
        expires_at=eff_time + timedelta(minutes=ttl_minutes),
    )
    return (
        AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=binding.release_id,
            binding_digest=binding_digest,
            expected_payload_digest=payload_digest,
            authority_mode="simulation",
            receipt_envelope=envelope,
        ),
        [],
    )


def authorize_deployment_transition(
    *,
    binding: CandidateApprovalBinding,
    current_state: ReleaseState,
    current_portfolio_revision: str,
    deployment_target: str,
    approval_envelope: AuthenticatedReceiptEnvelope | None,
    original_approval: ReleaseApprovalSubmission | None,
    approval_issuer_verifier: ApprovalVerifierProtocol | None,
    qa_report: QAReport | None,
    expected_qa_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None,
    receipt_verifier: ReceiptVerifierProtocol | None,
    artifact_bytes: dict[str, bytes] | None,
    policy: ReleaseApprovalPolicy,
    authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    key_id: str,
    auth_context: TrustedAuthorizationContext | None,
    expected_lifecycle_revision: int | None,
    deployment_identifier: str | None,
    event_digest: Sha256Digest | None = None,
    expected_approval_payload_digest: Sha256Digest | None = None,
    expected_content_bytes: bytes | None = None,
    native_preparation_digest: Sha256Digest | None = None,
    ttl_minutes: int = 15,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, list[str]]:
    """Re-verify original approval, QA bindings, actual bytes, and exact operation context."""
    if for_production:
        return None, ["production_publishing_disabled"]
    if auth_context is None:
        return None, ["trusted_auth_context_required"]
    if expected_lifecycle_revision is None or expected_lifecycle_revision < 0:
        return None, ["expected_lifecycle_revision_required"]

    errors: list[str] = []
    eff_time = auth_context.evaluation_time

    if current_state != ReleaseState.APPROVED:
        errors.append("release_not_approved_for_deploy")
    if current_portfolio_revision != binding.expected_portfolio_revision:
        errors.append("portfolio_revision_changed")
    if deployment_target not in policy.allowed_deployment_targets:
        errors.append("unauthorized_deployment_target")
    if (
        auth_context.expected_deployment_target is not None
        and deployment_target != auth_context.expected_deployment_target
    ):
        errors.append("deployment_target_mismatch")
    if not deployment_identifier:
        errors.append("deployment_identifier_required")

    _, inv_errors = verify_designated_artifact_bytes(
        binding,
        artifact_bytes=artifact_bytes,
        designated_cv_path=auth_context.designated_cv_path,
        designated_content_path=auth_context.designated_content_path,
        expected_content_bytes=expected_content_bytes,
    )
    errors.extend(inv_errors)

    if original_approval is None:
        errors.append("original_approval_required")
    if approval_issuer_verifier is None:
        errors.append("approval_issuer_verifier_missing")

    # Mandatory revalidation of original approval identity, revocation, expiry & QA receipt
    _, orig_errs = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision=current_portfolio_revision,
        qa_report=qa_report,
        approval=original_approval,
        policy=policy,
        issuer_verifier=approval_issuer_verifier,
        evaluation_time=eff_time,
        for_production=False,
        expected_qa_bindings=expected_qa_bindings,
        execution_receipt=execution_receipt,
        receipt_verifier=receipt_verifier,
        artifact_bytes=artifact_bytes,
        require_artifact_bytes=True,
    )
    errors.extend(orig_errs)

    if qa_report is not None:
        if qa_report.report_digest != binding.qa_report_digest:
            errors.append("qa_report_digest_mismatch")
        errors.extend(_check_required_qa_bindings(qa_report, binding))

    binding_digest = compute_candidate_binding_digest(binding)
    if approval_envelope is None:
        errors.append("receipt_envelope_missing")
    if expected_approval_payload_digest is None:
        errors.append("expected_approval_payload_digest_required")
    if approval_envelope is not None and expected_approval_payload_digest is not None:
        _, appr_env_errors = authority.verify_envelope(
            approval_envelope,
            expected_purpose="release_approval",
            expected_issuer_id=expected_issuer_id,
            expected_release_id=binding.release_id,
            expected_payload_digest=expected_approval_payload_digest,
            evaluation_time=eff_time,
            allow_synthetic=True,
            max_clock_skew_seconds=auth_context.max_clock_skew_seconds,
        )
        errors.extend(appr_env_errors)

    if (
        errors
        or qa_report is None
        or execution_receipt is None
        or approval_envelope is None
        or original_approval is None
    ):
        return None, sorted(set(errors))

    op_ctx = AuthorizationPayloadContext(
        purpose="deployment_authorization",
        release_id=binding.release_id,
        binding_digest=binding_digest,
        approval_id=original_approval.approval_id,
        approval_digest=compute_approval_digest(original_approval),
        approval_receipt_id=approval_envelope.receipt_id,
        qa_report_digest=qa_report.report_digest,
        qa_receipt_execution_id=execution_receipt.execution_id,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        expected_lifecycle_revision=expected_lifecycle_revision,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        deployment_target=deployment_target,
        deployment_identifier=deployment_identifier,
        event_digest=event_digest,
        policy_version=auth_context.policy_version,
        native_preparation_digest=native_preparation_digest,
    )
    payload_digest = compute_authorization_payload_digest(op_ctx)
    envelope = authority.issue_receipt(
        receipt_id=f"rcpt_dep_{binding.release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=expected_issuer_id,
        key_id=key_id,
        release_id=binding.release_id,
        payload_digest=payload_digest,
        evidence_classification="synthetic",
        issued_at=eff_time,
        expires_at=eff_time + timedelta(minutes=ttl_minutes),
    )
    return (
        AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=binding.release_id,
            binding_digest=binding_digest,
            expected_payload_digest=payload_digest,
            authority_mode="simulation",
            receipt_envelope=envelope,
        ),
        [],
    )

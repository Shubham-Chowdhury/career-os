"""Read-only candidate preview and trusted approval/deployment boundary (`MOD-08`, `T-702`)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Annotated, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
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
    evaluation_time: datetime,
    ttl_minutes: int = 30,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, list[str]]:
    """Verify full approval + authoritative QA receipt + artifact bytes before issuing token."""
    if for_production:
        return None, ["production_publishing_disabled"]

    ok, errors = verify_release_approval(
        binding=binding,
        current_state=current_state,
        current_portfolio_revision=current_portfolio_revision,
        qa_report=qa_report,
        approval=approval,
        policy=policy,
        issuer_verifier=issuer_verifier,
        evaluation_time=evaluation_time,
        for_production=False,
        expected_qa_bindings=expected_qa_bindings,
        execution_receipt=execution_receipt,
        receipt_verifier=receipt_verifier,
        artifact_bytes=artifact_bytes,
        require_artifact_bytes=True,
    )
    if not ok or approval is None:
        return None, errors

    binding_digest = compute_candidate_binding_digest(binding)
    envelope = authority.issue_receipt(
        receipt_id=f"rcpt_appr_{approval.approval_id.removeprefix('appr_')}",
        purpose="release_approval",
        issuer_id=issuer_id,
        key_id=key_id,
        release_id=binding.release_id,
        payload_digest=binding_digest,
        evidence_classification="synthetic",
        issued_at=evaluation_time,
        expires_at=evaluation_time + timedelta(minutes=ttl_minutes),
    )
    return (
        AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=binding.release_id,
            binding_digest=binding_digest,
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
    qa_report: QAReport | None,
    expected_qa_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None,
    receipt_verifier: ReceiptVerifierProtocol | None,
    artifact_bytes: dict[str, bytes] | None,
    policy: ReleaseApprovalPolicy,
    authority: HmacReceiptAuthority,
    expected_issuer_id: str,
    key_id: str,
    evaluation_time: datetime,
    ttl_minutes: int = 15,
    for_production: bool = True,
) -> tuple[AuthenticatedTransitionToken | None, list[str]]:
    """Re-verify approval receipt, QA receipt, target, and exact artifacts before deployment."""
    errors: list[str] = []
    if for_production:
        return None, ["production_publishing_disabled"]

    if current_state != ReleaseState.APPROVED:
        errors.append("release_not_approved_for_deploy")
    if current_portfolio_revision != binding.expected_portfolio_revision:
        errors.append("portfolio_revision_changed")
    if deployment_target not in policy.allowed_deployment_targets:
        errors.append("unauthorized_deployment_target")

    _, inv_errors = verify_artifact_inventory(
        binding.public_asset_digests,
        artifact_bytes,
        require_bytes=True,
    )
    errors.extend(inv_errors)

    binding_digest = compute_candidate_binding_digest(binding)
    _, appr_env_errors = authority.verify_envelope(
        approval_envelope,
        expected_purpose="release_approval",
        expected_issuer_id=expected_issuer_id,
        expected_release_id=binding.release_id,
        expected_payload_digest=binding_digest,
        evaluation_time=evaluation_time,
        allow_synthetic=True,
    )
    errors.extend(appr_env_errors)

    if qa_report is None:
        errors.append("qa_report_missing")
    else:
        _, qa_errors = verify_trusted_qa_report(
            qa_report,
            expected_bindings=expected_qa_bindings,
            execution_receipt=execution_receipt,
            receipt_verifier=receipt_verifier,
            expected_candidate_id=binding.release_id,
            allow_synthetic=True,
        )
        errors.extend(qa_errors)

    if errors:
        return None, sorted(set(errors))

    envelope = authority.issue_receipt(
        receipt_id=f"rcpt_dep_{binding.release_id.removeprefix('rel_')}",
        purpose="deployment_authorization",
        issuer_id=expected_issuer_id,
        key_id=key_id,
        release_id=binding.release_id,
        payload_digest=binding_digest,
        evidence_classification="synthetic",
        issued_at=evaluation_time,
        expires_at=evaluation_time + timedelta(minutes=ttl_minutes),
    )
    return (
        AuthenticatedTransitionToken(
            purpose="deployment_authorization",
            release_id=binding.release_id,
            binding_digest=binding_digest,
            authority_mode="simulation",
            receipt_envelope=envelope,
        ),
        [],
    )

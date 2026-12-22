"""Read-only candidate preview and trusted approval boundary (`MOD-08`, `T-702` Part 1)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Annotated, Literal, Protocol

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.qa.models import QAReport
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseState,
    canonical_release_json,
    compute_candidate_binding_digest,
)


class ReleaseApprovalPolicy(StrictBaseModel):
    """Release approval policy defaulting to manual approval (`OQ-07` unresolved)."""

    manual_approval_required: StrictBool = True
    allowed_approvers: frozenset[StrictStr] = Field(default_factory=frozenset)
    require_production_qa: StrictBool = True
    max_approval_age_hours: StrictInt = Field(default=168, ge=1, le=2400)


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
) -> tuple[bool, list[str]]:
    """Fail-closed verification of release approval against exact candidate bindings & QA.

    Always leaves `release_ready=False` outside a live `T-702` trusted issuer; caller-supplied
    approval records alone can never authorize publication.
    """
    errors: list[str] = []

    if current_state != ReleaseState.AWAITING_APPROVAL:
        errors.append("release_not_approvable_state")

    if current_portfolio_revision != binding.expected_portfolio_revision:
        errors.append("portfolio_revision_changed")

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

    if approval is None:
        errors.append("approval_missing")
        return False, sorted(set(errors))

    if approval.decision != "approved":
        errors.append("approval_not_granted")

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
    elif not issuer_verifier.verify_approval_issuer(approval, expected_binding=binding):
        errors.append("approval_issuer_verification_failed")

    return not errors, sorted(set(errors))

"""Tests for 12-field release manifest integrity and approval boundary (`T-702` Part 1)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest
from pydantic import ValidationError

from careeros.knowledge.enums import ProvenanceSource
from careeros.qa.models import (
    REQUIRED_CORE_GATE_IDS,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.release.approval import (
    ReleaseApprovalPolicy,
    ReleaseApprovalSubmission,
    build_candidate_preview,
    verify_release_approval,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    LiveVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    canonical_release_json,
    compute_manifest_digest,
    validate_manifest_for_stage,
    validate_safe_public_asset_path,
    verify_manifest_integrity,
)

_T0 = datetime(2026, 12, 22, 1, 0, tzinfo=UTC)
_ASSET_BYTES = b"%PDF-1.4\n%%EOF\n"
_ASSET_SHA = f"sha256:{hashlib.sha256(_ASSET_BYTES).hexdigest()}"
_SHA_A = f"sha256:{'a' * 64}"
_SHA_B = f"sha256:{'b' * 64}"
_SHA_C = f"sha256:{'c' * 64}"


class _SyntheticApprovalVerifier:
    def __init__(self, accept: bool) -> None:
        self._accept = accept

    def verify_approval_issuer(
        self,
        approval: ReleaseApprovalSubmission,
        *,
        expected_binding: CandidateApprovalBinding,
    ) -> bool:
        return self._accept and approval.release_id == expected_binding.release_id


def _make_manifest(**overrides: object) -> ReleaseManifestV2:
    base = ReleaseManifestV2(
        release_id="rel_20261222_001",
        previous_release_id="rel_20261212_001",
        input_snapshot_digest=_SHA_A,
        expected_portfolio_revision="abc1234",
        approved_content_digest=_SHA_B,
        cv_pdf_digest=_ASSET_SHA,
        public_asset_digests={"public/cv/resume.pdf": _ASSET_SHA},
        rendering_tool_versions={"python": "3.12", "typst": "0.14.2"},
        approval_identity_or_policy="owner_manual:appr_001",
        validation_results={"qa_schema_integrity": "pass"},
        deployment_identifier="dep_001",
        live_verification_evidence=LiveVerificationEvidence(
            verified_at=_T0,
            site_http_status=200,
            cv_http_status=200,
            cv_live_sha256=_ASSET_SHA,
        ),
    )
    updated = base.model_copy(update=overrides)
    return updated.model_copy(update={"manifest_digest": compute_manifest_digest(updated)})


def _make_qa_report(
    *,
    classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic",
    core_qa_passed: bool = True,
    release_ready: bool = False,
) -> QAReport:
    gates = [
        QAGateResult(
            gate_id=gid,
            status=QAGateStatus.PASS if core_qa_passed else QAGateStatus.FAIL,
        )
        for gid in REQUIRED_CORE_GATE_IDS
    ]
    if release_ready:
        for gid in ("qa_playwright_visual", "qa_playwright_a11y", "qa_playwright_links"):
            gates.append(QAGateResult(gate_id=gid, status=QAGateStatus.PASS))
    bindings = QAReportBindings(snapshot_digest=_SHA_A)
    status = (
        QAStatus.RELEASE_READY
        if release_ready
        else (QAStatus.CORE_PASSED if core_qa_passed else QAStatus.FAILED)
    )
    digest = compute_qa_report_digest(
        schema_version="1.0.0",
        status=status,
        core_qa_passed=core_qa_passed,
        release_ready=release_ready,
        evidence_classification=classification,
        bindings=bindings,
        gates=gates,
    )
    return QAReport(
        status=status,
        core_qa_passed=core_qa_passed,
        release_ready=release_ready,
        evidence_classification=classification,
        bindings=bindings,
        gates=gates,
        report_digest=digest,
        evaluated_at=_T0,
    )


def _make_binding(qa_report: QAReport) -> CandidateApprovalBinding:
    return CandidateApprovalBinding(
        release_id="rel_20261222_001",
        previous_release_id="rel_20261212_001",
        input_snapshot_digest=_SHA_A,
        expected_portfolio_revision="abc1234",
        approved_content_digest=_SHA_B,
        cv_pdf_digest=_ASSET_SHA,
        public_asset_digests={"public/cv/resume.pdf": _ASSET_SHA},
        rendering_tool_versions={"python": "3.12", "typst": "0.14.2"},
        qa_report_digest=qa_report.report_digest,
        evidence_classification=qa_report.evidence_classification,
    )


def test_asset_path_safety_and_canonical_serialization() -> None:
    assert validate_safe_public_asset_path("public/cv/resume.pdf") == (True, None)
    assert validate_safe_public_asset_path("") == (False, "invalid_asset_path")
    assert validate_safe_public_asset_path("public\\cv.pdf") == (False, "invalid_asset_path")
    assert validate_safe_public_asset_path("C:/cv.pdf") == (False, "windows_drive_or_stream_path")
    assert validate_safe_public_asset_path("/etc/passwd") == (False, "absolute_asset_path")
    assert validate_safe_public_asset_path("../secret") == (False, "asset_path_traversal")
    assert validate_safe_public_asset_path(".github/workflows/ci.yml") == (
        False,
        "forbidden_asset_prefix",
    )

    with pytest.raises(ValidationError):
        CandidateApprovalBinding(
            release_id="rel_bad_001",
            input_snapshot_digest=_SHA_A,
            expected_portfolio_revision="abc1234",
            approved_content_digest=_SHA_B,
            cv_pdf_digest=_ASSET_SHA,
            public_asset_digests={"../evil.pdf": _ASSET_SHA},
            qa_report_digest=_SHA_C,
        )

    assert canonical_release_json({"b": 1, "a": 2}) == canonical_release_json({"a": 2, "b": 1})


def test_manifest_integrity_projection_and_stage_validation() -> None:
    full = _make_manifest()
    ok, errs = verify_manifest_integrity(
        full, artifact_bytes={"public/cv/resume.pdf": _ASSET_BYTES}
    )
    assert ok and errs == []

    # Projection into existing knowledge ReleaseManifest
    km = full.to_knowledge_manifest(
        state=ReleaseState.PUBLISHED,
        recorded_at=_T0,
        provenance=ProvenanceSource.SYSTEM,
        approval_id="appr_001",
    )
    assert km.id == full.release_id and km.state == "PUBLISHED"
    assert km.provenance == ProvenanceSource.SYSTEM

    # Tampered digest, missing digest, schema error, and bad/missing artifact bytes
    assert verify_manifest_integrity(full.model_copy(update={"manifest_digest": _SHA_C})) == (
        False,
        ["manifest_digest_mismatch"],
    )
    assert verify_manifest_integrity(full.model_copy(update={"manifest_digest": None})) == (
        False,
        ["manifest_digest_missing"],
    )
    assert verify_manifest_integrity(full.model_copy(update={"release_id": "bad"})) == (
        False,
        ["manifest_schema_invalid"],
    )
    _, errs_missing = verify_manifest_integrity(full, artifact_bytes={})
    assert "artifact_bytes_missing:public/cv/resume.pdf" in errs_missing
    _, errs_bad = verify_manifest_integrity(
        full, artifact_bytes={"public/cv/resume.pdf": b"tampered"}
    )
    assert "artifact_bytes_mismatch:public/cv/resume.pdf" in errs_bad

    # Stage-dependent checks: DRAFT rejects premature deployment/live fields
    ok_d, errs_d = validate_manifest_for_stage(full, ReleaseState.DRAFT)
    assert not ok_d
    assert "premature_deployment_identifier" in errs_d
    assert "premature_live_verification_evidence" in errs_d

    # Minimal DRAFT passes cleanly
    draft = _make_manifest(
        cv_pdf_digest=None,
        rendering_tool_versions={},
        approval_identity_or_policy=None,
        validation_results={},
        deployment_identifier=None,
        live_verification_evidence=None,
    )
    assert validate_manifest_for_stage(draft, ReleaseState.DRAFT) == (True, [])

    # PUBLISHED missing required fields fails closed
    _, errs_pub = validate_manifest_for_stage(draft, ReleaseState.PUBLISHED)
    for code in (
        "cv_pdf_digest_required",
        "rendering_tool_versions_required",
        "validation_results_required",
        "approval_identity_or_policy_required",
        "deployment_identifier_required",
        "live_verification_evidence_required",
    ):
        assert code in errs_pub

    # PUBLISHED with non-200 or mismatched CV digest fails closed
    bad_live = _make_manifest(
        live_verification_evidence=LiveVerificationEvidence(
            verified_at=_T0,
            site_http_status=502,
            cv_http_status=200,
            cv_live_sha256=_SHA_C,
        )
    )
    _, errs_live = validate_manifest_for_stage(bad_live, ReleaseState.PUBLISHED)
    assert "live_verification_http_not_200" in errs_live
    assert "live_cv_digest_mismatch" in errs_live

    # Full manifest passes PUBLISHED
    assert validate_manifest_for_stage(
        full,
        ReleaseState.PUBLISHED,
        artifact_bytes={"public/cv/resume.pdf": _ASSET_BYTES},
    ) == (True, [])


def test_preview_and_approval_boundary_controls() -> None:
    qa_syn = _make_qa_report(classification="synthetic", core_qa_passed=True, release_ready=False)
    binding = _make_binding(qa_syn)
    policy = ReleaseApprovalPolicy(allowed_approvers=frozenset({"owner_real"}))
    assert policy.manual_approval_required is True

    preview = build_candidate_preview(binding=binding, qa_report=qa_syn, policy=policy)
    assert preview.release_ready is False
    assert preview.manual_approval_required is True

    approval = ReleaseApprovalSubmission(
        approval_id="appr_001",
        release_id=binding.release_id,
        approver="owner_real",
        decision="approved",
        input_snapshot_digest=binding.input_snapshot_digest,
        expected_portfolio_revision=binding.expected_portfolio_revision,
        approved_content_digest=binding.approved_content_digest,
        cv_pdf_digest=binding.cv_pdf_digest,
        public_asset_digests=binding.public_asset_digests,
        qa_report_digest=binding.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )

    # Synthetic QA & approval succeed ONLY when for_production=False AND trusted verifier accepts
    ok_syn, errs_syn = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="abc1234",
        qa_report=qa_syn,
        approval=approval,
        policy=policy,
        issuer_verifier=_SyntheticApprovalVerifier(True),
        evaluation_time=_T0 + timedelta(hours=1),
        for_production=False,
    )
    assert ok_syn and errs_syn == []

    # Synthetic evidence NEVER authorizes production
    ok_prod, errs_prod = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="abc1234",
        qa_report=qa_syn,
        approval=approval,
        policy=policy,
        issuer_verifier=_SyntheticApprovalVerifier(True),
        evaluation_time=_T0 + timedelta(hours=1),
        for_production=True,
    )
    assert not ok_prod
    assert "synthetic_qa_not_production_authorized" in errs_prod
    assert "synthetic_approval_not_production_authorized" in errs_prod
    assert "qa_release_ready_false" in errs_prod

    # Missing approval, missing QA, terminal state, changed revision
    ok_miss, errs_miss = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.SUPERSEDED,
        current_portfolio_revision="other_sha",
        qa_report=None,
        approval=None,
        policy=policy,
        issuer_verifier=None,
        evaluation_time=_T0,
        for_production=False,
    )
    assert not ok_miss
    for code in (
        "release_not_approvable_state",
        "portfolio_revision_changed",
        "qa_report_missing",
        "approval_missing",
    ):
        assert code in errs_miss

    # Rejected/mismatched/unauthorized/stale/missing-verifier approval
    bad_appr = approval.model_copy(
        update={
            "decision": "rejected",
            "release_id": "rel_other_001",
            "approver": "intruder",
            "input_snapshot_digest": _SHA_C,
            "expected_portfolio_revision": "rev_other",
            "approved_content_digest": _SHA_C,
            "cv_pdf_digest": _SHA_C,
            "public_asset_digests": {},
            "qa_report_digest": _SHA_C,
            "approved_at": _T0 - timedelta(hours=300),
        }
    )
    qa_fail = _make_qa_report(classification="synthetic", core_qa_passed=False, release_ready=False)
    _, errs_bad = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="abc1234",
        qa_report=qa_fail,
        approval=bad_appr,
        policy=policy,
        issuer_verifier=None,
        evaluation_time=_T0,
        for_production=False,
    )
    for code in (
        "qa_report_digest_mismatch",
        "qa_core_not_passed",
        "approval_not_granted",
        "approval_release_id_mismatch",
        "approval_snapshot_digest_mismatch",
        "approval_portfolio_revision_mismatch",
        "approval_content_digest_mismatch",
        "approval_cv_digest_mismatch",
        "approval_asset_digests_mismatch",
        "approval_qa_digest_mismatch",
        "unauthorized_approver",
        "approval_stale",
        "approval_issuer_verifier_missing",
    ):
        assert code in errs_bad

    # Future timestamp & verifier rejection
    _, errs_fut = verify_release_approval(
        binding=binding,
        current_state=ReleaseState.AWAITING_APPROVAL,
        current_portfolio_revision="abc1234",
        qa_report=qa_syn,
        approval=approval.model_copy(update={"approved_at": _T0 + timedelta(hours=5)}),
        policy=policy,
        issuer_verifier=_SyntheticApprovalVerifier(False),
        evaluation_time=_T0,
        for_production=False,
    )
    assert "approval_timestamp_in_future" in errs_fut
    assert "approval_issuer_verification_failed" in errs_fut

"""Behavioral tests for scheduling, controller, CLI, workflow & CP-7 demo (`T-703`)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

import pytest

from careeros.automation.controller import (
    _SyntheticHttpTransport,
    evaluate_pipeline_eligibility,
    run_synthetic_pipeline_demo,
    select_permitted_action,
)
from careeros.automation.models import (
    PipelineAction,
    PipelineMode,
    PipelineRequest,
    build_github_run_id,
)
from careeros.cli import main as cli_main
from careeros.errors import InputValidationError, InvalidCheckpointError, ReleaseError
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.run import TriggerType
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.release.approval import (
    AuthorizationPayloadContext,
    NativeDeploymentPreparationBinding,
    ReleaseApprovalSubmission,
    compute_approval_digest,
    compute_authorization_payload_digest,
    compute_native_preparation_binding_digest,
)
from careeros.release.deployment import (
    DeploymentTargetConfig,
    build_deployment_plan,
    execute_native_atomic_deployment,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.provider import MockGitHubNativeTransport
from careeros.release.receipts import HmacReceiptAuthority, SigningKeyPolicy
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import InMemoryReleaseStorage, build_release_store_snapshot

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)


def test_build_github_run_id_valid_and_invalid() -> None:
    assert build_github_run_id("51383008810", "1") == "run_gh_51383008810_1"
    for bad_id, bad_att in (("", "1"), ("abc", "1"), ("123", ""), ("123", "x")):
        with pytest.raises(InputValidationError):
            build_github_run_id(bad_id, bad_att)
    with pytest.raises(InputValidationError):
        build_github_run_id("1" * 25, "1")


def test_scheduling_eligibility_240h_boundaries_and_continuation() -> None:
    # First execution is eligible
    first = evaluate_pipeline_eligibility(
        request=PipelineRequest(
            run_id="run_auto_first",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        checkpoint=SynchronisationCheckpoint(),
    )
    assert first.action == PipelineAction.RECONCILIATION_REQUIRED
    assert first.expensive_processing_required is True

    # 239h 59m 59s -> NOT_DUE (zero expensive processing)
    last_almost = _T0 - timedelta(hours=239, minutes=59, seconds=59)
    not_due_req = PipelineRequest(
        run_id="run_auto_notdue",
        mode=PipelineMode.RECONCILE_ONLY,
        trigger=TriggerType.SCHEDULE,
        now=_T0,
        for_production=False,
    )
    not_due_elig = evaluate_pipeline_eligibility(
        request=not_due_req,
        checkpoint=SynchronisationCheckpoint(last_successful_full_reconciliation=last_almost),
    )
    assert not_due_elig.action == PipelineAction.NOT_DUE
    assert not_due_elig.expensive_processing_required is False
    assert select_permitted_action(request=not_due_req, eligibility=not_due_elig)[0] == (
        PipelineAction.NOT_DUE
    )

    # Unapproved PUBLISH mode -> BLOCKED
    pub_blocked_req = PipelineRequest(
        run_id="run_auto_pubblk",
        mode=PipelineMode.PUBLISH,
        trigger=TriggerType.SCHEDULE,
        now=_T0,
        for_production=False,
    )
    assert (
        evaluate_pipeline_eligibility(
            request=pub_blocked_req,
            checkpoint=SynchronisationCheckpoint(last_successful_full_reconciliation=last_almost),
        ).action
        == PipelineAction.BLOCKED
    )

    # Pending continuation resumes even before 240h expiry
    cont = evaluate_pipeline_eligibility(
        request=PipelineRequest(
            run_id="run_auto_cont",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        checkpoint=SynchronisationCheckpoint(last_successful_full_reconciliation=last_almost),
        pending_continuation=True,
    )
    assert cont.action == PipelineAction.CONTINUATION_REQUIRED
    assert cont.expensive_processing_required is True

    # Exactly 240h with timezone offset normalization -> due
    ist = timezone(timedelta(hours=5, minutes=30))
    now_ist = _T0.astimezone(ist)
    last_240 = _T0 - timedelta(hours=240)
    exact = evaluate_pipeline_eligibility(
        request=PipelineRequest(
            run_id="run_auto_240",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=now_ist,
            for_production=False,
        ),
        checkpoint=SynchronisationCheckpoint(last_successful_full_reconciliation=last_240),
    )
    assert exact.scheduling.reconciliation_due is True
    assert exact.scheduling.elapsed_hours == 240.0

    # Future checkpoint fails closed
    with pytest.raises(InvalidCheckpointError):
        evaluate_pipeline_eligibility(
            request=PipelineRequest(
                run_id="run_auto_fut",
                mode=PipelineMode.RECONCILE_ONLY,
                trigger=TriggerType.SCHEDULE,
                now=_T0,
                for_production=False,
            ),
            checkpoint=SynchronisationCheckpoint(
                last_successful_full_reconciliation=_T0 + timedelta(hours=1)
            ),
        )


def test_controller_modes_precedence_and_production_gate() -> None:
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=_T0 - timedelta(hours=1))

    # Production execution unconditionally blocked
    prod_req = PipelineRequest(
        run_id="run_auto_prod",
        mode=PipelineMode.PREVIEW,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=True,
    )
    prod_elig = evaluate_pipeline_eligibility(request=prod_req, checkpoint=cp)
    with pytest.raises(ReleaseError) as exc_prod:
        select_permitted_action(request=prod_req, eligibility=prod_elig)
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Recovery blocks non-rollback modes, permits rollback
    rec_prev_req = PipelineRequest(
        run_id="run_auto_recp",
        mode=PipelineMode.PREVIEW,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=False,
    )
    rec_prev_elig = evaluate_pipeline_eligibility(
        request=rec_prev_req, checkpoint=cp, recovery_required=True
    )
    assert rec_prev_elig.action == PipelineAction.RECOVERY_REQUIRED
    act, reason = select_permitted_action(request=rec_prev_req, eligibility=rec_prev_elig)
    assert act == PipelineAction.BLOCKED
    assert reason == "recovery_blocks_non_rollback_execution"

    rec_rb_req = PipelineRequest(
        run_id="run_auto_recrb",
        mode=PipelineMode.ROLLBACK,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=False,
    )
    rec_rb_elig = evaluate_pipeline_eligibility(
        request=rec_rb_req,
        checkpoint=cp,
        recovery_required=True,
        has_last_verified_release=True,
    )
    act_rb, _ = select_permitted_action(request=rec_rb_req, eligibility=rec_rb_elig)
    assert act_rb == PipelineAction.RECOVERY_REQUIRED

    # DEPLOYING release routes to RESUME_DEPLOYMENT
    dep_req = PipelineRequest(
        run_id="run_auto_dep",
        mode=PipelineMode.RECONCILE_ONLY,
        trigger=TriggerType.SCHEDULE,
        now=_T0,
        for_production=False,
    )
    dep_elig = evaluate_pipeline_eligibility(
        request=dep_req, checkpoint=cp, pending_release_state=ReleaseState.DEPLOYING
    )
    assert dep_elig.action == PipelineAction.RESUME_DEPLOYMENT
    assert select_permitted_action(request=dep_req, eligibility=dep_elig)[0] == (
        PipelineAction.RESUME_DEPLOYMENT
    )

    # PREVIEW with AWAITING_APPROVAL candidate reports AWAITING_APPROVAL without advancing CP
    prev_aw = evaluate_pipeline_eligibility(
        request=PipelineRequest(
            run_id="run_auto_paw",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        checkpoint=cp,
        pending_release_state=ReleaseState.AWAITING_APPROVAL,
    )
    assert prev_aw.action == PipelineAction.AWAITING_APPROVAL
    assert prev_aw.scheduling.checkpoint == cp

    # APPROVE mode with & without AWAITING_APPROVAL
    ap_req = PipelineRequest(
        run_id="run_auto_ap",
        mode=PipelineMode.APPROVE,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=False,
    )
    ap_ok = evaluate_pipeline_eligibility(
        request=ap_req, checkpoint=cp, pending_release_state=ReleaseState.AWAITING_APPROVAL
    )
    assert select_permitted_action(request=ap_req, eligibility=ap_ok)[0] == (
        PipelineAction.AWAITING_APPROVAL
    )
    ap_no = evaluate_pipeline_eligibility(request=ap_req, checkpoint=cp)
    assert select_permitted_action(request=ap_req, eligibility=ap_no)[0] == PipelineAction.BLOCKED

    # PUBLISH mode ready vs blocked
    pub_req = PipelineRequest(
        run_id="run_auto_pub",
        mode=PipelineMode.PUBLISH,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=False,
    )
    assert (
        evaluate_pipeline_eligibility(
            request=pub_req, checkpoint=cp, pending_release_state=ReleaseState.APPROVED
        ).action
        == PipelineAction.RECONCILIATION_REQUIRED
    )
    assert evaluate_pipeline_eligibility(request=pub_req, checkpoint=cp).action == (
        PipelineAction.BLOCKED
    )

    # ROLLBACK mode with & without verified prior release
    rb_req = PipelineRequest(
        run_id="run_auto_rb",
        mode=PipelineMode.ROLLBACK,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=_T0,
        for_production=False,
    )
    assert (
        evaluate_pipeline_eligibility(
            request=rb_req, checkpoint=cp, has_last_verified_release=True
        ).action
        == PipelineAction.RECOVERY_REQUIRED
    )
    assert evaluate_pipeline_eligibility(request=rb_req, checkpoint=cp).action == (
        PipelineAction.BLOCKED
    )


def test_synthetic_pipeline_demo_completes_with_honest_synthetic_labels() -> None:
    report = run_synthetic_pipeline_demo(now=_T0, run_id="run_cp7_test_001")
    assert report.status == "completed"
    assert report.action == PipelineAction.COMPLETED
    assert report.evidence_classification == "synthetic"
    assert report.production_publishing_enabled is False
    assert report.checkpoint_advanced is False
    assert report.reconciliation_complete is False
    assert report.summary["synthetic_demo"] is True
    assert report.summary["qa_gates_actually_executed"] is False
    assert report.summary["full_reconciliation_cycle_executed"] is False
    assert report.summary["published_release_id"] == "rel_cp7_v1"
    assert report.summary["rolled_back_release_id"] == "rel_cp7_v2"
    assert report.summary["restored_state"] == "RESTORED"
    assert report.summary["distinct_forward_commit"] is True
    assert report.summary["recovery_required"] is False
    assert report.summary["live_production_modified"] is False
    assert report.summary["cp7_status"] == "pending_hosted_verification"


def test_synthetic_http_transport_missing_route_returns_404() -> None:
    transport = _SyntheticHttpTransport({})
    assert transport.transport_kind == "synthetic"
    resp = transport.fetch(
        url="https://portfolio.synth.invalid/missing",
        headers={},
        timeout_seconds=1.0,
        max_bytes=1024,
    )
    assert resp.status_code == 404
    assert resp.body == b""


def _run_native_deploy_with_reason(reason: str) -> tuple[MockGitHubNativeTransport, ReleaseState]:
    repo = "owner-synth/portfolio-synth"
    branch = "main"
    target = "portfolio_synth"
    rel_id = "rel_auth_001"
    dep_id = "dep_auth_001"
    cv_path = "public/cv/resume.pdf"
    cnt_path = "public/data/content.json"
    base_sha = "c" * 40
    issuer = "synth_ci_auth"
    policy_ver = "2.0.0"
    qa_exec = "exec_auth_001"
    snap_dig = f"sha256:{'5' * 64}"
    cv_bytes = b"%PDF-1.4\n%auth-test\n%%EOF\n"
    cv_sha = f"sha256:{hashlib.sha256(cv_bytes).hexdigest()}"
    portfolio = PortfolioContent(custom_sections={"summary": "Auth regression"})
    cnt_bytes = portfolio.canonical_json().encode("utf-8")
    cnt_canon = portfolio.compute_digest()
    cnt_raw = f"sha256:{hashlib.sha256(cnt_bytes).hexdigest()}"
    arts = {cv_path: cv_bytes, cnt_path: cnt_bytes}

    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    qa_bindings = QAReportBindings(
        snapshot_digest=snap_dig,
        source_revision=base_sha,
        portfolio_content_digest=cnt_canon,
        public_cv_pdf_digest=cv_sha,
    )
    qa_dig = compute_qa_report_digest(
        schema_version="1.0.0",
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=qa_bindings,
        gates=gates,
    )
    qa_report_dig = QAReport(
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=qa_bindings,
        gates=gates,
        report_digest=qa_dig,
        evaluated_at=_T0,
    ).report_digest

    auth = HmacReceiptAuthority(
        {"k1": b"synthetic-32-byte-signing-key-auth-01"},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({issuer}),
                authorized_purposes=frozenset(
                    {"qa_execution", "release_approval", "deployment_authorization"}
                ),
            )
        },
    )
    git_tr = MockGitHubNativeTransport(
        repository=repo,
        branch=branch,
        initial_commit_sha=base_sha,
        initial_files={"index.html": b"<html>base</html>"},
    )
    bnd = CandidateApprovalBinding(
        release_id=rel_id,
        input_snapshot_digest=snap_dig,
        expected_portfolio_revision=base_sha,
        approved_content_digest=cnt_canon,
        cv_pdf_digest=cv_sha,
        public_asset_digests={cv_path: cv_sha, cnt_path: cnt_raw},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=qa_report_dig,
        evidence_classification="synthetic",
    )
    base_man = ReleaseManifestV2(
        release_id=rel_id,
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        rendering_tool_versions=bnd.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    man = base_man.model_copy(update={"manifest_digest": compute_manifest_digest(base_man)})
    appr = ReleaseApprovalSubmission(
        approval_id="appr_auth_001",
        release_id=rel_id,
        approver="owner_synth",
        decision="approved",
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        qa_report_digest=bnd.qa_report_digest,
        approved_at=_T0,
        evidence_classification="synthetic",
    )
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="rel_auth_001_e1",
            release_id=rel_id,
            expected_revision=0,
            from_state=ReleaseState.DRAFT,
            to_state=ReleaseState.VALIDATING,
            occurred_at=_T0,
            actor="job_6",
            reason="validate",
        ),
    )
    rec = transition_release_state(
        rec,
        ReleaseTransitionEvent(
            event_id="rel_auth_001_e2",
            release_id=rel_id,
            expected_revision=1,
            from_state=ReleaseState.VALIDATING,
            to_state=ReleaseState.AWAITING_APPROVAL,
            occurred_at=_T0,
            actor="job_8",
            reason="await approval",
        ),
    )
    b_dig = compute_candidate_binding_digest(bnd)
    ev_appr = ReleaseTransitionEvent(
        event_id="rel_auth_001_e3",
        release_id=rel_id,
        expected_revision=2,
        from_state=ReleaseState.AWAITING_APPROVAL,
        to_state=ReleaseState.APPROVED,
        occurred_at=_T0,
        actor="owner_synth",
        reason="synthetic approval",
    )
    appr_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="release_approval",
            release_id=rel_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            qa_report_digest=qa_report_dig,
            qa_receipt_execution_id=qa_exec,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            expected_lifecycle_revision=2,
            expected_portfolio_revision=base_sha,
            event_digest=compute_event_payload_digest(ev_appr),
            policy_version=policy_ver,
        )
    )
    appr_env = auth.issue_receipt(
        receipt_id="rcpt_a_auth_001",
        purpose="release_approval",
        issuer_id=issuer,
        key_id="k1",
        release_id=rel_id,
        payload_digest=appr_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    approved = transition_release_state(
        rec,
        ev_appr,
        approval_authorization=AuthenticatedTransitionToken(
            purpose="release_approval",
            release_id=rel_id,
            binding_digest=b_dig,
            expected_payload_digest=appr_dig,
            authority_mode="simulation",
            receipt_envelope=appr_env,
        ),
        receipt_authority=auth,
        expected_issuer_id=issuer,
        expected_payload_digest=appr_dig,
        trusted_evaluation_time=_T0,
    )
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id=rel_id,
            manifests={rel_id: man},
            lifecycles={rel_id: approved},
            approvals={appr.approval_id: appr},
            receipts={appr_env.receipt_id: appr_env},
        )
    )
    persistence = AuthenticatedReleasePersistence(
        store, receipt_authority=auth, expected_issuer_id=issuer, allow_synthetic=True
    )
    cfg = DeploymentTargetConfig(
        repository=repo,
        branch=branch,
        deployment_target=target,
        allowed_content_paths=frozenset({cv_path, cnt_path}),
        max_retries=1,
    )
    plan = build_deployment_plan(
        binding=bnd,
        target_config=cfg,
        deployment_identifier=dep_id,
        current_head_sha=base_sha,
        existing_tree_paths=git_tr.read_tree_paths(repo, base_sha),
        artifact_bytes=arts,
    )
    prep = git_tr.prepare_native_commit(
        repository=repo,
        branch=branch,
        base_commit_sha=base_sha,
        files=arts,
        commit_message=plan.commit_message,
        plan_digest=plan.plan_digest,
    )
    ev_dep = ReleaseTransitionEvent(
        event_id="rel_auth_001_e4",
        release_id=rel_id,
        expected_revision=approved.revision,
        from_state=ReleaseState.APPROVED,
        to_state=ReleaseState.DEPLOYING,
        occurred_at=_T0,
        actor="job_9",
        reason=reason,
        deployment_target=target,
        deployment_identifier=dep_id,
        target_commit_sha=prep.prepared_commit_sha,
    )
    np_dig = compute_native_preparation_binding_digest(
        NativeDeploymentPreparationBinding(
            repository=prep.repository,
            branch=prep.branch,
            qualified_ref=prep.qualified_ref,
            base_commit_sha=prep.base_commit_sha,
            prepared_commit_sha=prep.prepared_commit_sha,
            prepared_tree_sha=prep.prepared_tree_sha,
            deployment_plan_digest=plan.plan_digest,
            artifact_digests=dict(sorted(bnd.public_asset_digests.items())),
            release_id=rel_id,
            deployment_identifier=dep_id,
        )
    )
    dep_dig = compute_authorization_payload_digest(
        AuthorizationPayloadContext(
            purpose="deployment_authorization",
            release_id=rel_id,
            binding_digest=b_dig,
            approval_id=appr.approval_id,
            approval_digest=compute_approval_digest(appr),
            approval_receipt_id=appr_env.receipt_id,
            qa_report_digest=qa_report_dig,
            qa_receipt_execution_id=qa_exec,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            expected_lifecycle_revision=approved.revision,
            expected_portfolio_revision=base_sha,
            deployment_target=target,
            deployment_identifier=dep_id,
            event_digest=compute_event_payload_digest(ev_dep),
            policy_version=policy_ver,
            native_preparation_digest=np_dig,
        )
    )
    dep_env = auth.issue_receipt(
        receipt_id="rcpt_d_auth_001",
        purpose="deployment_authorization",
        issuer_id=issuer,
        key_id="k1",
        release_id=rel_id,
        payload_digest=dep_dig,
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=2),
    )
    try:
        dep_res = execute_native_atomic_deployment(
            persistence=persistence,
            transport=git_tr,
            target_config=cfg,
            release_id=rel_id,
            approval_id=appr.approval_id,
            approval_receipt_id=appr_env.receipt_id,
            qa_receipt_execution_id=qa_exec,
            policy_version=policy_ver,
            deployment_identifier=dep_id,
            artifact_bytes=arts,
            deploy_event_id="rel_auth_001_e4",
            verify_event_id="rel_auth_001_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env,
            receipt_authority=auth,
            expected_issuer_id=issuer,
            evaluation_time=_T0,
            prepared_commit=prep,
            for_production=False,
        )
    except ReleaseError:
        assert git_tr.update_ref_calls == 0
        raise
    return git_tr, dep_res.persisted_state


def test_native_deployment_event_authorization_matching_vs_mismatched() -> None:
    git_tr, state = _run_native_deploy_with_reason("Authorized native deployment dep_auth_001")
    assert state == ReleaseState.VERIFYING
    assert git_tr.update_ref_calls == 1

    with pytest.raises(ReleaseError):
        _run_native_deploy_with_reason("Synthetic native deploy dep_auth_001")


def test_cli_automation_demo_and_evaluate_commands() -> None:
    out = StringIO()
    code = cli_main(["automation", "demo"], stdout=out)
    assert code == 0
    data = json.loads(out.getvalue())
    assert data["status"] == "completed"
    assert data["production_publishing_enabled"] is False
    assert data["reconciliation_complete"] is False

    out_ev = StringIO()
    code_ev = cli_main(
        [
            "automation",
            "evaluate",
            "--mode",
            "preview",
            "--now",
            "2026-12-26T02:00:00Z",
            "--run-id",
            "run_cli_auto_01",
        ],
        stdout=out_ev,
    )
    assert code_ev == 0
    assert json.loads(out_ev.getvalue())["action"] == "reconciliation_required"

    out_blk = StringIO()
    code_blk = cli_main(
        [
            "automation",
            "evaluate",
            "--mode",
            "publish",
            "--now",
            "2026-12-26T02:00:00Z",
            "--run-id",
            "run_cli_auto_02",
        ],
        stdout=out_blk,
    )
    assert code_blk == 2
    assert json.loads(out_blk.getvalue())["action"] == "blocked"

    out_prod = StringIO()
    code_prod = cli_main(
        [
            "automation",
            "evaluate",
            "--mode",
            "preview",
            "--now",
            "2026-12-26T02:00:00Z",
            "--for-production",
        ],
        stdout=out_prod,
    )
    assert code_prod == 2
    assert json.loads(out_prod.getvalue())["error_code"] == "PRODUCTION_PUBLISHING_DISABLED"


def test_cli_automation_evaluate_invalid_inputs_fail_closed() -> None:
    out_bad = StringIO()
    assert (
        cli_main(
            ["automation", "evaluate", "--mode", "nope", "--now", "2026-12-26T02:00:00Z"],
            stdout=out_bad,
        )
        == 2
    )
    out_bad_tr = StringIO()
    assert (
        cli_main(
            [
                "automation",
                "evaluate",
                "--mode",
                "preview",
                "--trigger",
                "nope",
                "--now",
                "2026-12-26T02:00:00Z",
            ],
            stdout=out_bad_tr,
        )
        == 2
    )
    out_bad_st = StringIO()
    assert (
        cli_main(
            [
                "automation",
                "evaluate",
                "--mode",
                "preview",
                "--pending-state",
                "NOPE",
                "--now",
                "2026-12-26T02:00:00Z",
            ],
            stdout=out_bad_st,
        )
        == 2
    )
    out_bad_sub = StringIO()
    assert cli_main(["automation"], stdout=out_bad_sub) == 2


def test_pipeline_workflow_security_and_cost_controls() -> None:
    wf_path = Path(".github/workflows/pipeline.yml")
    text = wf_path.read_text(encoding="utf-8")
    assert "name: CareerOS Automation Pipeline" in text
    assert "cron: '0 2 * * *'" in text
    assert "vars.CAREEROS_PIPELINE_SCHEDULE_ENABLED == 'true'" in text
    for mode in ("preview", "reconcile_only", "approve", "publish", "rollback"):
        assert f"- {mode}" in text
    assert "default: preview" in text
    assert "contents: read" in text
    assert "group: careeros-pipeline" in text
    assert "cancel-in-progress: false" in text
    assert "persist-credentials: false" in text
    assert "timeout-minutes: 2" in text
    assert "timeout-minutes: 10" in text
    assert "actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8" in text
    assert "actions/setup-python@e797f83bcb11b83ae66e0230d6156d7c80228e7c" in text
    assert "--require-hashes" in text
    assert (
        'if proc.returncode == 2 or act == "blocked":\n'
        '              status = "blocked"\n'
        '          elif act == "not_due":\n'
        '              status = "not_due"\n'
        "          else:\n"
        '              status = "eligible"'
    ) in text
    assert 'fh.write(f"status={status}\\n")' in text
    assert 'fh.write("status=failed\\n")' in text
    assert 'if proc.returncode == 2 or act == "blocked":\n              raise SystemExit(2)' in text
    assert (
        "needs.eligibility.outputs.status == 'eligible' && "
        "needs.eligibility.outputs.expensive == 'true'"
    ) in text
    assert '"executed_mode": "integrated_synthetic_demo"' in text
    assert 'assert data["reconciliation_complete"] is True' in text
    assert 'assert data["run_id"] == os.environ["PIPELINE_RUN_ID"]' in text
    assert 'assert s["core_qa_release_ready"] is False' in text
    assert 'assert s["browser_qa_status"] == "not_run"' in text
    # No untrusted direct interpolation of inputs.* into shell run blocks
    assert "run: |\n          ${{ inputs." not in text

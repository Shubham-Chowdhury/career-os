"""Behavioral tests for scheduling, controller, CLI, workflow & CP-7 demo (`T-703`)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

import pytest

from careeros.automation.controller import (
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
from careeros.release.models import ReleaseState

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


def test_synthetic_pipeline_demo_and_cli_commands() -> None:
    report = run_synthetic_pipeline_demo(now=_T0, run_id="run_cp7_test_001")
    assert report.status == "completed"
    assert report.evidence_classification == "synthetic"
    assert report.production_publishing_enabled is False
    assert report.checkpoint_advanced is False
    assert report.summary["restored_state"] == "RESTORED"
    assert report.summary["distinct_forward_commit"] is True
    assert report.summary["live_production_modified"] is False
    assert report.summary["cp7_status"] == "pending_hosted_verification"

    # CLI automation demo
    out = StringIO()
    code = cli_main(["automation", "demo"], stdout=out)
    assert code == 0
    data = json.loads(out.getvalue())
    assert data["status"] == "completed"
    assert data["production_publishing_enabled"] is False

    # CLI automation evaluate (preview -> 0, blocked publish -> 2, production -> 2, bad mode -> 2)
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
    # No untrusted direct interpolation of inputs.* into shell run blocks
    assert "run: |\n          ${{ inputs." not in text

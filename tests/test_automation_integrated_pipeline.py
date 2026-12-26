"""Behavioral & integration tests for vault-backed pipeline coordination (`016-B`)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path

import pytest

from careeros.automation.models import PipelineAction, PipelineMode, PipelineRequest
from careeros.automation.pipeline import (
    _build_synthetic_collector,
    execute_coordinated_pipeline,
    run_integrated_synthetic_pipeline,
)
from careeros.cli import main as cli_main
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.errors import ReleaseError
from careeros.models.run import TriggerType
from careeros.release.models import (
    CandidateApprovalBinding,
    ReleaseManifestV2,
    ReleaseState,
    compute_manifest_digest,
)
from careeros.release.persistence import AuthenticatedReleasePersistence
from careeros.release.receipts import HmacReceiptAuthority, SigningKeyPolicy
from careeros.release.state_machine import (
    ReleaseTransitionEvent,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import InMemoryReleaseStorage, build_release_store_snapshot
from careeros.vault.models import VaultStateBundle
from careeros.vault.store import FileVaultStorage, InMemoryVaultStorage

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
_BASE_SHA = "a" * 40


class _FailingRouter:
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> CollectorHttpResponse:
        del method, headers, timeout_seconds, max_response_bytes
        if "repos?per_page=100" in url:
            return CollectorHttpResponse(status_code=500, body=b'{"message":"Server Error"}')
        return CollectorHttpResponse(status_code=404, body=b'{"message":"Not Found"}')


def _failing_collector() -> GitHubCollector:
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, collect_releases=False)
    client = RateLimitedGitHubClient.from_policy(
        transport=_FailingRouter(),
        credential=GitHubTokenCredential(
            "ghp_synthetic_fail_canary", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy)


def _make_release_persistence(
    state: ReleaseState,
    *,
    last_verified_release_id: str | None = None,
    recovery_required: bool = False,
) -> AuthenticatedReleasePersistence:
    sha_zero = f"sha256:{'4' * 64}"
    bnd = CandidateApprovalBinding(
        release_id="rel_mode_001",
        input_snapshot_digest=sha_zero,
        expected_portfolio_revision=_BASE_SHA,
        approved_content_digest=sha_zero,
        cv_pdf_digest=sha_zero,
        public_asset_digests={"public/cv/resume.pdf": sha_zero},
        rendering_tool_versions={"python": "3.12"},
        qa_report_digest=sha_zero,
        evidence_classification="synthetic",
    )
    base_man = ReleaseManifestV2(
        release_id="rel_mode_001",
        input_snapshot_digest=bnd.input_snapshot_digest,
        expected_portfolio_revision=bnd.expected_portfolio_revision,
        approved_content_digest=bnd.approved_content_digest,
        cv_pdf_digest=bnd.cv_pdf_digest,
        public_asset_digests=bnd.public_asset_digests,
        rendering_tool_versions=bnd.rendering_tool_versions,
        validation_results={"qa_schema_integrity": "pass"},
    )
    man = base_man.model_copy(update={"manifest_digest": compute_manifest_digest(base_man)})
    rec = create_draft_release(candidate_binding=bnd, created_at=_T0)
    if state in {
        ReleaseState.VALIDATING,
        ReleaseState.AWAITING_APPROVAL,
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
        ReleaseState.VERIFYING,
    }:
        rec = transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="rel_mode_001_e1",
                release_id="rel_mode_001",
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=_T0,
                actor="job_6",
                reason="validate",
            ),
        )
    if state in {
        ReleaseState.AWAITING_APPROVAL,
        ReleaseState.APPROVED,
        ReleaseState.DEPLOYING,
        ReleaseState.VERIFYING,
    }:
        rec = transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id="rel_mode_001_e2",
                release_id="rel_mode_001",
                expected_revision=1,
                from_state=ReleaseState.VALIDATING,
                to_state=ReleaseState.AWAITING_APPROVAL,
                occurred_at=_T0,
                actor="job_8",
                reason="await approval",
            ),
        )
    if state == ReleaseState.APPROVED:
        rec = rec.model_copy(update={"state": ReleaseState.APPROVED, "revision": 3})
    elif state == ReleaseState.DEPLOYING:
        rec = rec.model_copy(update={"state": ReleaseState.DEPLOYING, "revision": 4})

    auth = HmacReceiptAuthority(
        {"k1": b"synthetic-32-byte-signing-key-mode-01"},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({"synth_mode_ci"}),
                authorized_purposes=frozenset({"release_approval"}),
            )
        },
    )
    store = InMemoryReleaseStorage(
        build_release_store_snapshot(
            revision=0,
            updated_at=_T0,
            pending_release_id="rel_mode_001",
            last_verified_release_id=last_verified_release_id,
            recovery_required=recovery_required,
            manifests={"rel_mode_001": man},
            lifecycles={"rel_mode_001": rec},
        )
    )
    return AuthenticatedReleasePersistence(
        store,
        receipt_authority=auth,
        expected_issuer_id="synth_mode_ci",
        allow_synthetic=True,
    )


def test_group_a_b_c_first_not_due_due_preview_and_partial_execution() -> None:
    storage = InMemoryVaultStorage()

    # Uninitialized vault without allow_initialize_vault -> blocked
    blk_uninit = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_uninit",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
        allow_initialize_vault=False,
    )
    assert blk_uninit.status == "blocked"
    assert blk_uninit.reason_code == "vault_uninitialized"

    # Production execution unconditionally rejected
    with pytest.raises(ReleaseError) as exc_prod:
        execute_coordinated_pipeline(
            request=PipelineRequest(
                run_id="run_int_prod",
                mode=PipelineMode.RECONCILE_ONLY,
                trigger=TriggerType.SCHEDULE,
                now=_T0,
                for_production=True,
            ),
            vault_storage=storage,
        )
    assert exc_prod.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # First-ever execution initializes vault, materializes repo, advances checkpoint
    first = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_first",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
        allow_initialize_vault=True,
    )
    assert first.status == "completed"
    assert first.reconciliation_complete is True
    assert first.checkpoint_advanced is True
    assert first.summary["collection_executed"] is True

    # 1 hour later -> NOT_DUE (no expensive processing, checkpoint unchanged)
    not_due = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_notdue",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=1),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
    )
    assert not_due.action == PipelineAction.NOT_DUE
    assert not_due.status == "skipped"
    assert not_due.expensive_processing_executed is False
    assert not_due.checkpoint_advanced is False

    # Manual PREVIEW runs collection without advancing full reconciliation checkpoint
    preview = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_preview",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0 + timedelta(hours=2),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(_BASE_SHA),
    )
    assert preview.status == "completed"
    assert preview.checkpoint_advanced is False
    bundle_after_prev, _ = storage.load_bundle()
    assert bundle_after_prev.checkpoint.last_successful_full_reconciliation == _T0

    # Partial/failed collection at 240h does NOT advance checkpoint or claim success
    partial = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_partial",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=240),
            for_production=False,
        ),
        vault_storage=storage,
        collector=_failing_collector(),
    )
    assert partial.status == "failed"
    assert partial.reconciliation_complete is False
    assert partial.checkpoint_advanced is False
    bundle_after_part, _ = storage.load_bundle()
    assert bundle_after_part.checkpoint.last_successful_full_reconciliation == _T0

    # Missing collector returns blocked
    no_col = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_int_nocol",
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.SCHEDULE,
            now=_T0 + timedelta(hours=241),
            for_production=False,
        ),
        vault_storage=storage,
        collector=None,
    )
    assert no_col.status == "blocked"
    assert no_col.reason_code == "collector_required_for_reconciliation"


def test_group_l_manual_mode_separation_and_pending_release_preservation() -> None:
    storage = InMemoryVaultStorage(VaultStateBundle.empty(now=_T0, run_id="run_init_modes"))

    # APPROVE mode: missing candidate -> blocked; waiting candidate without/with handler
    ap_no = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_ap_no",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
    )
    assert ap_no.status == "blocked"

    p_await = _make_release_persistence(ReleaseState.AWAITING_APPROVAL)
    ap_no_auth = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_ap_noauth",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
    )
    assert ap_no_auth.status == "blocked"
    assert ap_no_auth.reason_code == "approval_authorization_required"

    ap_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_ap_ok",
            mode=PipelineMode.APPROVE,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
        approve_handler=lambda rid: rid == "rel_mode_001",
    )
    assert ap_ok.status == "completed"
    assert ap_ok.reason_code == "candidate_approved"

    # PREVIEW preserves nonterminal pending release
    prev_pres = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_prev_pres",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
    )
    assert prev_pres.status == "blocked"
    assert prev_pres.reason_code == "nonterminal_pending_release_preserved"

    # PUBLISH mode: unapproved blocked, approved without/with handler
    pub_no = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_pub_no",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_await,
    )
    assert pub_no.status == "blocked"

    p_appr = _make_release_persistence(ReleaseState.APPROVED)
    pub_fail = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_pub_fail",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_appr,
        publish_handler=lambda _rid: False,
    )
    assert pub_fail.status == "blocked"
    assert pub_fail.reason_code == "publish_verification_or_auth_failed"

    pub_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_pub_ok",
            mode=PipelineMode.PUBLISH,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_appr,
        publish_handler=lambda rid: rid == "rel_mode_001",
    )
    assert pub_ok.status == "completed"
    assert pub_ok.reason_code == "synthetic_publish_completed"

    # ROLLBACK mode: without last_verified blocked, with last_verified checks handler
    rb_no = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_rb_no",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_appr,
    )
    assert rb_no.status == "blocked"

    p_rec = _make_release_persistence(
        ReleaseState.DEPLOYING,
        last_verified_release_id="rel_prev_001",
        recovery_required=True,
    )
    rb_fail = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_rb_fail",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rec,
        rollback_handler=lambda _rid: False,
    )
    assert rb_fail.status == "blocked"
    assert rb_fail.reason_code == "rollback_authorization_or_recovery_failed"

    rb_ok = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_rb_ok",
            mode=PipelineMode.ROLLBACK,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rec,
        rollback_handler=lambda rid: rid == "rel_prev_001",
    )
    assert rb_ok.status == "completed"
    assert rb_ok.reason_code == "synthetic_rollback_restored"

    # Recovery blocks non-rollback mode
    rec_blk = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id="run_mode_rec_blk",
            mode=PipelineMode.PREVIEW,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=_T0,
            for_production=False,
        ),
        vault_storage=storage,
        release_persistence=p_rec,
    )
    assert rec_blk.status == "blocked"
    assert rec_blk.reason_code == "recovery_blocks_non_rollback_execution"


def test_group_d_e_g_h_k_integrated_synthetic_pipeline_and_cli(tmp_path: Path) -> None:
    report = run_integrated_synthetic_pipeline(
        run_id="run_cp7_int_test_001",
        now=_T0,
        work_dir=tmp_path / "int_work",
        render_cv_artifacts=False,
    )
    assert report.status == "completed"
    assert report.evidence_classification == "synthetic"
    assert report.production_publishing_enabled is False
    assert report.reconciliation_complete is True
    assert report.checkpoint_advanced is True

    s = report.summary
    assert s["collection_executed"] is True
    assert s["reconciliation_complete"] is True
    assert s["checkpoint_advanced"] is True
    assert s["candidate_generated"] is True
    assert s["cv_rendered"] is False
    assert s["core_qa_executed"] is True
    assert s["core_qa_release_ready"] is False
    assert s["browser_qa_executed"] is False
    assert s["browser_qa_status"] == "not_run"
    assert s["approved_candidate_verified"] is True
    assert s["synthetic_publication_completed"] is True
    assert s["synthetic_rollback_verified"] is True
    assert s["prior_verified_release_restored"] is True
    assert s["distinct_forward_commit"] is True
    assert s["v2_http_verification_failed"] is True
    assert s["restored_state"] == "RESTORED"
    assert s["vault_repositories_materialized"] == 1
    assert s["live_production_modified"] is False
    assert s["cp7_status"] == "pending_hosted_verification"

    # Durable vault state actually persisted on disk and reloadable
    reloaded, _ = FileVaultStorage(tmp_path / "int_work" / "vault").load_bundle()
    assert len(reloaded.knowledge.repositories) == 1
    assert reloaded.checkpoint.last_successful_full_reconciliation == _T0

    # CLI automation integrated-demo (valid + invalid run-id)
    out = StringIO()
    code = cli_main(
        ["automation", "integrated-demo", "--run-id", "run_cli_int_001"],
        stdout=out,
    )
    assert code == 0
    data = json.loads(out.getvalue())
    assert data["status"] == "completed"
    assert data["run_id"] == "run_cli_int_001"
    assert data["summary"]["prior_verified_release_restored"] is True

    out_bad = StringIO()
    assert (
        cli_main(
            ["automation", "integrated-demo", "--run-id", "invalid_id"],
            stdout=out_bad,
        )
        == 2
    )

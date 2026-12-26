"""Vault-backed pipeline coordinator & integrated synthetic verification (`T-703`, `016-B`).

Connects existing CareerOS modules (`vault`, `collectors`, `cv`, `portfolio`, `qa`, `release`)
without duplicating schedulers, storage, QA, or release managers. Preserves `release_ready=False`
on `run_core_qa()` reports and never fabricates PASS results for `NOT_RUN` browser gates.
Production scheduling and publishing remain unconditionally disabled until Phase 8.
"""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import StrictBool, StrictStr

from careeros.automation.controller import (
    _SyntheticHttpTransport,
    _SyntheticPriorAuth,
    evaluate_pipeline_eligibility,
    select_permitted_action,
)
from careeros.automation.models import (
    PipelineAction,
    PipelineExecutionReport,
    PipelineMode,
    PipelineRequest,
)
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.render_models import CVRenderResult, RenderFormat
from careeros.cv.render_service import render_cv_documents
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.errors import ReleaseError, VaultUninitializedError
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import StrictBaseModel
from careeros.models.run import TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.models import PortfolioContent
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QACandidateIntent,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.qa.portfolio import InventoryCompletenessProof
from careeros.qa.service import QACandidateInput, run_core_qa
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
from careeros.release.http_verify import (
    HttpResponse,
    HttpVerificationTarget,
    verify_deployed_artifacts_http,
)
from careeros.release.models import (
    CandidateApprovalBinding,
    DeploymentVerificationEvidence,
    ReleaseManifestV2,
    ReleaseState,
    compute_candidate_binding_digest,
    compute_deployment_verification_digest,
    compute_manifest_digest,
)
from careeros.release.persistence import (
    AuthenticatedReleasePersistence,
    PersistenceAuthorizationContext,
)
from careeros.release.provider import MockGitHubNativeTransport
from careeros.release.publication import publish_verified_release
from careeros.release.receipts import HmacReceiptAuthority, SigningKeyPolicy
from careeros.release.rollback import (
    RollbackAuthorizationBinding,
    compute_rollback_authorization_digest,
    execute_forward_rollback,
    finalize_rollback_recovery,
)
from careeros.release.state_machine import (
    AuthenticatedTransitionToken,
    RecoveryPayloadContext,
    ReleaseTransitionEvent,
    compute_event_payload_digest,
    compute_recovery_payload_digest,
    create_draft_release,
    transition_release_state,
)
from careeros.release.store import InMemoryReleaseStorage, build_release_store_snapshot
from careeros.release.verification import (
    RecoveryVerificationEvidence,
    SyntheticDeploymentVerifier,
    SyntheticRecoveryVerifier,
    compute_recovery_verification_digest,
)
from careeros.vault.models import VaultStateBundle
from careeros.vault.orchestrator import CollectionCycleSummary, run_vault_collection_cycle
from careeros.vault.store import FileVaultStorage, InMemoryVaultStorage, VaultStorage

_TERMINAL_RELEASE_STATES = frozenset(
    {ReleaseState.PUBLISHED, ReleaseState.RESTORED, ReleaseState.SUPERSEDED}
)


class IntegratedPipelineEvidence(StrictBaseModel):
    """Derived evidence flags separating actual execution from unexecuted/synthetic stages."""

    collection_executed: StrictBool = False
    reconciliation_complete: StrictBool = False
    checkpoint_advanced: StrictBool = False
    candidate_generated: StrictBool = False
    cv_rendered: StrictBool = False
    core_qa_executed: StrictBool = False
    core_qa_passed: StrictBool = False
    core_qa_status: StrictStr = "not_run"
    core_qa_release_ready: StrictBool = False
    core_qa_report_digest: StrictStr | None = None
    browser_qa_executed: StrictBool = False
    browser_qa_status: Literal["not_run", "passed", "failed"] = "not_run"
    approved_candidate_verified: StrictBool = False
    synthetic_publication_completed: StrictBool = False
    synthetic_rollback_verified: StrictBool = False
    prior_verified_release_restored: StrictBool = False
    distinct_forward_commit: StrictBool = False
    live_production_modified: StrictBool = False


def execute_coordinated_pipeline(
    *,
    request: PipelineRequest,
    vault_storage: VaultStorage,
    collector: GitHubCollector | None = None,
    release_persistence: AuthenticatedReleasePersistence | None = None,
    allow_initialize_vault: bool = False,
    approve_handler: Callable[[str], bool] | None = None,
    publish_handler: Callable[[str], bool] | None = None,
    rollback_handler: Callable[[str], bool] | None = None,
) -> PipelineExecutionReport:
    """Coordinate execution strictly from authoritative vault & release storage state."""
    if request.for_production:
        raise ReleaseError(
            "Unqualified production pipeline execution is disabled until Phase 8.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    vault_initialized = True
    try:
        bundle, _ = vault_storage.load_bundle()
    except VaultUninitializedError:
        if not allow_initialize_vault:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="vault_uninitialized",
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        vault_initialized = False
        bundle = VaultStateBundle.empty(now=request.now, run_id=request.run_id)

    checkpoint: SynchronisationCheckpoint = bundle.checkpoint
    pending_continuation = bundle.continuation is not None

    recovery_required = False
    pending_release_id: str | None = None
    pending_release_state: ReleaseState | None = None
    last_verified_release_id: str | None = None
    has_last_verified = False

    if release_persistence is not None:
        rel_snap = release_persistence.load_snapshot()
        recovery_required = rel_snap.recovery_required
        pending_release_id = rel_snap.pending_release_id
        last_verified_release_id = rel_snap.last_verified_release_id
        has_last_verified = bool(last_verified_release_id)
        if pending_release_id is not None and pending_release_id in rel_snap.lifecycles:
            pending_release_state = rel_snap.lifecycles[pending_release_id].state

    eligibility = evaluate_pipeline_eligibility(
        request=request,
        checkpoint=checkpoint,
        pending_continuation=pending_continuation,
        recovery_required=recovery_required,
        pending_release_state=pending_release_state,
        has_last_verified_release=has_last_verified,
    )
    action, reason = select_permitted_action(request=request, eligibility=eligibility)

    if action == PipelineAction.NOT_DUE:
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.NOT_DUE,
            status="skipped",
            reason_code=reason,
            expensive_processing_executed=False,
            checkpoint_advanced=False,
            reconciliation_complete=False,
            release_id=pending_release_id,
            last_verified_release_id=last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if action == PipelineAction.BLOCKED:
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.BLOCKED,
            status="blocked",
            reason_code=reason,
            release_id=pending_release_id,
            last_verified_release_id=last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if request.mode == PipelineMode.APPROVE:
        if pending_release_id is None or pending_release_state != ReleaseState.AWAITING_APPROVAL:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="no_candidate_awaiting_approval",
                release_id=pending_release_id,
                last_verified_release_id=last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        if (
            release_persistence is None
            or approve_handler is None
            or not approve_handler(pending_release_id)
        ):
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="approval_authorization_required",
                release_id=pending_release_id,
                last_verified_release_id=last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        post_appr_snap = release_persistence.load_snapshot()
        post_appr_lc = post_appr_snap.lifecycles.get(pending_release_id)
        if post_appr_lc is None or post_appr_lc.state != ReleaseState.APPROVED:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="approval_not_persisted",
                release_id=pending_release_id,
                last_verified_release_id=post_appr_snap.last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.COMPLETED,
            status="completed",
            reason_code="candidate_approved",
            expensive_processing_executed=False,
            release_id=pending_release_id,
            last_verified_release_id=post_appr_snap.last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if request.mode == PipelineMode.PUBLISH:
        if pending_release_id is None or pending_release_state not in {
            ReleaseState.APPROVED,
            ReleaseState.VERIFYING,
        }:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="candidate_not_approved_for_publish",
                release_id=pending_release_id,
                last_verified_release_id=last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        if (
            release_persistence is None
            or publish_handler is None
            or not publish_handler(pending_release_id)
        ):
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="publish_verification_or_auth_failed",
                release_id=pending_release_id,
                last_verified_release_id=last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        post_pub_snap = release_persistence.load_snapshot()
        post_pub_lc = post_pub_snap.lifecycles.get(pending_release_id)
        if (
            post_pub_lc is None
            or post_pub_lc.state != ReleaseState.PUBLISHED
            or post_pub_snap.last_verified_release_id != pending_release_id
            or post_pub_lc.deployment_record.deployment_verification_evidence is None
        ):
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="publish_not_persisted_or_unverified",
                release_id=pending_release_id,
                last_verified_release_id=post_pub_snap.last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.COMPLETED,
            status="completed",
            reason_code="synthetic_publish_completed",
            expensive_processing_executed=True,
            release_id=pending_release_id,
            last_verified_release_id=post_pub_snap.last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if request.mode == PipelineMode.ROLLBACK:
        if last_verified_release_id is None:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="no_verified_prior_release_for_rollback",
                release_id=pending_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        if (
            release_persistence is None
            or rollback_handler is None
            or not rollback_handler(last_verified_release_id)
        ):
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="rollback_authorization_or_recovery_failed",
                release_id=pending_release_id,
                last_verified_release_id=last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        post_rb_snap = release_persistence.load_snapshot()
        post_rb_lc = (
            post_rb_snap.lifecycles.get(pending_release_id)
            if pending_release_id is not None
            else None
        )
        prior_preserved = post_rb_snap.last_verified_release_id == last_verified_release_id
        pending_restored = pending_release_id is None or (
            post_rb_lc is not None and post_rb_lc.state == ReleaseState.RESTORED
        )
        if not prior_preserved or post_rb_snap.recovery_required or not pending_restored:
            return PipelineExecutionReport(
                run_id=request.run_id,
                mode=request.mode,
                trigger=request.trigger,
                evaluated_at=request.now,
                action=PipelineAction.BLOCKED,
                status="blocked",
                reason_code="rollback_not_persisted_or_unverified",
                release_id=pending_release_id,
                last_verified_release_id=post_rb_snap.last_verified_release_id,
                evidence_classification="synthetic",
                production_publishing_enabled=False,
            )
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.COMPLETED,
            status="completed",
            reason_code="synthetic_rollback_restored",
            expensive_processing_executed=True,
            release_id=pending_release_id,
            last_verified_release_id=post_rb_snap.last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if (
        request.mode == PipelineMode.PREVIEW
        and pending_release_state is not None
        and pending_release_state not in _TERMINAL_RELEASE_STATES
        and pending_release_id is not None
    ):
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.AWAITING_APPROVAL
            if pending_release_state == ReleaseState.AWAITING_APPROVAL
            else PipelineAction.RESUME_DEPLOYMENT,
            status="blocked",
            reason_code="nonterminal_pending_release_preserved",
            release_id=pending_release_id,
            last_verified_release_id=last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    if collector is None:
        return PipelineExecutionReport(
            run_id=request.run_id,
            mode=request.mode,
            trigger=request.trigger,
            evaluated_at=request.now,
            action=PipelineAction.BLOCKED,
            status="blocked",
            reason_code="collector_required_for_reconciliation",
            release_id=pending_release_id,
            last_verified_release_id=last_verified_release_id,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    prev_full = checkpoint.last_successful_full_reconciliation if vault_initialized else None
    eval_trigger = (
        TriggerType.MANUAL_PREVIEW if request.mode == PipelineMode.PREVIEW else request.trigger
    )
    summary: CollectionCycleSummary = run_vault_collection_cycle(
        storage=vault_storage,
        collector=collector,
        now=request.now,
        run_id=request.run_id,
        trigger=eval_trigger,
        interval_hours=request.interval_hours,
        allow_initialize=allow_initialize_vault,
    )
    next_full = summary.last_successful_full_reconciliation
    checkpoint_advanced = next_full is not None and next_full != prev_full
    is_complete = summary.complete_inventory and summary.status == "completed"
    report_status: Literal["completed", "skipped", "blocked", "failed"] = (
        "completed" if is_complete else ("skipped" if not summary.executed else "failed")
    )
    report_action = (
        PipelineAction.COMPLETED
        if is_complete
        else (PipelineAction.CONTINUATION_REQUIRED if summary.pending_continuation else action)
    )
    if not is_complete and summary.executed and not summary.pending_continuation:
        report_action = PipelineAction.FAILED

    return PipelineExecutionReport(
        run_id=request.run_id,
        mode=request.mode,
        trigger=eval_trigger,
        evaluated_at=request.now,
        action=report_action,
        status=report_status,
        reason_code=(
            "manual_preview_completed"
            if request.mode == PipelineMode.PREVIEW and is_complete
            else ("reconciliation_completed" if is_complete else "reconciliation_incomplete")
        ),
        expensive_processing_executed=summary.executed,
        checkpoint_advanced=checkpoint_advanced,
        reconciliation_complete=is_complete,
        release_id=pending_release_id,
        last_verified_release_id=last_verified_release_id,
        evidence_classification="synthetic",
        production_publishing_enabled=False,
        summary={
            "collection_executed": summary.executed,
            "collection_status": summary.status,
            "observed_count": summary.observed_count,
            "pending_continuation": summary.pending_continuation,
            "discovery_complete": summary.discovery_complete,
            "complete_inventory": summary.complete_inventory,
            "vault_revision": summary.revision_id,
            "live_production_modified": False,
        },
    )


class _StaticGitHubRouter:
    def __init__(self, routes: dict[str, CollectorHttpResponse]) -> None:
        self._routes = routes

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
        return self._routes.get(
            url, CollectorHttpResponse(status_code=404, body=b'{"message":"Not Found"}')
        )


def _ok_json(payload: object) -> CollectorHttpResponse:
    return CollectorHttpResponse(status_code=200, body=json.dumps(payload).encode("utf-8"))


def _b64_file(path: str, text: str) -> dict[str, object]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "path": path,
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def _build_synthetic_collector(head_sha: str) -> GitHubCollector:
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, collect_releases=True)
    repo_obj = {
        "id": 1001,
        "node_id": "R_cp7_001",
        "full_name": "synth-owner/telemetry-engine",
        "owner": {"login": "synth-owner", "id": 42},
        "description": "Deterministic synthetic repository for CP-7 verification",
        "topics": ["python", "telemetry"],
        "default_branch": "main",
        "visibility": "public",
        "private": False,
        "fork": False,
        "archived": False,
        "pushed_at": "2026-12-25T12:00:00Z",
    }
    repo_base = "https://api.github.com/repos/synth-owner/telemetry-engine"
    routes = {
        "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated": (
            _ok_json([repo_obj])
        ),
        f"{repo_base}/commits/main": _ok_json({"sha": head_sha}),
        f"{repo_base}/readme?ref={head_sha}": _ok_json(
            _b64_file("README.md", "# Telemetry Engine\nSynthetic evidence fixture.\n")
        ),
        f"{repo_base}/contents/pyproject.toml?ref={head_sha}": _ok_json(
            _b64_file("pyproject.toml", "[project]\nname='telemetry-engine'\n")
        ),
        f"{repo_base}/languages": _ok_json({"Python": 1200}),
        f"{repo_base}/commits?sha={head_sha}&per_page=20": _ok_json([]),
        f"{repo_base}/releases/latest": _ok_json({"tag_name": "v1.0.0"}),
    }
    client = RateLimitedGitHubClient.from_policy(
        transport=_StaticGitHubRouter(routes),
        credential=GitHubTokenCredential(
            "ghp_synthetic_cp7_token_canary", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy)


def _synthetic_fixture_qa_digest(
    *,
    snapshot_digest: str,
    base_sha: str,
    content_digest: str,
    cv_sha: str,
    now: datetime,
) -> str:
    """Build synthetic release-binding QA fixture digest for the simulated deploy step.

    Separate from the real `run_core_qa()` report recorded in `IntegratedPipelineEvidence`.
    """
    gates = [QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_CORE_GATE_IDS]
    gates.extend(
        QAGateResult(gate_id=g, status=QAGateStatus.PASS) for g in REQUIRED_BROWSER_GATE_IDS
    )
    bindings = QAReportBindings(
        snapshot_digest=snapshot_digest,
        source_revision=base_sha,
        portfolio_content_digest=content_digest,
        public_cv_pdf_digest=cv_sha,
    )
    dig = compute_qa_report_digest(
        schema_version="1.0.0",
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
    )
    return QAReport(
        status=QAStatus.RELEASE_READY,
        core_qa_passed=True,
        release_ready=True,
        evidence_classification="synthetic",
        bindings=bindings,
        gates=gates,
        report_digest=dig,
        evaluated_at=now,
    ).report_digest


def run_integrated_synthetic_pipeline(
    *,
    run_id: str,
    now: datetime | None = None,
    work_dir: Path | None = None,
    render_cv_artifacts: bool = False,
) -> PipelineExecutionReport:
    """Run genuine vault collection, CV/portfolio generation, real `run_core_qa()`,
    and a clearly labeled synthetic release/rollback lifecycle.

    Never writes to live GitHub, Portfolio-v2, or career-vault.
    Never alters `run_core_qa()` invariants (`release_ready=False`, browser gates `NOT_RUN`).
    """
    eval_time = now if now is not None else datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
    eval_date = date(eval_time.year, eval_time.month, eval_time.day)
    base_sha = "a" * 40
    storage: VaultStorage = (
        FileVaultStorage(work_dir / "vault") if work_dir is not None else InMemoryVaultStorage()
    )

    # Stage 1: Real vault-backed collection & reconciliation
    recon_report = execute_coordinated_pipeline(
        request=PipelineRequest(
            run_id=run_id,
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            now=eval_time,
            for_production=False,
        ),
        vault_storage=storage,
        collector=_build_synthetic_collector(base_sha),
        allow_initialize_vault=True,
    )
    bundle, _ = storage.load_bundle()
    evidence = IntegratedPipelineEvidence(
        collection_executed=bool(recon_report.summary.get("collection_executed")),
        reconciliation_complete=recon_report.reconciliation_complete,
        checkpoint_advanced=recon_report.checkpoint_advanced,
        live_production_modified=False,
    )

    # Stage 2: Real CV + portfolio composition (and real PDF/DOCX render when enabled)
    cv_snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in cv_snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in cv_snap.claims if c.entity_id == "proj_cvpub01")
    cv_snap = cv_snap.model_copy(
        update={
            "approvals": [
                *cv_snap.approvals,
                ApprovalRecord(
                    id="appr_intproj1",
                    target_id=pub_proj.id,
                    target_digest=record_content_digest(pub_proj),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=eval_time,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=eval_time,
                    updated_at=eval_time,
                ),
                ApprovalRecord(
                    id="appr_intclm1",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=eval_time,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=eval_time,
                    updated_at=eval_time,
                ),
            ]
        }
    )
    contact_policy = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])
    cv_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=contact_policy,
        generated_at=eval_time,
    )
    cv_res = generate_cv_candidate(cv_snap, cv_req, owner_contact_policy=contact_policy)
    port_res = compose_public_portfolio_content(cv_snap, evaluation_date=eval_date)
    if (
        cv_res.status != "ready"
        or cv_res.document is None
        or cv_res.renderer_safe_document is None
        or port_res.content is None
    ):
        return PipelineExecutionReport(
            run_id=run_id,
            mode=PipelineMode.RECONCILE_ONLY,
            trigger=TriggerType.WORKFLOW_DISPATCH,
            evaluated_at=eval_time,
            action=PipelineAction.FAILED,
            status="failed",
            reason_code="candidate_generation_failed",
            expensive_processing_executed=True,
            checkpoint_advanced=evidence.checkpoint_advanced,
            reconciliation_complete=evidence.reconciliation_complete,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
            summary={
                "collection_executed": evidence.collection_executed,
                "reconciliation_complete": evidence.reconciliation_complete,
                "checkpoint_advanced": evidence.checkpoint_advanced,
                "candidate_generated": False,
                "cv_rendered": False,
                "core_qa_executed": False,
                "core_qa_release_ready": False,
                "browser_qa_executed": False,
                "browser_qa_status": "not_run",
                "live_production_modified": False,
                "cp7_status": "pending_hosted_verification",
            },
        )
    candidate_generated = True
    portfolio: PortfolioContent = port_res.content

    cv_render_res = None
    pdf_bytes: bytes | None = None
    docx_bytes: bytes | None = None
    if render_cv_artifacts and candidate_generated:

        def _render_and_read(out_dir: Path) -> tuple[CVRenderResult, bytes | None, bytes | None]:
            res = render_cv_documents(
                cv_snap,
                cv_req,
                cv_res,
                output_dir=out_dir,
                formats=(RenderFormat.PDF, RenderFormat.DOCX),
                owner_contact_policy=contact_policy,
                rendered_at=eval_time,
            )
            r_pdf: bytes | None = None
            r_docx: bytes | None = None
            if res.status == "rendered":
                pdf_rep = next((a for a in res.artifacts if a.format == RenderFormat.PDF), None)
                docx_rep = next((a for a in res.artifacts if a.format == RenderFormat.DOCX), None)
                if pdf_rep is not None:
                    r_pdf = (out_dir / pdf_rep.filename).read_bytes()
                if docx_rep is not None:
                    r_docx = (out_dir / docx_rep.filename).read_bytes()
            return res, r_pdf, r_docx

        if work_dir is not None:
            render_dir = work_dir / "cv_render"
            render_dir.mkdir(parents=True, exist_ok=True)
            cv_render_res, pdf_bytes, docx_bytes = _render_and_read(render_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="careeros_int_") as tmp:
                cv_render_res, pdf_bytes, docx_bytes = _render_and_read(Path(tmp))

    cv_rendered = bool(pdf_bytes and docx_bytes)

    # Stage 3: Real run_core_qa() — preserve exact returned report & release_ready=False
    coll_sha = (
        f"sha256:{hashlib.sha256(bundle.knowledge.compute_digest().encode('utf-8')).hexdigest()}"
    )
    qa_cand = QACandidateInput(
        snapshot=cv_snap,
        evaluation_date=eval_date,
        source_revision=base_sha,
        intent=QACandidateIntent.SEMANTIC_PREVIEW,
        evidence_classification="synthetic",
        cv_document=cv_res.document,
        cv_view=cv_res.renderer_safe_document,
        cv_template=CVTemplateConfig(),
        cv_render_result=cv_render_res,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        portfolio_content=port_res.content,
        inventory_proof=InventoryCompletenessProof(
            source_revision=base_sha,
            complete=recon_report.reconciliation_complete,
            status="complete" if recon_report.reconciliation_complete else "partial",
            collection_digest=coll_sha,
        ),
        allowed_public_emails={"public@example.dev"},
        restricted_canaries={"private_canary@example.invalid"},
    )
    qa_report = run_core_qa(qa_cand, owner_contact_policy=contact_policy, evaluated_at=eval_time)

    # Stage 4: Synthetic release lifecycle (v1 publish -> v2 HTTP fail -> rollback -> RESTORED)
    origin = "https://portfolio.synth.invalid"
    host = "portfolio.synth.invalid"
    repo = "owner-synth/portfolio-synth"
    branch = "main"
    target = "portfolio_synth"
    cv_path = "public/cv/resume.pdf"
    cnt_path = "public/data/content.json"
    issuer = "synth_ci_cp7_int"
    verifier_id = "http_verifier_cp7_int"
    policy_ver = "2.0.0"
    qa_exec = f"exec_{run_id}"
    key = b"synthetic-32-byte-signing-key-int-001"
    auth = HmacReceiptAuthority(
        {"k1": key},
        key_policies={
            "k1": SigningKeyPolicy(
                key_id="k1",
                authorized_issuers=frozenset({issuer}),
                authorized_purposes=frozenset(
                    {
                        "qa_execution",
                        "release_approval",
                        "deployment_authorization",
                        "deployment_verification",
                        "recovery_verification",
                    }
                ),
            )
        },
    )
    git_tr = MockGitHubNativeTransport(
        repository=repo,
        branch=branch,
        initial_commit_sha=base_sha,
        initial_files={"index.html": b"<html>preserved</html>"},
    )
    # Note (FIX-005): Stage 4 uses a separate synthetic fixture QA digest and placeholder PDF
    # bytes when render_cv_artifacts=False. It is NOT end-to-end QA-bound publication.
    cnt_bytes = portfolio.canonical_json().encode("utf-8")
    cnt_canon = portfolio.compute_digest()
    cnt_raw = f"sha256:{hashlib.sha256(cnt_bytes).hexdigest()}"
    cv_v1 = pdf_bytes if pdf_bytes else b"%PDF-1.4\n%synth-int-v1\n%%EOF\n"
    cv_v2 = b"%PDF-1.4\n%synth-int-v2-bad\n%%EOF\n"
    kb_digest = cv_snap.compute_digest()

    def _deploy_step(
        persistence: AuthenticatedReleasePersistence | None,
        rel_id: str,
        dep_id: str,
        parent_sha: str,
        cv_bytes: bytes,
        *,
        publish: bool,
        simulate_http_failure: bool = False,
    ) -> tuple[AuthenticatedReleasePersistence, ReleaseManifestV2, str, bool]:
        cv_sha = f"sha256:{hashlib.sha256(cv_bytes).hexdigest()}"
        arts = {cv_path: cv_bytes, cnt_path: cnt_bytes}
        qa_dig = _synthetic_fixture_qa_digest(
            snapshot_digest=kb_digest,
            base_sha=parent_sha,
            content_digest=cnt_canon,
            cv_sha=cv_sha,
            now=eval_time,
        )
        bnd = CandidateApprovalBinding(
            release_id=rel_id,
            input_snapshot_digest=kb_digest,
            expected_portfolio_revision=parent_sha,
            approved_content_digest=cnt_canon,
            cv_pdf_digest=cv_sha,
            public_asset_digests={cv_path: cv_sha, cnt_path: cnt_raw},
            rendering_tool_versions={"python": "3.12"},
            qa_report_digest=qa_dig,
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
            approval_id=f"appr_{rel_id.removeprefix('rel_')}",
            release_id=rel_id,
            approver="owner_synth",
            decision="approved",
            input_snapshot_digest=bnd.input_snapshot_digest,
            expected_portfolio_revision=bnd.expected_portfolio_revision,
            approved_content_digest=bnd.approved_content_digest,
            cv_pdf_digest=bnd.cv_pdf_digest,
            public_asset_digests=bnd.public_asset_digests,
            qa_report_digest=bnd.qa_report_digest,
            approved_at=eval_time,
            evidence_classification="synthetic",
        )
        rec = create_draft_release(candidate_binding=bnd, created_at=eval_time)
        rec = transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id=f"{rel_id}_e1",
                release_id=rel_id,
                expected_revision=0,
                from_state=ReleaseState.DRAFT,
                to_state=ReleaseState.VALIDATING,
                occurred_at=eval_time,
                actor="job_6",
                reason="validate",
            ),
        )
        rec = transition_release_state(
            rec,
            ReleaseTransitionEvent(
                event_id=f"{rel_id}_e2",
                release_id=rel_id,
                expected_revision=1,
                from_state=ReleaseState.VALIDATING,
                to_state=ReleaseState.AWAITING_APPROVAL,
                occurred_at=eval_time,
                actor="job_8",
                reason="await approval",
            ),
        )
        b_dig = compute_candidate_binding_digest(bnd)
        ev_appr = ReleaseTransitionEvent(
            event_id=f"{rel_id}_e3",
            release_id=rel_id,
            expected_revision=2,
            from_state=ReleaseState.AWAITING_APPROVAL,
            to_state=ReleaseState.APPROVED,
            occurred_at=eval_time,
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
                qa_report_digest=qa_dig,
                qa_receipt_execution_id=qa_exec,
                from_state=ReleaseState.AWAITING_APPROVAL,
                to_state=ReleaseState.APPROVED,
                expected_lifecycle_revision=2,
                expected_portfolio_revision=parent_sha,
                event_digest=compute_event_payload_digest(ev_appr),
                policy_version=policy_ver,
            )
        )
        appr_env = auth.issue_receipt(
            receipt_id=f"rcpt_a_{rel_id.removeprefix('rel_')}",
            purpose="release_approval",
            issuer_id=issuer,
            key_id="k1",
            release_id=rel_id,
            payload_digest=appr_dig,
            evidence_classification="synthetic",
            issued_at=eval_time,
            expires_at=eval_time + timedelta(hours=2),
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
            trusted_evaluation_time=eval_time,
        )
        if persistence is None:
            store = InMemoryReleaseStorage(
                build_release_store_snapshot(
                    revision=0,
                    updated_at=eval_time,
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
        else:
            snap = persistence.load_snapshot()
            persistence.commit_authorized_snapshot(
                build_release_store_snapshot(
                    revision=snap.revision + 1,
                    updated_at=eval_time,
                    pending_release_id=rel_id,
                    last_verified_release_id=snap.last_verified_release_id,
                    manifests={**snap.manifests, rel_id: man},
                    lifecycles={**snap.lifecycles, rel_id: approved},
                    approvals={**snap.approvals, appr.approval_id: appr},
                    receipts={**snap.receipts, appr_env.receipt_id: appr_env},
                ),
                expected_store_revision=snap.revision,
                evaluation_time=eval_time,
                for_production=False,
                authorization_context=PersistenceAuthorizationContext(
                    approval_id=appr.approval_id,
                    qa_report_digest=qa_dig,
                    qa_receipt_execution_id=qa_exec,
                    policy_version=policy_ver,
                ),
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
            current_head_sha=parent_sha,
            existing_tree_paths=git_tr.read_tree_paths(repo, parent_sha),
            artifact_bytes=arts,
        )
        prep = git_tr.prepare_native_commit(
            repository=repo,
            branch=branch,
            base_commit_sha=parent_sha,
            files=arts,
            commit_message=plan.commit_message,
            plan_digest=plan.plan_digest,
        )
        ev_dep = ReleaseTransitionEvent(
            event_id=f"{rel_id}_e4",
            release_id=rel_id,
            expected_revision=approved.revision,
            from_state=ReleaseState.APPROVED,
            to_state=ReleaseState.DEPLOYING,
            occurred_at=eval_time,
            actor="job_9",
            reason=f"Authorized native deployment {dep_id}",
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
                qa_report_digest=qa_dig,
                qa_receipt_execution_id=qa_exec,
                from_state=ReleaseState.APPROVED,
                to_state=ReleaseState.DEPLOYING,
                expected_lifecycle_revision=approved.revision,
                expected_portfolio_revision=parent_sha,
                deployment_target=target,
                deployment_identifier=dep_id,
                event_digest=compute_event_payload_digest(ev_dep),
                policy_version=policy_ver,
                native_preparation_digest=np_dig,
            )
        )
        dep_env = auth.issue_receipt(
            receipt_id=f"rcpt_d_{rel_id.removeprefix('rel_')}",
            purpose="deployment_authorization",
            issuer_id=issuer,
            key_id="k1",
            release_id=rel_id,
            payload_digest=dep_dig,
            evidence_classification="synthetic",
            issued_at=eval_time,
            expires_at=eval_time + timedelta(hours=2),
        )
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
            deploy_event_id=f"{rel_id}_e4",
            verify_event_id=f"{rel_id}_e5",
            actor="job_9",
            deploy_authorization_envelope=dep_env,
            receipt_authority=auth,
            expected_issuer_id=issuer,
            evaluation_time=eval_time,
            prepared_commit=prep,
            for_production=False,
        )
        http_tr = _SyntheticHttpTransport(
            {
                f"{origin}/": HttpResponse(
                    status_code=500 if simulate_http_failure else 200,
                    body=b"<html>err</html>" if simulate_http_failure else b"<html>ok</html>",
                    headers={
                        "x-careeros-deployment-id": dep_id,
                        "x-careeros-commit-sha": dep_res.target_commit_sha,
                    },
                    final_url=f"{origin}/",
                ),
                f"{origin}/data/content.json": HttpResponse(
                    status_code=200, body=cnt_bytes, final_url=f"{origin}/data/content.json"
                ),
                f"{origin}/cv/resume.pdf": HttpResponse(
                    status_code=200, body=cv_bytes, final_url=f"{origin}/cv/resume.pdf"
                ),
            }
        )
        http_out = verify_deployed_artifacts_http(
            transport=http_tr,
            target=HttpVerificationTarget(
                portfolio_origin=origin,
                allowed_hosts=frozenset({host}),
                designated_cv_path=cv_path,
                designated_content_path=cnt_path,
                max_attempts=1,
            ),
            expected_binding=bnd,
            expected_deployment_target=target,
            expected_deployment_identifier=dep_id,
            expected_commit_sha=dep_res.target_commit_sha,
            verifier_id=verifier_id,
            evaluation_time=eval_time,
            for_production=False,
        )
        if publish and http_out.verified and http_out.evidence is not None:
            ev: DeploymentVerificationEvidence = http_out.evidence
            vr_env = auth.issue_receipt(
                receipt_id=f"rcpt_v_{rel_id.removeprefix('rel_')}",
                purpose="deployment_verification",
                issuer_id=issuer,
                key_id="k1",
                release_id=rel_id,
                payload_digest=compute_deployment_verification_digest(ev),
                evidence_classification="synthetic",
                issued_at=eval_time,
                expires_at=eval_time + timedelta(hours=2),
            )
            publish_verified_release(
                persistence,
                release_id=rel_id,
                event_id=f"{rel_id}_e6",
                actor="job_10",
                reason="CP-7 synthetic verified publication",
                manifest=man,
                deployment_verification_evidence=ev,
                deployment_verifier=SyntheticDeploymentVerifier(verifier_id=verifier_id),
                verification_receipt_envelope=vr_env,
                receipt_authority=auth,
                expected_issuer_id=issuer,
                evaluation_time=eval_time,
                allow_synthetic=True,
                for_production=False,
            )
        return persistence, man, dep_res.target_commit_sha, http_out.verified

    p, v1_man, v1_commit, v1_http_ok = _deploy_step(
        None, "rel_int_v1", "dep_int_v1", base_sha, cv_v1, publish=True
    )
    p, _, v2_commit, v2_http_ok = _deploy_step(
        p,
        "rel_int_v2",
        "dep_int_v2",
        v1_commit,
        cv_v2,
        publish=False,
        simulate_http_failure=True,
    )
    v1_arts = {cv_path: cv_v1, cnt_path: cnt_bytes}
    prep_rb = git_tr.prepare_native_commit(
        repository=repo,
        branch=branch,
        base_commit_sha=v2_commit,
        files=v1_arts,
        commit_message="rollback(rel_int_v2): restore rel_int_v1",
        plan_digest=f"sha256:{'9' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_int_v1"]
    v2_lc = snap.lifecycles["rel_int_v2"]
    assert v1_man.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id="rel_int_v2",
        prior_release_id="rel_int_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        original_prior_commit_sha=v1_commit,
        incident_reference="INC-CP7-INT-001",
        repository=repo,
        branch=branch,
        qualified_ref=f"refs/heads/{branch}",
        expected_base_head_sha=v2_commit,
        prepared_rollback_commit_sha=prep_rb.prepared_commit_sha,
        prepared_rollback_tree_sha=prep_rb.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id="rcpt_rb_int",
        purpose="recovery_verification",
        issuer_id=issuer,
        key_id="k1",
        release_id="rel_int_v2",
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=eval_time,
        expires_at=eval_time + timedelta(hours=2),
    )
    rb_res = execute_forward_rollback(
        persistence=p,
        transport=git_tr,
        target_config=DeploymentTargetConfig(
            repository=repo,
            branch=branch,
            deployment_target=target,
            allowed_content_paths=frozenset({cv_path, cnt_path}),
            max_retries=1,
        ),
        failing_release_id="rel_int_v2",
        incident_reference="INC-CP7-INT-001",
        rollback_event_id="rel_int_v2_rb1",
        actor="job_11",
        prior_artifact_bytes=v1_arts,
        prior_content_auth=_SyntheticPriorAuth(),
        prepared_rollback=prep_rb,
        rollback_authorization_envelope=rb_env,
        receipt_authority=auth,
        expected_issuer_id=issuer,
        evaluation_time=eval_time,
        allow_synthetic=True,
        for_production=False,
    )
    snap_rb = p.load_snapshot()
    v2_rb = snap_rb.lifecycles["rel_int_v2"]
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id="rel_int_v2",
        prior_release_id="rel_int_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        incident_reference="INC-CP7-INT-001",
        deployment_target=target,
        target_commit_sha=v1_commit,
        deployment_identifier="dep_int_v1",
        observed_content_digest=cnt_canon,
        observed_cv_sha256=f"sha256:{hashlib.sha256(cv_v1).hexdigest()}",
        observed_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        site_http_status=200,
        cv_http_status=200,
        verified_at=eval_time,
        evidence_classification="synthetic",
        verifier_id=verifier_id,
        forward_rollback_commit_sha=rb_res.rollback_commit_sha,
        forward_rollback_tree_sha=rb_res.rollback_tree_sha,
    )
    rec_event = ReleaseTransitionEvent(
        event_id="rel_int_v2_restored",
        release_id="rel_int_v2",
        expected_revision=v2_rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=eval_time,
        actor="job_11",
        reason="CP-7 integrated synthetic recovery verified",
    )
    rec_payload = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id="rel_int_v2",
            prior_release_id="rel_int_v1",
            prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
            prior_manifest_digest=v1_man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rec_event),
            expected_lifecycle_revision=v2_rb.revision,
            incident_reference="INC-CP7-INT-001",
            deployment_target=target,
            deployment_identifier="dep_int_v1",
            target_commit_sha=v1_commit,
            forward_rollback_commit_sha=rb_res.rollback_commit_sha,
            forward_rollback_tree_sha=rb_res.rollback_tree_sha,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_int",
        purpose="recovery_verification",
        issuer_id=issuer,
        key_id="k1",
        release_id="rel_int_v2",
        payload_digest=rec_payload,
        evidence_classification="synthetic",
        issued_at=eval_time,
        expires_at=eval_time + timedelta(hours=2),
    )
    restored_lc, restored_snap = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_int_v2",
        event_id="rel_int_v2_restored",
        operator="job_11",
        incident_reference="INC-CP7-INT-001",
        reason="CP-7 integrated synthetic recovery verified",
        recovery_verification_evidence=rec_ev,
        recovery_verifier=SyntheticRecoveryVerifier(verifier_id=verifier_id),
        recovery_receipt_envelope=rec_env,
        receipt_authority=auth,
        expected_issuer_id=issuer,
        evaluation_time=eval_time,
        prior_content_auth=_SyntheticPriorAuth(),
        rollback_commit_sha=rb_res.rollback_commit_sha,
        rollback_tree_sha=rb_res.rollback_tree_sha,
        allow_synthetic=True,
        for_production=False,
    )

    final_evidence = evidence.model_copy(
        update={
            "candidate_generated": candidate_generated,
            "cv_rendered": cv_rendered,
            "core_qa_executed": True,
            "core_qa_passed": qa_report.core_qa_passed,
            "core_qa_status": qa_report.status.value,
            "core_qa_release_ready": qa_report.release_ready,
            "core_qa_report_digest": qa_report.report_digest,
            "browser_qa_executed": False,
            "browser_qa_status": "not_run",
            "approved_candidate_verified": v1_http_ok,
            "synthetic_publication_completed": (
                restored_snap.lifecycles["rel_int_v1"].state == ReleaseState.PUBLISHED
            ),
            "synthetic_rollback_verified": (
                not v2_http_ok and rb_res.rollback_commit_sha != v1_commit
            ),
            "prior_verified_release_restored": (
                restored_lc.state == ReleaseState.RESTORED
                and restored_snap.last_verified_release_id == "rel_int_v1"
            ),
            "distinct_forward_commit": rb_res.rollback_commit_sha != v1_commit,
            "live_production_modified": False,
        }
    )

    return PipelineExecutionReport(
        run_id=run_id,
        mode=PipelineMode.RECONCILE_ONLY,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        evaluated_at=eval_time,
        action=PipelineAction.COMPLETED,
        status="completed",
        reason_code="integrated_synthetic_pipeline_completed",
        expensive_processing_executed=True,
        checkpoint_advanced=final_evidence.checkpoint_advanced,
        reconciliation_complete=final_evidence.reconciliation_complete,
        release_id="rel_int_v2",
        last_verified_release_id=restored_snap.last_verified_release_id,
        evidence_classification="synthetic",
        production_publishing_enabled=False,
        summary={
            "collection_executed": final_evidence.collection_executed,
            "reconciliation_complete": final_evidence.reconciliation_complete,
            "checkpoint_advanced": final_evidence.checkpoint_advanced,
            "candidate_generated": final_evidence.candidate_generated,
            "cv_rendered": final_evidence.cv_rendered,
            "core_qa_executed": final_evidence.core_qa_executed,
            "core_qa_passed": final_evidence.core_qa_passed,
            "core_qa_status": final_evidence.core_qa_status,
            "core_qa_release_ready": final_evidence.core_qa_release_ready,
            "core_qa_report_digest": final_evidence.core_qa_report_digest,
            "browser_qa_executed": final_evidence.browser_qa_executed,
            "browser_qa_status": final_evidence.browser_qa_status,
            "approved_candidate_verified": final_evidence.approved_candidate_verified,
            "synthetic_publication_completed": final_evidence.synthetic_publication_completed,
            "synthetic_rollback_verified": final_evidence.synthetic_rollback_verified,
            "prior_verified_release_restored": final_evidence.prior_verified_release_restored,
            "distinct_forward_commit": final_evidence.distinct_forward_commit,
            "v2_http_verification_failed": not v2_http_ok,
            "restored_state": restored_lc.state.value,
            "vault_repositories_materialized": len(bundle.knowledge.repositories),
            "live_production_modified": False,
            "cp7_status": "pending_hosted_verification",
        },
    )

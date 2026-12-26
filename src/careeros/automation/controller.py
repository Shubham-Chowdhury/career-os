"""Pipeline controller separating eligibility, action selection, and synthetic E2E (`T-703`).

Reuses `evaluate_reconciliation_due()` as the canonical 240-hour elapsed-time evaluator.
Production execution and publishing remain unconditionally disabled until Phase 8.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal

from careeros.automation.models import (
    PipelineAction,
    PipelineEligibility,
    PipelineExecutionReport,
    PipelineMode,
    PipelineRequest,
)
from careeros.errors import ReleaseError
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.privacy import project_public_knowledge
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
from careeros.scheduling import evaluate_reconciliation_due


def evaluate_pipeline_eligibility(
    *,
    request: PipelineRequest,
    checkpoint: SynchronisationCheckpoint,
    pending_continuation: bool = False,
    recovery_required: bool = False,
    pending_release_state: ReleaseState | None = None,
    has_last_verified_release: bool = False,
) -> PipelineEligibility:
    """Pure eligibility check reusing `evaluate_reconciliation_due()` without mutating state."""
    eval_trigger = (
        TriggerType.MANUAL_PREVIEW if request.mode == PipelineMode.PREVIEW else request.trigger
    )
    scheduling = evaluate_reconciliation_due(
        now=request.now,
        checkpoint=checkpoint,
        interval_hours=request.interval_hours,
        trigger=eval_trigger,
        run_id=request.run_id,
    )

    if recovery_required or pending_release_state in {
        ReleaseState.ROLLING_BACK,
        ReleaseState.RECOVERY_REQUIRED,
    }:
        action = PipelineAction.RECOVERY_REQUIRED
        expensive = request.mode == PipelineMode.ROLLBACK
        reason = "pending_recovery_required"
    elif pending_release_state == ReleaseState.DEPLOYING:
        action = PipelineAction.RESUME_DEPLOYMENT
        expensive = True
        reason = "pending_deployment_resume_required"
    elif request.mode == PipelineMode.PREVIEW:
        action = (
            PipelineAction.AWAITING_APPROVAL
            if pending_release_state == ReleaseState.AWAITING_APPROVAL
            else PipelineAction.RECONCILIATION_REQUIRED
        )
        expensive = True
        reason = "manual_preview_requested"
    elif request.mode == PipelineMode.RECONCILE_ONLY:
        if pending_continuation:
            action = PipelineAction.CONTINUATION_REQUIRED
            expensive = True
            reason = "pending_collection_continuation"
        elif request.trigger == TriggerType.SCHEDULE and not scheduling.reconciliation_due:
            action = PipelineAction.NOT_DUE
            expensive = False
            reason = scheduling.reason.value
        else:
            action = PipelineAction.RECONCILIATION_REQUIRED
            expensive = True
            reason = (
                scheduling.reason.value
                if request.trigger == TriggerType.SCHEDULE
                else "manual_reconcile_only"
            )
    elif request.mode == PipelineMode.APPROVE:
        if pending_release_state == ReleaseState.AWAITING_APPROVAL:
            action = PipelineAction.AWAITING_APPROVAL
            reason = "approval_required"
            expensive = False
        else:
            action = PipelineAction.BLOCKED
            reason = "no_candidate_awaiting_approval"
            expensive = False
    elif request.mode == PipelineMode.PUBLISH:
        if pending_release_state in {ReleaseState.APPROVED, ReleaseState.VERIFYING}:
            action = PipelineAction.RECONCILIATION_REQUIRED
            reason = "publish_candidate_ready"
            expensive = True
        else:
            action = PipelineAction.BLOCKED
            reason = "candidate_not_approved_for_publish"
            expensive = False
    else:
        if has_last_verified_release:
            action = PipelineAction.RECOVERY_REQUIRED
            reason = "authorized_rollback_eligible"
            expensive = True
        else:
            action = PipelineAction.BLOCKED
            reason = "no_verified_prior_release_for_rollback"
            expensive = False

    return PipelineEligibility(
        run_id=request.run_id,
        mode=request.mode,
        trigger=eval_trigger,
        scheduling=scheduling,
        action=action,
        expensive_processing_required=expensive,
        reason_code=reason,
        pending_continuation=pending_continuation,
        recovery_required=recovery_required,
        pending_release_state=pending_release_state,
        has_last_verified_release=has_last_verified_release,
    )


def select_permitted_action(
    *,
    request: PipelineRequest,
    eligibility: PipelineEligibility,
) -> tuple[PipelineAction, str]:
    """Enforce production-disabled and authorization trust boundaries before execution."""
    if request.for_production:
        raise ReleaseError(
            "Unqualified production pipeline execution is disabled until Phase 8.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )
    if eligibility.action == PipelineAction.BLOCKED:
        return PipelineAction.BLOCKED, eligibility.reason_code
    if eligibility.action == PipelineAction.NOT_DUE:
        return PipelineAction.NOT_DUE, eligibility.reason_code
    if eligibility.action == PipelineAction.RECOVERY_REQUIRED:
        if request.mode != PipelineMode.ROLLBACK:
            return PipelineAction.BLOCKED, "recovery_blocks_non_rollback_execution"
        return PipelineAction.RECOVERY_REQUIRED, eligibility.reason_code
    if eligibility.action == PipelineAction.RESUME_DEPLOYMENT:
        return PipelineAction.RESUME_DEPLOYMENT, eligibility.reason_code
    if eligibility.action == PipelineAction.AWAITING_APPROVAL:
        return PipelineAction.AWAITING_APPROVAL, eligibility.reason_code
    return eligibility.action, eligibility.reason_code


class _SyntheticHttpTransport:
    """Deterministic in-memory HTTP transport for the hosted synthetic integration demo."""

    def __init__(self, responses: dict[str, HttpResponse]) -> None:
        self._responses = responses

    @property
    def transport_kind(self) -> Literal["synthetic", "production"]:
        return "synthetic"

    def fetch(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float,
        max_bytes: int,
    ) -> HttpResponse:
        del headers, timeout_seconds, max_bytes
        resp = self._responses.get(url)
        if resp is None:
            return HttpResponse(status_code=404, body=b"", final_url=url)
        return resp


class _SyntheticPriorAuth:
    def is_prior_content_authorized(
        self,
        *,
        prior_release_id: str,
        prior_binding: CandidateApprovalBinding,
    ) -> bool:
        del prior_release_id, prior_binding
        return True


def _synthetic_qa_digest(
    *,
    snapshot_digest: str,
    base_sha: str,
    content_digest: str,
    cv_sha: str,
    now: datetime,
) -> str:
    """Build synthetic QA report fixture evidence for testing the release-binding contract.

    Does NOT represent genuine execution of all core or browser QA gates.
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


def run_synthetic_pipeline_demo(
    *,
    now: datetime | None = None,
    run_id: str = "run_cp7_synth_001",
) -> PipelineExecutionReport:
    """Execute a genuine end-to-end synthetic pipeline reusing real CareerOS modules.

    Covers: knowledge projection -> candidate creation -> synthetic QA fixture binding ->
    approval receipt -> native deploy -> HTTP byte-level verification -> authenticated
    publication -> forward-only rollback -> authenticated recovery finalization.
    Does not run a full durable collection/reconciliation cycle or genuine QA gate suite.
    Never writes to live GitHub, Portfolio-v2, or career-vault.
    """
    eval_time = now if now is not None else datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
    origin = "https://portfolio.synth.invalid"
    host = "portfolio.synth.invalid"
    repo = "owner-synth/portfolio-synth"
    branch = "main"
    target = "portfolio_synth"
    cv_path = "public/cv/resume.pdf"
    cnt_path = "public/data/content.json"
    base_sha = "a" * 40
    key = b"synthetic-32-byte-signing-key-cp7-001"
    issuer = "synth_ci_cp7"
    verifier_id = "http_verifier_cp7"
    policy_ver = "2.0.0"
    qa_exec = "exec_cp7_001"

    # 1. Knowledge & privacy projection (real modules)
    kb_snap = build_synthetic_demo_snapshot()
    proj = project_public_knowledge(kb_snap, destination=PublicationDestination.PUBLIC_PORTFOLIO)
    kb_digest = kb_snap.compute_digest()

    # 2. Check scheduling eligibility (real evaluate_reconciliation_due)
    initial_cp = SynchronisationCheckpoint()
    req = PipelineRequest(
        run_id=run_id,
        mode=PipelineMode.RECONCILE_ONLY,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        now=eval_time,
        for_production=False,
    )
    elig = evaluate_pipeline_eligibility(request=req, checkpoint=initial_cp)
    selected, reason = select_permitted_action(request=req, eligibility=elig)
    if selected != PipelineAction.RECONCILIATION_REQUIRED:
        return PipelineExecutionReport(
            run_id=run_id,
            mode=req.mode,
            trigger=req.trigger,
            evaluated_at=eval_time,
            action=selected,
            status="blocked",
            reason_code=reason,
            evidence_classification="synthetic",
            production_publishing_enabled=False,
        )

    # 3. Receipt authority & synthetic Git transport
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
    portfolio = PortfolioContent(
        custom_sections={"summary": f"Synthetic projects={len(proj.projects)}"}
    )
    cnt_bytes = portfolio.canonical_json().encode("utf-8")
    cnt_canon = portfolio.compute_digest()
    cnt_raw = f"sha256:{hashlib.sha256(cnt_bytes).hexdigest()}"
    cv_v1 = b"%PDF-1.4\n%cp7-v1\n%%EOF\n"
    cv_v2 = b"%PDF-1.4\n%cp7-v2\n%%EOF\n"

    def _deploy_release(
        persistence: AuthenticatedReleasePersistence | None,
        rel_id: str,
        dep_id: str,
        parent_sha: str,
        cv_bytes: bytes,
        publish: bool,
    ) -> tuple[AuthenticatedReleasePersistence, ReleaseManifestV2, str]:
        cv_sha = f"sha256:{hashlib.sha256(cv_bytes).hexdigest()}"
        arts = {cv_path: cv_bytes, cnt_path: cnt_bytes}
        qa_dig = _synthetic_qa_digest(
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
        if publish:
            http_tr = _SyntheticHttpTransport(
                {
                    f"{origin}/": HttpResponse(
                        status_code=200,
                        body=b"<html>ok</html>",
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
            assert http_out.verified and http_out.evidence is not None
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
        return persistence, man, dep_res.target_commit_sha

    # 4. Publish v1, deploy failing v2, forward-rollback to v1, verify recovery -> RESTORED
    p, v1_man, v1_commit = _deploy_release(None, "rel_cp7_v1", "dep_cp7_v1", base_sha, cv_v1, True)
    p, _, v2_commit = _deploy_release(p, "rel_cp7_v2", "dep_cp7_v2", v1_commit, cv_v2, False)

    v1_arts = {cv_path: cv_v1, cnt_path: cnt_bytes}
    prep_rb = git_tr.prepare_native_commit(
        repository=repo,
        branch=branch,
        base_commit_sha=v2_commit,
        files=v1_arts,
        commit_message="rollback(rel_cp7_v2): restore rel_cp7_v1",
        plan_digest=f"sha256:{'8' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_cp7_v1"]
    v2_lc = snap.lifecycles["rel_cp7_v2"]
    assert v1_man.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id="rel_cp7_v2",
        prior_release_id="rel_cp7_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        original_prior_commit_sha=v1_commit,
        incident_reference="INC-CP7-001",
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
        receipt_id="rcpt_rb_cp7",
        purpose="recovery_verification",
        issuer_id=issuer,
        key_id="k1",
        release_id="rel_cp7_v2",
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
        failing_release_id="rel_cp7_v2",
        incident_reference="INC-CP7-001",
        rollback_event_id="rel_cp7_v2_rb1",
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
    v2_rb = snap_rb.lifecycles["rel_cp7_v2"]
    rec_ev = RecoveryVerificationEvidence(
        failing_release_id="rel_cp7_v2",
        prior_release_id="rel_cp7_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_man.manifest_digest,
        incident_reference="INC-CP7-001",
        deployment_target=target,
        target_commit_sha=v1_commit,
        deployment_identifier="dep_cp7_v1",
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
        event_id="rel_cp7_v2_restored",
        release_id="rel_cp7_v2",
        expected_revision=v2_rb.revision,
        from_state=ReleaseState.ROLLING_BACK,
        to_state=ReleaseState.RESTORED,
        occurred_at=eval_time,
        actor="job_11",
        reason="CP-7 synthetic recovery verified",
    )
    rec_payload = compute_recovery_payload_digest(
        RecoveryPayloadContext(
            failing_release_id="rel_cp7_v2",
            prior_release_id="rel_cp7_v1",
            prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
            prior_manifest_digest=v1_man.manifest_digest,
            recovery_evidence_digest=compute_recovery_verification_digest(rec_ev),
            event_digest=compute_event_payload_digest(rec_event),
            expected_lifecycle_revision=v2_rb.revision,
            incident_reference="INC-CP7-001",
            deployment_target=target,
            deployment_identifier="dep_cp7_v1",
            target_commit_sha=v1_commit,
            forward_rollback_commit_sha=rb_res.rollback_commit_sha,
            forward_rollback_tree_sha=rb_res.rollback_tree_sha,
        )
    )
    rec_env = auth.issue_receipt(
        receipt_id="rcpt_rec_cp7",
        purpose="recovery_verification",
        issuer_id=issuer,
        key_id="k1",
        release_id="rel_cp7_v2",
        payload_digest=rec_payload,
        evidence_classification="synthetic",
        issued_at=eval_time,
        expires_at=eval_time + timedelta(hours=2),
    )
    restored_lc, restored_snap = finalize_rollback_recovery(
        persistence=p,
        failing_release_id="rel_cp7_v2",
        event_id="rel_cp7_v2_restored",
        operator="job_11",
        incident_reference="INC-CP7-001",
        reason="CP-7 synthetic recovery verified",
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
    return PipelineExecutionReport(
        run_id=run_id,
        mode=req.mode,
        trigger=req.trigger,
        evaluated_at=eval_time,
        action=PipelineAction.COMPLETED,
        status="completed",
        reason_code="synthetic_pipeline_completed",
        expensive_processing_executed=True,
        checkpoint_advanced=False,
        reconciliation_complete=False,
        release_id="rel_cp7_v2",
        last_verified_release_id=restored_snap.last_verified_release_id,
        evidence_classification="synthetic",
        production_publishing_enabled=False,
        summary={
            "synthetic_demo": True,
            "qa_gates_actually_executed": False,
            "full_reconciliation_cycle_executed": False,
            "published_release_id": "rel_cp7_v1",
            "rolled_back_release_id": "rel_cp7_v2",
            "restored_state": restored_lc.state.value,
            "distinct_forward_commit": rb_res.rollback_commit_sha != v1_commit,
            "recovery_required": restored_snap.recovery_required,
            "live_production_modified": False,
            "cp7_status": "pending_hosted_verification",
        },
    )

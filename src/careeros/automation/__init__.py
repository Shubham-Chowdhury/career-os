"""Scheduled pipeline orchestration, eligibility, and synthetic E2E integration (`T-703`)."""

from careeros.automation.browser_stage import (
    CandidateBrowserStageResult,
    finalize_candidate_browser_qa,
    render_candidate_preview_html,
    start_candidate_browser_fixture_server,
    verify_candidate_for_browser_qa,
)
from careeros.automation.candidate import (
    AuthoritativeCandidatePreparationResult,
    VerifiedCandidateHandoff,
    build_synthetic_authoritative_collector,
    build_synthetic_initial_vault_bundle,
    create_synthetic_portfolio_repo,
    prepare_authoritative_candidate,
)
from careeros.automation.controller import (
    evaluate_pipeline_eligibility,
    run_synthetic_pipeline_demo,
    select_permitted_action,
)
from careeros.automation.models import (
    PipelineAction,
    PipelineEligibility,
    PipelineExecutionReport,
    PipelineMode,
    PipelineRequest,
    build_github_run_id,
)
from careeros.automation.pipeline import (
    IntegratedPipelineEvidence,
    execute_coordinated_pipeline,
    run_integrated_synthetic_pipeline,
)
from careeros.automation.production_runtime import (
    ProductionPreviewResult,
    ProductionRuntimePolicy,
    check_240h_schedule_gate_from_env,
    run_production_preview_pipeline,
    verify_production_publish_authorization,
)
from careeros.automation.release_stage import (
    CandidateReleaseHandoff,
    CandidateReleaseIdentityBinding,
    CandidateReleaseOutcome,
    CandidateRollbackOutcome,
    NativeCommitHttpTransport,
    SyntheticApprovalIssuerVerifier,
    SyntheticPriorContentAuthorizer,
    SyntheticReleaseAuthorities,
    build_candidate_release_binding,
    derive_release_id_from_candidate_id,
    execute_authenticated_candidate_release,
    execute_authenticated_candidate_rollback,
)

__all__ = [
    "AuthoritativeCandidatePreparationResult",
    "CandidateBrowserStageResult",
    "CandidateReleaseHandoff",
    "CandidateReleaseIdentityBinding",
    "CandidateReleaseOutcome",
    "CandidateRollbackOutcome",
    "IntegratedPipelineEvidence",
    "NativeCommitHttpTransport",
    "PipelineAction",
    "PipelineEligibility",
    "PipelineExecutionReport",
    "PipelineMode",
    "PipelineRequest",
    "ProductionPreviewResult",
    "ProductionRuntimePolicy",
    "SyntheticApprovalIssuerVerifier",
    "SyntheticPriorContentAuthorizer",
    "SyntheticReleaseAuthorities",
    "VerifiedCandidateHandoff",
    "build_candidate_release_binding",
    "build_github_run_id",
    "build_synthetic_authoritative_collector",
    "build_synthetic_initial_vault_bundle",
    "check_240h_schedule_gate_from_env",
    "create_synthetic_portfolio_repo",
    "derive_release_id_from_candidate_id",
    "evaluate_pipeline_eligibility",
    "execute_authenticated_candidate_release",
    "execute_authenticated_candidate_rollback",
    "execute_coordinated_pipeline",
    "finalize_candidate_browser_qa",
    "prepare_authoritative_candidate",
    "render_candidate_preview_html",
    "run_integrated_synthetic_pipeline",
    "run_production_preview_pipeline",
    "run_synthetic_pipeline_demo",
    "select_permitted_action",
    "start_candidate_browser_fixture_server",
    "verify_candidate_for_browser_qa",
    "verify_production_publish_authorization",
]

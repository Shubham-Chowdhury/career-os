"""Scheduled pipeline orchestration, eligibility, and synthetic E2E integration (`T-703`)."""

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

__all__ = [
    "AuthoritativeCandidatePreparationResult",
    "IntegratedPipelineEvidence",
    "PipelineAction",
    "PipelineEligibility",
    "PipelineExecutionReport",
    "PipelineMode",
    "PipelineRequest",
    "VerifiedCandidateHandoff",
    "build_github_run_id",
    "build_synthetic_authoritative_collector",
    "build_synthetic_initial_vault_bundle",
    "create_synthetic_portfolio_repo",
    "evaluate_pipeline_eligibility",
    "execute_coordinated_pipeline",
    "prepare_authoritative_candidate",
    "run_integrated_synthetic_pipeline",
    "run_synthetic_pipeline_demo",
    "select_permitted_action",
]

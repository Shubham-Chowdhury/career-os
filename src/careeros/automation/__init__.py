"""Scheduled pipeline orchestration, eligibility, and synthetic E2E integration (`T-703`)."""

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

__all__ = [
    "PipelineAction",
    "PipelineEligibility",
    "PipelineExecutionReport",
    "PipelineMode",
    "PipelineRequest",
    "build_github_run_id",
    "evaluate_pipeline_eligibility",
    "run_synthetic_pipeline_demo",
    "select_permitted_action",
]

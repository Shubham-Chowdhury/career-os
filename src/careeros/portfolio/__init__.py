"""Production-grade evidence-backed portfolio content automation engine (`MOD-06B`, `T-602`)."""

from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.migration import (
    PortfolioMigrationBundle,
    PortfolioMigrationSpec,
    build_portfolio_migration_bundle,
)
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    PORTFOLIO_SCHEMA_VERSION,
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    ConflictReason,
    ConflictRecord,
    FieldChange,
    OwnershipPolicy,
    PatchFileOperation,
    PortfolioAchievement,
    PortfolioCertification,
    PortfolioCompositionResult,
    PortfolioContent,
    PortfolioEducation,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.portfolio.ownership import (
    DEFAULT_FIELD_OWNERSHIP,
    compute_ownership_policy_digest,
    is_writable_policy,
    resolve_ownership,
)
from careeros.portfolio.patching import (
    apply_patch_in_isolated_dir,
    plan_content_patch,
    validate_safe_relative_content_path,
)
from careeros.portfolio.service import reconcile_portfolio_candidate, validate_portfolio_content
from careeros.portfolio.synthetic import (
    build_synthetic_portfolio_baseline,
    run_synthetic_portfolio_demo,
)

__all__ = [
    "DEFAULT_CONTENT_PATH",
    "DEFAULT_FIELD_OWNERSHIP",
    "DEFAULT_PUBLIC_CV_PATH",
    "PORTFOLIO_SCHEMA_VERSION",
    "AdapterConfig",
    "AdapterManifest",
    "AdapterStatus",
    "BaselineSnapshot",
    "CandidatePatchPlan",
    "ChangePlan",
    "ConflictReason",
    "ConflictRecord",
    "FieldChange",
    "OwnershipPolicy",
    "PatchFileOperation",
    "PortfolioAchievement",
    "PortfolioCertification",
    "PortfolioCompositionResult",
    "PortfolioContent",
    "PortfolioEducation",
    "PortfolioMigrationBundle",
    "PortfolioMigrationSpec",
    "PortfolioProject",
    "PortfolioPublicCV",
    "PortfolioSkill",
    "apply_patch_in_isolated_dir",
    "build_portfolio_migration_bundle",
    "build_synthetic_portfolio_baseline",
    "compose_public_portfolio_content",
    "compute_ownership_policy_digest",
    "discover_portfolio_adapter",
    "extract_portfolio_content",
    "is_writable_policy",
    "plan_content_patch",
    "plan_three_way_changes",
    "reconcile_portfolio_candidate",
    "resolve_ownership",
    "run_synthetic_portfolio_demo",
    "validate_portfolio_content",
    "validate_safe_relative_content_path",
]

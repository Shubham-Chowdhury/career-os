"""Production preview runtime wiring & 240-hour scheduling readiness (`Phase 8`, `T-802`)."""

from __future__ import annotations

import os
from datetime import UTC, date, datetime
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.cv.render_models import (
    OWNER_TEMPLATE_RESOURCE,
    SUPPORTED_TEMPLATE_RESOURCES,
)
from careeros.cv.render_pdf import load_packaged_typst_template
from careeros.errors import ReleaseError, VaultUninitializedError
from careeros.intelligence.models import IntelligenceProvider, IntelligenceTaskType
from careeros.intelligence.service import run_grounded_intelligence
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.privacy import project_public_knowledge
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.models.run import TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.migration import (
    PortfolioMigrationBundle,
    PortfolioMigrationSpec,
    build_portfolio_migration_bundle,
)
from careeros.portfolio.models import AdapterConfig
from careeros.release.approval import ReleaseApprovalSubmission
from careeros.scheduling import SchedulingAction, evaluate_reconciliation_due
from careeros.vault.store import VaultStorage


class ProductionRuntimePolicy(StrictBaseModel):
    """Fail-closed policy for T-802 production preview and manual publication gating."""

    for_production: Literal[True] = True
    preview_only: StrictBool = True
    require_manual_approval: Literal[True] = True
    production_publishing_enabled: StrictBool = False
    production_scheduling_enabled: StrictBool = False
    interval_hours: StrictInt = Field(default=240, ge=24, le=720)
    template_resource: StrictStr = OWNER_TEMPLATE_RESOURCE


class ProductionPreviewResult(StrictBaseModel):
    """Sanitized outcome of non-mutating T-802 production preview & scheduling check."""

    status: Literal["preview_verified", "blocked", "not_due"]
    run_id: NonEmptyStr
    for_production: Literal[True] = True
    preview_only: Literal[True] = True
    live_production_modified: Literal[False] = False
    production_publishing_enabled: Literal[False] = False
    production_scheduling_enabled: Literal[False] = False
    reconciliation_due: StrictBool
    next_due_at: UtcDatetime | None = None
    vault_revision: StrictInt = Field(ge=0)
    cv_template_id: StrictStr
    cv_template_digest: Sha256Digest
    portfolio_migration_digest: Sha256Digest | None = None
    portfolio_project_count: StrictInt = Field(default=0, ge=0)
    portfolio_certification_count: StrictInt = Field(default=0, ge=0)
    validated_claim_count: StrictInt = Field(default=0, ge=0)
    manual_approval_required: Literal[True] = True
    reason_code: StrictStr


def verify_production_publish_authorization(
    *,
    policy: ProductionRuntimePolicy,
    preview: ProductionPreviewResult,
    approval: ReleaseApprovalSubmission | None,
    qa_passed: bool,
) -> None:
    """Enforce mandatory manual owner approval and explicit activation before any live publish."""
    if not policy.production_publishing_enabled:
        raise ReleaseError(
            "Production publishing is disabled; explicit owner activation required.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )
    if policy.preview_only:
        raise ReleaseError(
            "Production runtime policy is preview_only; cannot publish.",
            code="PREVIEW_ONLY_POLICY",
        )
    if preview.status != "preview_verified":
        raise ReleaseError(
            "Production publish requires a verified production preview.",
            code="PREVIEW_NOT_VERIFIED",
        )
    if not qa_passed:
        raise ReleaseError(
            "Production publish requires passing Core and Browser QA gates.",
            code="QA_VERIFICATION_REQUIRED",
        )
    if approval is None:
        raise ReleaseError(
            "Manual owner approval is mandatory before every production publication.",
            code="MANUAL_APPROVAL_REQUIRED",
        )


def run_production_preview_pipeline(
    *,
    run_id: str,
    now: datetime,
    vault_storage: VaultStorage,
    portfolio_config: AdapterConfig,
    policy: ProductionRuntimePolicy | None = None,
    trigger: TriggerType = TriggerType.WORKFLOW_DISPATCH,
    intelligence_provider: IntelligenceProvider | None = None,
    pdf_bytes: bytes | None = None,
    docx_bytes: bytes | None = None,
    migration_spec: PortfolioMigrationSpec | None = None,
) -> tuple[ProductionPreviewResult, PortfolioMigrationBundle | None]:
    """Execute read-only T-802 production preview, template load, migration & 240h check."""
    active_policy = policy or ProductionRuntimePolicy()
    if active_policy.template_resource not in SUPPORTED_TEMPLATE_RESOURCES:
        raise ReleaseError(
            "Unsupported CV template resource requested for production preview.",
            code="UNSUPPORTED_CV_TEMPLATE",
        )
    if active_policy.production_publishing_enabled:
        raise ReleaseError(
            "Production preview refuses to execute when production_publishing_enabled=True.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    _, template_digest = load_packaged_typst_template(active_policy.template_resource)

    try:
        bundle, _ = vault_storage.load_bundle()
    except VaultUninitializedError:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=False,
                vault_revision=0,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code="vault_uninitialized",
            ),
            None,
        )

    scheduling = evaluate_reconciliation_due(
        now=now,
        checkpoint=bundle.checkpoint,
        interval_hours=active_policy.interval_hours,
        trigger=trigger,
        run_id=run_id,
    )
    if scheduling.action == SchedulingAction.BLOCKED:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=False,
                next_due_at=scheduling.next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code=scheduling.reason_code,
            ),
            None,
        )
    if scheduling.action == SchedulingAction.NOT_DUE and trigger == TriggerType.SCHEDULE:
        return (
            ProductionPreviewResult(
                status="not_due",
                run_id=run_id,
                reconciliation_due=False,
                next_due_at=scheduling.next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code=scheduling.reason_code,
            ),
            None,
        )

    public_snap = project_public_knowledge(bundle.knowledge)
    grounded = run_grounded_intelligence(
        public_snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        primary_provider=intelligence_provider,
    )
    eval_date = date(now.year, now.month, now.day)
    composition = compose_public_portfolio_content(
        public_snap,
        evaluation_date=eval_date,
    )
    if composition.status != "composed" or composition.content is None:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=scheduling.due,
                next_due_at=scheduling.next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                validated_claim_count=len(grounded.validated_claims),
                reason_code=(
                    composition.blockers[0]
                    if composition.blockers
                    else "portfolio_composition_blocked"
                ),
            ),
            None,
        )

    migration = build_portfolio_migration_bundle(
        config=portfolio_config,
        content=composition.content,
        generated_at=now.astimezone(UTC),
        template_id=active_policy.template_resource,
        template_digest=template_digest,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        spec=migration_spec,
    )

    return (
        ProductionPreviewResult(
            status="preview_verified",
            run_id=run_id,
            reconciliation_due=scheduling.due,
            next_due_at=scheduling.next_due_at,
            vault_revision=bundle.manifest.revision,
            cv_template_id=active_policy.template_resource,
            cv_template_digest=template_digest,
            portfolio_migration_digest=migration.migration_digest,
            portfolio_project_count=migration.project_count,
            portfolio_certification_count=migration.certification_count,
            validated_claim_count=len(grounded.validated_claims),
            reason_code="preview_verified_manual_approval_required",
        ),
        migration,
    )


def check_240h_schedule_gate_from_env(
    environ: dict[str, str] | None = None,
) -> dict[str, object]:
    """Validate disabled-by-default 240h scheduling and publishing flags from env."""
    env = os.environ if environ is None else environ
    if env.get("PRODUCTION_PUBLISHING_ENABLED", "false").strip() != "false":
        raise ReleaseError(
            "Production publishing must remain disabled in automated scheduling.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )
    sched_enabled = env.get("PRODUCTION_SCHEDULING_ENABLED", "false").strip() == "true"
    raw_interval = env.get("RECONCILIATION_INTERVAL_HOURS", "240").strip() or "240"
    if not raw_interval.isdigit() or int(raw_interval) < 24:
        raise ReleaseError(
            "RECONCILIATION_INTERVAL_HOURS must be >= 24.",
            code="INVALID_SCHEDULE_INTERVAL",
        )
    return {
        "production_scheduling_enabled": sched_enabled,
        "production_publishing_enabled": False,
        "interval_hours": int(raw_interval),
        "manual_approval_required": True,
    }

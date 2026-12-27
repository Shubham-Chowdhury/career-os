"""Production preview runtime wiring & 240-hour scheduling readiness (`Phase 8`, `T-802`)."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.cv.models import CVAudience, CVGenerationRequest
from careeros.cv.render_models import (
    OWNER_TEMPLATE_RESOURCE,
    SUPPORTED_TEMPLATE_RESOURCES,
    RenderFormat,
)
from careeros.cv.render_pdf import load_packaged_typst_template
from careeros.cv.render_service import render_cv_documents
from careeros.cv.service import generate_cv_candidate
from careeros.errors import (
    InvalidCheckpointError,
    ReleaseError,
    VaultUninitializedError,
)
from careeros.intelligence.models import (
    InferenceBudget,
    IntelligenceProvider,
    IntelligenceTaskType,
)
from careeros.intelligence.service import run_grounded_intelligence
from careeros.knowledge.entities import NonEmptyStr, Sha256Digest
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel, UtcDatetime
from careeros.models.run import EvaluationStatus, TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.migration import (
    PortfolioMigrationBundle,
    PortfolioMigrationSpec,
    build_portfolio_migration_bundle,
)
from careeros.portfolio.models import AdapterConfig
from careeros.release.approval import ReleaseApprovalSubmission
from careeros.scheduling import evaluate_reconciliation_due
from careeros.vault.store import FileVaultStorage, VaultStorage

DEFAULT_GEMINI_PREVIEW_BUDGET = InferenceBudget(
    max_requests=1,
    max_retries=0,
    request_timeout_seconds=60.0,
    overall_deadline_seconds=75.0,
)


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

    status: Literal["preview_prepared", "preview_verified", "blocked", "not_due"]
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
    cv_artifacts_rendered: StrictBool = False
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
    """Reject publication through this preview-only API; use authenticated release flow."""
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
    raise ReleaseError(
        "Preview flags and caller-supplied approval cannot authorize publishing; "
        "use the authenticated release authorization and deployment flow.",
        code="AUTHENTICATED_RELEASE_REQUIRED",
    )


def _render_preview_cv(
    snapshot: KnowledgeSnapshot,
    *,
    now: datetime,
    template_resource: str,
) -> tuple[bytes, bytes]:
    """Generate and validate both public CV formats in ephemeral hosted runner storage."""
    request = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=now)
    candidate = generate_cv_candidate(snapshot, request)
    with TemporaryDirectory(prefix="careeros-preview-") as directory:
        output = Path(directory)
        result = render_cv_documents(
            snapshot,
            request,
            candidate,
            output_dir=output,
            rendered_at=now,
            template_resource=template_resource,
        )
        if result.status != "rendered" or not result.parity_ok:
            raise ReleaseError("CV rendering or parity failed.", code="CV_PREVIEW_RENDER_FAILED")
        artifacts: dict[RenderFormat, bytes] = {}
        for report in result.artifacts:
            data = (output / report.filename).read_bytes()
            if f"sha256:{hashlib.sha256(data).hexdigest()}" != report.sha256:
                raise ReleaseError(
                    "CV artifact readback digest mismatch.", code="CV_PREVIEW_DIGEST_MISMATCH"
                )
            artifacts[report.format] = data
        if set(artifacts) != {RenderFormat.PDF, RenderFormat.DOCX}:
            raise ReleaseError("Missing CV preview artifact.", code="CV_PREVIEW_ARTIFACT_MISSING")
        return artifacts[RenderFormat.PDF], artifacts[RenderFormat.DOCX]


def _compute_next_due_at(
    *,
    last_reconciled: datetime | None,
    interval_hours: int,
) -> datetime | None:
    if last_reconciled is None:
        return None
    return last_reconciled.astimezone(UTC) + timedelta(hours=interval_hours)


def run_production_preview_pipeline(
    *,
    run_id: str,
    now: datetime,
    vault_storage: VaultStorage,
    portfolio_config: AdapterConfig,
    policy: ProductionRuntimePolicy | None = None,
    trigger: TriggerType = TriggerType.WORKFLOW_DISPATCH,
    intelligence_provider: IntelligenceProvider | None = None,
    budget: InferenceBudget | None = None,
    pdf_bytes: bytes | None = None,
    docx_bytes: bytes | None = None,
    migration_spec: PortfolioMigrationSpec | None = None,
    render_cv: bool = False,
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

    next_due_at = _compute_next_due_at(
        last_reconciled=bundle.checkpoint.last_successful_full_reconciliation,
        interval_hours=active_policy.interval_hours,
    )
    try:
        scheduling = evaluate_reconciliation_due(
            now=now,
            checkpoint=bundle.checkpoint,
            interval_hours=active_policy.interval_hours,
            trigger=trigger,
            run_id=run_id,
        )
    except InvalidCheckpointError:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=False,
                next_due_at=next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code="invalid_checkpoint",
            ),
            None,
        )
    if scheduling.status != EvaluationStatus.EVALUATED:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=False,
                next_due_at=next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code=scheduling.error_code or scheduling.reason.value,
            ),
            None,
        )
    if not scheduling.reconciliation_due and trigger == TriggerType.SCHEDULE:
        return (
            ProductionPreviewResult(
                status="not_due",
                run_id=run_id,
                reconciliation_due=False,
                next_due_at=next_due_at,
                vault_revision=bundle.manifest.revision,
                cv_template_id=active_policy.template_resource,
                cv_template_digest=template_digest,
                reason_code=scheduling.reason.value,
            ),
            None,
        )

    active_budget = budget or DEFAULT_GEMINI_PREVIEW_BUDGET
    grounded = run_grounded_intelligence(
        bundle.knowledge,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        budget=active_budget,
        primary_provider=intelligence_provider,
    )
    eval_date = date(now.year, now.month, now.day)
    composition = compose_public_portfolio_content(
        bundle.knowledge,
        evaluation_date=eval_date,
    )
    if composition.status != "ready" or composition.content is None:
        return (
            ProductionPreviewResult(
                status="blocked",
                run_id=run_id,
                reconciliation_due=scheduling.reconciliation_due,
                next_due_at=next_due_at,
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

    if render_cv:
        pdf_bytes, docx_bytes = _render_preview_cv(
            bundle.knowledge,
            now=now,
            template_resource=active_policy.template_resource,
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
            status="preview_prepared",
            run_id=run_id,
            reconciliation_due=scheduling.reconciliation_due,
            next_due_at=next_due_at,
            vault_revision=bundle.manifest.revision,
            cv_template_id=active_policy.template_resource,
            cv_template_digest=template_digest,
            portfolio_migration_digest=migration.migration_digest,
            cv_artifacts_rendered=render_cv,
            portfolio_project_count=migration.project_count,
            portfolio_certification_count=migration.certification_count,
            validated_claim_count=len(grounded.validated_claims),
            reason_code="preview_prepared_authenticated_qa_required",
        ),
        migration,
    )


def check_240h_schedule_gate_from_env(
    environ: Mapping[str, str] | None = None,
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


def run_production_preview_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    vault_storage: VaultStorage | None = None,
    now: datetime | None = None,
    intelligence_provider: IntelligenceProvider | None = None,
) -> ProductionPreviewResult:
    """Workflow entry point for guarded non-mutating T-802 production preview."""
    env = os.environ if environ is None else environ
    gate = check_240h_schedule_gate_from_env(env)
    vault_dir = env.get("CAREEROS_VAULT_DIR", "").strip()
    if vault_storage is not None:
        active_storage: VaultStorage = vault_storage
    elif vault_dir:
        active_storage = FileVaultStorage(Path(vault_dir))
    else:
        raise ReleaseError(
            "CAREEROS_VAULT_DIR or explicit vault_storage is required for production preview.",
            code="MISSING_VAULT_STORAGE",
        )

    run_id = env.get("PREVIEW_RUN_ID", "run_preview_001").strip() or "run_preview_001"
    raw_trigger = env.get("PREVIEW_TRIGGER", TriggerType.WORKFLOW_DISPATCH.value).strip()
    trigger = TriggerType(raw_trigger)
    interval_val = gate["interval_hours"]
    interval_hours = interval_val if isinstance(interval_val, int) else 240
    template_res = (
        env.get("CV_TEMPLATE_RESOURCE", OWNER_TEMPLATE_RESOURCE).strip() or OWNER_TEMPLATE_RESOURCE
    )
    eval_now = now or datetime.now(UTC)

    preview, _ = run_production_preview_pipeline(
        run_id=run_id,
        now=eval_now,
        vault_storage=active_storage,
        portfolio_config=AdapterConfig(),
        policy=ProductionRuntimePolicy(
            interval_hours=interval_hours,
            template_resource=template_res,
            production_publishing_enabled=False,
            production_scheduling_enabled=bool(gate["production_scheduling_enabled"]),
        ),
        trigger=trigger,
        intelligence_provider=intelligence_provider,
        render_cv=env.get("CAREEROS_RENDER_PREVIEW_CV", "false") == "true",
    )
    return preview

"""Bounded cloud-state collection orchestrator integrating MOD-01, MOD-02, and MOD-03."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from careeros.collectors.github import GitHubCollector
from careeros.errors import VaultUninitializedError
from careeros.models.common import (
    DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    StrictBaseModel,
    UtcDatetime,
)
from careeros.models.run import ReasonCode, TriggerType
from careeros.scheduling import evaluate_reconciliation_due
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.materializer import materialize_collection_into_knowledge
from careeros.vault.models import ExecutionStateRecord, VaultStateBundle
from careeros.vault.store import VaultStorage


class CollectionCycleSummary(StrictBaseModel):
    """Sanitized operational summary emitted by a vault-backed collection cycle."""

    run_id: StrictStr = Field(pattern=r"^run_[a-zA-Z0-9_-]{3,64}$")
    executed: StrictBool
    reason: ReasonCode
    status: Literal["idle", "partial", "completed"]
    complete_inventory: StrictBool
    discovery_complete: StrictBool
    pending_continuation: StrictBool
    observed_count: StrictInt = Field(ge=0)
    inaccessible_node_ids: tuple[StrictStr, ...] = ()
    partial_failures: tuple[StrictStr, ...] = ()
    revision_id: StrictStr
    last_successful_full_reconciliation: UtcDatetime | None = None
    last_successful_publication: UtcDatetime | None = None


def run_vault_collection_cycle(
    *,
    storage: VaultStorage,
    collector: GitHubCollector,
    now: datetime,
    run_id: str,
    trigger: TriggerType = TriggerType.SCHEDULE,
    interval_hours: int = DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    allow_initialize: bool = False,
    expected_base_commit_sha: str | None = None,
) -> CollectionCycleSummary:
    """Execute one bounded collection cycle against durable VaultStorage."""
    now_utc = now.astimezone(UTC) if now.tzinfo is not None else now
    try:
        bundle, rev_handle = storage.load_bundle()
    except VaultUninitializedError:
        if not allow_initialize:
            raise
        empty_bundle = VaultStateBundle.empty(now=now_utc, run_id=run_id)
        if isinstance(storage, GitHubVaultStorage):
            if not expected_base_commit_sha:
                raise
            storage.initialize_empty_vault(
                empty_bundle,
                expected_base_commit_sha=expected_base_commit_sha,
            )
        else:
            storage.commit_bundle(empty_bundle, expected_revision="0")
        bundle, rev_handle = storage.load_bundle()

    eval_result = evaluate_reconciliation_due(
        now=now_utc,
        checkpoint=bundle.checkpoint,
        interval_hours=interval_hours,
        trigger=trigger,
        run_id=run_id,
    )
    if (
        not eval_result.reconciliation_due
        and bundle.continuation is None
        and trigger == TriggerType.SCHEDULE
    ):
        is_idle_complete = (
            bundle.continuation is None
            and not bundle.execution_state.inaccessible_node_ids
            and bundle.checkpoint.last_successful_full_reconciliation is not None
        )
        return CollectionCycleSummary(
            run_id=run_id,
            executed=False,
            reason=eval_result.reason,
            status="idle",
            complete_inventory=is_idle_complete,
            discovery_complete=bundle.continuation is None,
            pending_continuation=bundle.continuation is not None,
            observed_count=len(bundle.sync_state.entries),
            inaccessible_node_ids=(),
            partial_failures=(),
            revision_id=rev_handle.revision_id,
            last_successful_full_reconciliation=(
                bundle.checkpoint.last_successful_full_reconciliation
            ),
            last_successful_publication=bundle.checkpoint.last_successful_publication,
        )

    result = collector.collect_and_reconcile(
        bundle.sync_state,
        continuation=bundle.continuation,
    )

    next_knowledge = materialize_collection_into_knowledge(
        bundle.knowledge,
        result,
        now=now_utc,
    )
    next_sync_state = (
        result.reconciliation.state if result.reconciliation is not None else bundle.sync_state
    )
    is_collection_complete = result.complete_inventory and result.reconciliation is not None
    is_full_authoritative = is_collection_complete and trigger != TriggerType.MANUAL_PREVIEW
    next_last_full = (
        now_utc if is_full_authoritative else bundle.checkpoint.last_successful_full_reconciliation
    )
    next_checkpoint = bundle.checkpoint.model_copy(
        update={
            "last_attempted_execution": now_utc,
            "last_successful_full_reconciliation": next_last_full,
        }
    )
    next_status: Literal["partial", "completed"] = (
        "completed" if is_collection_complete else "partial"
    )
    next_exec = ExecutionStateRecord(
        run_id=run_id,
        status=next_status,
        last_trigger=trigger,
        last_collection_completed_at=now_utc,
        pending_continuation=result.continuation is not None,
        inaccessible_node_ids=tuple(sorted(result.inaccessible_node_ids)),
        last_error_code=result.partial_failures[0] if result.partial_failures else None,
        updated_at=now_utc,
    )
    next_bundle = VaultStateBundle.build_validated(
        knowledge=next_knowledge,
        sync_state=next_sync_state,
        continuation=result.continuation,
        checkpoint=next_checkpoint,
        execution_state=next_exec,
        revision=bundle.manifest.revision + 1,
        updated_at=now_utc,
    )
    committed_handle = storage.commit_bundle(
        next_bundle,
        expected_revision=rev_handle.revision_id,
    )
    return CollectionCycleSummary(
        run_id=run_id,
        executed=True,
        reason=eval_result.reason,
        status=next_status,
        complete_inventory=result.complete_inventory,
        discovery_complete=result.discovery_complete,
        pending_continuation=result.continuation is not None,
        observed_count=len(result.observations),
        inaccessible_node_ids=tuple(sorted(result.inaccessible_node_ids)),
        partial_failures=result.partial_failures,
        revision_id=committed_handle.revision_id,
        last_successful_full_reconciliation=next_checkpoint.last_successful_full_reconciliation,
        last_successful_publication=next_checkpoint.last_successful_publication,
    )

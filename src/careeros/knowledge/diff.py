"""Deterministic, privacy-safe change detection between KnowledgeSnapshots."""

from enum import StrEnum

from pydantic import Field

from careeros.knowledge.enums import PrivacyClassification
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel


class ChangeKind(StrEnum):
    """Supported record-level change classifications."""

    ADDED = "added"
    UPDATED = "updated"
    UNCHANGED = "unchanged"
    ARCHIVED = "archived"
    REMOVED = "removed"
    MISSING_FROM_PARTIAL_SCAN = "missing_from_partial_scan"


class EntityChange(StrictBaseModel):
    """Privacy-safe change summary entry (never includes raw private field values)."""

    entity_id: str
    change: ChangeKind
    privacy_before: PrivacyClassification | None = None
    privacy_after: PrivacyClassification | None = None


class ChangeSummary(StrictBaseModel):
    """Structured diff summary across two KnowledgeSnapshots."""

    complete_inventory: bool
    changes: list[EntityChange] = Field(default_factory=list)
    visibility_changes: list[str] = Field(default_factory=list)
    invalidated_claim_ids: list[str] = Field(default_factory=list)


def compare_snapshots(
    previous: KnowledgeSnapshot,
    current: KnowledgeSnapshot,
    *,
    complete_inventory: bool = True,
) -> ChangeSummary:
    """Compare two snapshots deterministically without leaking raw private values."""
    prev_map = previous.all_entities_by_id()
    curr_map = current.all_entities_by_id()
    all_ids = sorted(set(prev_map) | set(curr_map))

    changes: list[EntityChange] = []
    visibility_changes: list[str] = []

    for entity_id in all_ids:
        prev_rec = prev_map.get(entity_id)
        curr_rec = curr_map.get(entity_id)

        if prev_rec is None and curr_rec is not None:
            changes.append(
                EntityChange(
                    entity_id=entity_id,
                    change=ChangeKind.ADDED,
                    privacy_after=curr_rec.privacy_tier,
                )
            )
            continue

        if prev_rec is not None and curr_rec is None:
            changes.append(
                EntityChange(
                    entity_id=entity_id,
                    change=(
                        ChangeKind.REMOVED
                        if complete_inventory
                        else ChangeKind.MISSING_FROM_PARTIAL_SCAN
                    ),
                    privacy_before=prev_rec.privacy_tier,
                )
            )
            continue

        assert prev_rec is not None and curr_rec is not None
        if prev_rec.privacy_tier != curr_rec.privacy_tier:
            visibility_changes.append(entity_id)

        if not prev_rec.archived and curr_rec.archived:
            change = ChangeKind.ARCHIVED
        elif record_content_digest(prev_rec) != record_content_digest(curr_rec):
            change = ChangeKind.UPDATED
        else:
            change = ChangeKind.UNCHANGED

        changes.append(
            EntityChange(
                entity_id=entity_id,
                change=change,
                privacy_before=prev_rec.privacy_tier,
                privacy_after=curr_rec.privacy_tier,
            )
        )

    prev_ev = {e.id: e for e in previous.evidence}
    curr_ev = {e.id: e for e in current.evidence}
    changed_ev_ids = {
        eid
        for eid, ev in curr_ev.items()
        if eid in prev_ev and record_content_digest(prev_ev[eid]) != record_content_digest(ev)
    }

    invalidated_claims = sorted(
        claim.id
        for claim in current.claims
        if any(eid in changed_ev_ids for eid in claim.evidence_ids)
    )

    return ChangeSummary(
        complete_inventory=complete_inventory,
        changes=changes,
        visibility_changes=sorted(visibility_changes),
        invalidated_claim_ids=invalidated_claims,
    )

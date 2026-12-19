"""Deterministic repository reconciliation (MOD-02); private state and plans only."""

import hashlib
import json
from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Any

from pydantic import Field, StrictBool, StrictStr, model_validator

from careeros.errors import InputValidationError
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import (
    SCHEMA_VERSION,
    StrictBaseModel,
    SupportedSchemaVersion,
    UtcDatetime,
)

NonEmpty = Annotated[StrictStr, Field(min_length=1, max_length=500)]
CommitSha = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{40}$")]


class RepositoryVisibility(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"
    INTERNAL = "internal"


class Availability(StrEnum):
    OBSERVED = "observed"
    UNCONFIRMED = "unconfirmed"
    ARCHIVED_OR_MISSING = "archived_or_missing"


class RepositoryObservation(StrictBaseModel):
    """Metadata from authorised discovery; full_name includes the owner."""

    node_id: NonEmpty
    full_name: NonEmpty
    default_branch: NonEmpty
    head_sha: CommitSha | None
    pushed_at: UtcDatetime | None
    visibility: RepositoryVisibility
    archived: StrictBool = False
    fork: StrictBool = False


class RepositorySyncEntry(StrictBaseModel):
    observation: RepositoryObservation
    content_digest: Sha256Digest
    metadata_digest: Sha256Digest | None = None
    analysis_policy_digest: Sha256Digest | None = None
    availability: Availability = Availability.OBSERVED


class SyncState(StrictBaseModel):
    """Private checkpoint, keyed by immutable provider node ID."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    entries: tuple[RepositorySyncEntry, ...] = ()

    @model_validator(mode="after")
    def unique_nodes(self) -> "SyncState":
        ids = [entry.observation.node_id for entry in self.entries]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate repository identity in sync state.")
        return self


class ChangeReason(StrEnum):
    ADDED = "added"
    RENAMED_OR_TRANSFERRED = "renamed_or_transferred"
    HEAD_CHANGED = "head_changed"
    CONTENT_CHANGED = "content_changed"
    METADATA_CHANGED = "metadata_changed"
    VISIBILITY_CHANGED = "visibility_changed"
    ARCHIVAL_CHANGED = "archival_changed"
    FORK_CHANGED = "fork_changed"
    MISSING = "missing"
    PARTIAL_SCAN = "partial_scan"
    RESTORED = "restored"


class RepositoryChange(StrictBaseModel):
    node_id: NonEmpty
    reasons: tuple[ChangeReason, ...]
    invalidate_cache: StrictBool
    suppress_publication: StrictBool


class ReconciliationResult(StrictBaseModel):
    state: SyncState
    changes: tuple[RepositoryChange, ...]
    complete_inventory: StrictBool

    @property
    def blocked_node_ids(self) -> frozenset[str]:
        """Private IDs that must not feed publication candidates."""
        return frozenset(change.node_id for change in self.changes if change.suppress_publication)

    @property
    def analysis_required(self) -> bool:
        return any(change.invalidate_cache for change in self.changes)


def content_digest(files: Mapping[str, bytes]) -> str:
    """Hash immutable path and byte content; never decode or execute collected files."""
    digest = hashlib.sha256()
    for path, content in sorted(files.items()):
        encoded = path.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return f"sha256:{digest.hexdigest()}"


def metadata_digest(metadata: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest for semantic repository metadata."""
    encoded = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _index(observations: tuple[RepositoryObservation, ...]) -> dict[str, RepositoryObservation]:
    result = {item.node_id: item for item in observations}
    if len(result) != len(observations):
        raise InputValidationError("Duplicate repository identity in inventory.")
    return result


def _requires_content(old: RepositorySyncEntry | None, observation: RepositoryObservation) -> bool:
    return (
        old is None
        or old.availability != Availability.OBSERVED
        or old.observation.head_sha != observation.head_sha
        or old.observation.default_branch != observation.default_branch
        or old.observation.pushed_at != observation.pushed_at
    )


def plan_content_fetch(
    previous: SyncState, observations: tuple[RepositoryObservation, ...]
) -> tuple[str, ...]:
    """Return only IDs needing content. Empty repositories need no network fetch."""
    current = _index(observations)
    old = {entry.observation.node_id: entry for entry in previous.entries}
    return tuple(
        node_id
        for node_id, observation in sorted(current.items())
        if observation.head_sha is not None and _requires_content(old.get(node_id), observation)
    )


def _metadata_reasons(old: RepositorySyncEntry, new: RepositoryObservation) -> list[ChangeReason]:
    prior = old.observation
    reasons: list[ChangeReason] = []
    if old.availability != Availability.OBSERVED:
        reasons.append(ChangeReason.RESTORED)
    if prior.full_name != new.full_name:
        reasons.append(ChangeReason.RENAMED_OR_TRANSFERRED)
    if prior.head_sha != new.head_sha or prior.default_branch != new.default_branch:
        reasons.append(ChangeReason.HEAD_CHANGED)
    if prior.visibility != new.visibility:
        reasons.append(ChangeReason.VISIBILITY_CHANGED)
    if prior.archived != new.archived:
        reasons.append(ChangeReason.ARCHIVAL_CHANGED)
    if prior.fork != new.fork:
        reasons.append(ChangeReason.FORK_CHANGED)
    return reasons


def reconcile(
    previous: SyncState,
    observations: tuple[RepositoryObservation, ...],
    fetched_digests: Mapping[str, str],
    *,
    complete_inventory: bool,
    fetched_metadata_digests: Mapping[str, str] | None = None,
    fetched_analysis_policy_digests: Mapping[str, str] | None = None,
) -> ReconciliationResult:
    """Commit a new checkpoint in memory only after every planned fetch succeeded.

    Missing IDs are retained, never erased. Partial discovery cannot assert deletion.
    Publication suppression is deliberately conservative and never grants approval.
    """
    current = _index(observations)
    old = {entry.observation.node_id: entry for entry in previous.entries}
    expected = set(plan_content_fetch(previous, observations))
    if set(fetched_digests) != expected:
        raise InputValidationError("Fetched content does not match the planned repository set.")

    entries: list[RepositorySyncEntry] = []
    changes: list[RepositoryChange] = []
    for node_id in sorted(old.keys() | current.keys()):
        prior = old.get(node_id)
        observation = current.get(node_id)
        if observation is None:
            assert prior is not None
            availability = (
                Availability.ARCHIVED_OR_MISSING
                if complete_inventory or prior.availability == Availability.ARCHIVED_OR_MISSING
                else Availability.UNCONFIRMED
            )
            missing_reason = (
                ChangeReason.MISSING
                if availability == Availability.ARCHIVED_OR_MISSING
                else ChangeReason.PARTIAL_SCAN
            )
            changed = prior.availability != availability
            entries.append(prior.model_copy(update={"availability": availability}))
            changes.append(
                RepositoryChange(
                    node_id=node_id,
                    reasons=(missing_reason,) if changed else (),
                    invalidate_cache=changed,
                    suppress_publication=True,
                )
            )
            continue

        if observation.head_sha is None:
            digest = content_digest({})
        elif node_id in expected:
            digest = fetched_digests[node_id]
        else:
            assert prior is not None
            digest = prior.content_digest
        meta_digest = (
            fetched_metadata_digests.get(node_id)
            if fetched_metadata_digests is not None
            else (prior.metadata_digest if prior is not None else None)
        )
        policy_digest = (
            fetched_analysis_policy_digests.get(node_id)
            if fetched_analysis_policy_digests is not None
            else (prior.analysis_policy_digest if prior is not None else None)
        )
        entry = RepositorySyncEntry(
            observation=observation,
            content_digest=digest,
            metadata_digest=meta_digest,
            analysis_policy_digest=policy_digest,
        )
        entries.append(entry)
        reasons = [ChangeReason.ADDED] if prior is None else _metadata_reasons(prior, observation)
        if prior is not None and prior.content_digest != digest:
            reasons.append(ChangeReason.CONTENT_CHANGED)
        if prior is not None and meta_digest is not None and prior.metadata_digest != meta_digest:
            reasons.append(ChangeReason.METADATA_CHANGED)
        if (
            prior is not None
            and prior.analysis_policy_digest is not None
            and policy_digest is not None
            and prior.analysis_policy_digest != policy_digest
            and ChangeReason.METADATA_CHANGED not in reasons
        ):
            reasons.append(ChangeReason.METADATA_CHANGED)
        # A commit-only change may leave analysed bytes identical. Security and
        # display metadata changes still invalidate cached proposals.
        invalidating = any(reason != ChangeReason.HEAD_CHANGED for reason in reasons)
        changes.append(
            RepositoryChange(
                node_id=node_id,
                reasons=tuple(reasons),
                invalidate_cache=invalidating,
                suppress_publication=(
                    observation.visibility != RepositoryVisibility.PUBLIC or observation.archived
                ),
            )
        )

    return ReconciliationResult(
        state=SyncState(entries=tuple(entries)),
        changes=tuple(changes),
        complete_inventory=complete_inventory,
    )

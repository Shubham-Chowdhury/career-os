"""Synthetic tests for MOD-02 incremental collection and cache invalidation."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from careeros.change_detection import (
    Availability,
    ChangeReason,
    RepositoryObservation,
    RepositoryVisibility,
    SyncState,
    content_digest,
    plan_content_fetch,
    reconcile,
)
from careeros.errors import InputValidationError

NOW = datetime(2026, 12, 18, tzinfo=UTC)
DIGEST = content_digest({"README.md": b"synthetic"})
NODE = "R_synthetic"


def observation() -> RepositoryObservation:
    return RepositoryObservation(
        node_id=NODE,
        full_name="synthetic/example",
        default_branch="main",
        head_sha="a" * 40,
        pushed_at=NOW,
        visibility=RepositoryVisibility.PUBLIC,
    )


def initial_state() -> SyncState:
    return reconcile(SyncState(), (observation(),), {NODE: DIGEST}, complete_inventory=True).state


def test_hash_is_order_independent_and_binds_paths_and_bytes() -> None:
    assert content_digest({"a": b"one", "b": b"two"}) == content_digest({"b": b"two", "a": b"one"})
    assert content_digest({"a": b"x"}) != content_digest({"b": b"x"})
    assert content_digest({"a": b"x"}) != content_digest({"a": b"y"})
    assert content_digest({}) != content_digest({"a": b""})


def test_initial_discovery_and_unchanged_scan_are_idempotent() -> None:
    obs = observation()
    assert plan_content_fetch(SyncState(), (obs,)) == (NODE,)
    first = reconcile(SyncState(), (obs,), {NODE: DIGEST}, complete_inventory=True)
    assert first.changes[0].reasons == (ChangeReason.ADDED,)
    assert first.analysis_required
    assert not first.changes[0].suppress_publication
    assert first.blocked_node_ids == frozenset()
    assert plan_content_fetch(first.state, (obs,)) == ()
    repeat = reconcile(first.state, (obs,), {}, complete_inventory=True)
    assert not repeat.analysis_required
    assert repeat.state == first.state
    assert repeat.changes[0].reasons == ()
    assert SyncState.model_validate_json(repeat.state.model_dump_json()) == repeat.state


def test_head_change_fetches_but_identical_content_does_not_invalidate() -> None:
    old = initial_state()
    obs = observation().model_copy(update={"head_sha": "b" * 40})
    assert plan_content_fetch(old, (obs,)) == (NODE,)
    result = reconcile(old, (obs,), {NODE: DIGEST}, complete_inventory=True)
    assert result.changes[0].reasons == (ChangeReason.HEAD_CHANGED,)
    assert not result.analysis_required
    changed = reconcile(
        old, (obs,), {NODE: content_digest({"README.md": b"new"})}, complete_inventory=True
    )
    assert ChangeReason.CONTENT_CHANGED in changed.changes[0].reasons
    assert changed.analysis_required


def test_push_timestamp_and_branch_changes_trigger_fetch() -> None:
    old = initial_state()
    obs = observation().model_copy(update={"pushed_at": NOW + timedelta(hours=1)})
    assert plan_content_fetch(old, (obs,)) == (NODE,)
    branch = observation().model_copy(update={"default_branch": "release"})
    assert plan_content_fetch(old, (branch,)) == (NODE,)


def test_rename_transfer_uses_stable_id_without_fetching() -> None:
    old = initial_state()
    new = observation().model_copy(update={"full_name": "other/new-name"})
    assert plan_content_fetch(old, (new,)) == ()
    result = reconcile(old, (new,), {}, complete_inventory=True)
    assert result.changes[0].reasons == (ChangeReason.RENAMED_OR_TRANSFERRED,)
    assert result.analysis_required
    assert result.state.entries[0].observation.node_id == NODE
    assert result.state.entries[0].content_digest == DIGEST


@pytest.mark.parametrize(
    "visibility", [RepositoryVisibility.PRIVATE, RepositoryVisibility.INTERNAL]
)
def test_visibility_change_suppresses_publication(visibility: RepositoryVisibility) -> None:
    old = initial_state()
    new = observation().model_copy(update={"visibility": visibility})
    result = reconcile(old, (new,), {}, complete_inventory=True)
    assert result.changes[0].reasons == (ChangeReason.VISIBILITY_CHANGED,)
    assert result.blocked_node_ids == frozenset({NODE})
    assert result.changes[0].suppress_publication
    assert result.analysis_required


def test_archived_and_fork_changes_invalidate_cache() -> None:
    new = observation().model_copy(update={"archived": True, "fork": True})
    result = reconcile(initial_state(), (new,), {}, complete_inventory=True)
    assert result.changes[0].reasons == (ChangeReason.ARCHIVAL_CHANGED, ChangeReason.FORK_CHANGED)
    assert result.analysis_required
    assert result.changes[0].suppress_publication


def test_partial_missing_retains_evidence_and_cannot_assert_deletion() -> None:
    old = initial_state()
    result = reconcile(old, (), {}, complete_inventory=False)
    assert result.state.entries[0].availability == Availability.UNCONFIRMED
    assert result.state.entries[0].content_digest == DIGEST
    assert result.changes[0].reasons == (ChangeReason.PARTIAL_SCAN,)
    assert result.changes[0].suppress_publication
    repeat = reconcile(result.state, (), {}, complete_inventory=False)
    assert not repeat.analysis_required


def test_complete_missing_soft_archives_and_restoration_fetches_again() -> None:
    old = initial_state()
    result = reconcile(old, (), {}, complete_inventory=True)
    assert result.state.entries[0].availability == Availability.ARCHIVED_OR_MISSING
    assert result.changes[0].reasons == (ChangeReason.MISSING,)
    partial = reconcile(result.state, (), {}, complete_inventory=False)
    assert partial.state == result.state
    obs = observation()
    assert plan_content_fetch(result.state, (obs,)) == (NODE,)
    restored = reconcile(result.state, (obs,), {NODE: DIGEST}, complete_inventory=True)
    assert restored.changes[0].reasons == (ChangeReason.RESTORED,)
    assert restored.analysis_required


def test_empty_repository_requires_no_download() -> None:
    obs = observation().model_copy(update={"head_sha": None, "pushed_at": None})
    assert plan_content_fetch(SyncState(), (obs,)) == ()
    result = reconcile(SyncState(), (obs,), {}, complete_inventory=True)
    assert result.state.entries[0].content_digest == content_digest({})


def test_reject_duplicate_ids_and_incomplete_or_extra_fetch_results() -> None:
    obs = observation()
    old = initial_state()
    with pytest.raises(InputValidationError, match="Duplicate"):
        plan_content_fetch(old, (obs, obs))
    with pytest.raises(ValidationError, match="Duplicate"):
        SyncState(entries=(old.entries[0], old.entries[0]))
    with pytest.raises(InputValidationError, match="planned"):
        reconcile(SyncState(), (obs,), {}, complete_inventory=True)
    with pytest.raises(InputValidationError, match="planned"):
        reconcile(old, (obs,), {NODE: DIGEST}, complete_inventory=True)
    with pytest.raises(ValidationError):
        reconcile(SyncState(), (obs,), {NODE: "invalid"}, complete_inventory=True)
    assert old == initial_state()


def test_order_is_stable_for_multiple_repositories() -> None:
    obs = observation()
    other = obs.model_copy(update={"node_id": "R_another"})
    digests = {NODE: DIGEST, "R_another": DIGEST}
    assert plan_content_fetch(SyncState(), (obs, other)) == ("R_another", NODE)
    left = reconcile(SyncState(), (obs, other), digests, complete_inventory=True)
    right = reconcile(SyncState(), (other, obs), digests, complete_inventory=True)
    assert left == right

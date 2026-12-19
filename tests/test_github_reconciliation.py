"""Integration tests connecting MOD-01 GitHubCollector with MOD-02 and MOD-03."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest

from careeros.change_detection import (
    Availability,
    ChangeReason,
    RepositoryObservation,
    RepositorySyncEntry,
    RepositoryVisibility,
    SyncState,
    content_digest,
)
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import (
    CollectionContinuationState,
    DiscoveryPolicy,
    GitHubTokenCredential,
    TokenScheme,
)
from careeros.collectors.transport import HttpResponse, RateLimitedGitHubClient
from careeros.errors import InputValidationError
from careeros.knowledge import (
    ApprovalRecord,
    PrivacyClassification,
    ProjectRecord,
    ProvenanceSource,
    PublicationDestination,
    RepositoryRecord,
    project_public_knowledge,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.privacy import record_content_digest

SHA_A = "a" * 40
SHA_B = "b" * 40


class _RouterTransport:
    def __init__(self, routes: dict[str, HttpResponse | list[HttpResponse]]) -> None:
        self._routes = routes
        self.requested_urls: list[str] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse:
        self.requested_urls.append(url)
        entry = self._routes.get(url)
        if entry is None:
            return HttpResponse(status_code=404, body=b'{"message":"Not Found"}')
        if isinstance(entry, list):
            return entry.pop(0)
        return entry


def _ok(payload: Any, headers: dict[str, str] | None = None) -> HttpResponse:
    return HttpResponse(
        status_code=200,
        headers=headers or {},
        body=json.dumps(payload).encode("utf-8"),
    )


def _file_item(path: str, text: str) -> dict[str, Any]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "path": path,
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def _repo_dict(
    *,
    node_id: str,
    full_name: str,
    visibility: str = "public",
    description: str = "Synthetic project",
    topics: list[str] | None = None,
    pushed_at: str = "2026-12-18T00:00:00Z",
) -> dict[str, Any]:
    owner = full_name.split("/")[0]
    return {
        "id": 1001,
        "node_id": node_id,
        "full_name": full_name,
        "owner": {"login": owner, "id": 42},
        "description": description,
        "topics": topics if topics is not None else ["python", "cli"],
        "default_branch": "main",
        "visibility": visibility,
        "private": visibility != "public",
        "fork": False,
        "archived": False,
        "pushed_at": pushed_at,
    }


def _make_collector(
    routes: dict[str, HttpResponse | list[HttpResponse]], policy: DiscoveryPolicy
) -> tuple[GitHubCollector, _RouterTransport]:
    t = _RouterTransport(routes)
    c = GitHubCollector(
        client=RateLimitedGitHubClient.from_policy(
            transport=t,
            credential=GitHubTokenCredential("ghp_test", scheme=TokenScheme.FINE_GRAINED_PAT),
            policy=policy,
            sleeper=lambda _: None,
        ),
        policy=policy,
    )
    return c, t


def test_f004_metadata_change_invalidates_without_redownloading_readme() -> None:
    """F-004: Description/topic change invalidates cache without re-fetching README."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    repo_v1 = _repo_dict(node_id="R_01", full_name="synth-owner/alpha", topics=["b", "a"])
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)

    c1, _ = _make_collector(
        {
            u1: _ok([repo_v1]),
            "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/alpha/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "hello")
            ),
            "https://api.github.com/repos/synth-owner/alpha/languages": _ok({"Python": 100}),
            f"https://api.github.com/repos/synth-owner/alpha/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    res1 = c1.collect_and_reconcile(SyncState())
    assert res1.reconciliation is not None
    state1 = res1.reconciliation.state

    # Reordered topics only -> unchanged metadata_digest & no README fetch
    repo_reordered = _repo_dict(node_id="R_01", full_name="synth-owner/alpha", topics=["a", "b"])
    c2, t2 = _make_collector(
        {
            u1: _ok([repo_reordered]),
            "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
        },
        policy,
    )
    res2 = c2.collect_and_reconcile(state1)
    assert res2.fetched_evidence == {}
    assert res2.reconciliation is not None
    assert res2.reconciliation.analysis_required is False
    assert res2.reconciliation.changes[0].reasons == ()
    assert len(t2.requested_urls) == 2

    # Description changed without new commit -> METADATA_CHANGED & invalidate_cache=True, no README
    repo_desc = _repo_dict(
        node_id="R_01",
        full_name="synth-owner/alpha",
        description="Updated description",
    )
    c3, t3 = _make_collector(
        {
            u1: _ok([repo_desc]),
            "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
        },
        policy,
    )
    res3 = c3.collect_and_reconcile(state1)
    assert res3.reconciliation is not None
    assert ChangeReason.METADATA_CHANGED in res3.reconciliation.changes[0].reasons
    assert res3.reconciliation.changes[0].invalidate_cache is True
    assert len(t3.requested_urls) == 2


def test_f006_budget_exhaustion_continuation_makes_forward_progress() -> None:
    """F-006: Large inventory pauses cleanly on budget and resumes without repeating fetches."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Discovery (1) + 2 head SHAs (2) + R_1 content (~13 calls) > max_requests=15 -> pauses on R_2
    routes1: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([r1, r2]),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
        f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
            _file_item("README.md", "one")
        ),
        "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 100}),
        f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    policy1 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=16)
    c1, _ = _make_collector(routes1, policy1)
    batch1 = c1.collect_and_reconcile(SyncState())
    assert batch1.reconciliation is None
    assert batch1.complete_inventory is False
    assert batch1.continuation is not None
    assert "R_1" in batch1.continuation.staged_evidence
    assert "R_2" in batch1.continuation.pending_evidence_node_ids

    # Batch 2 resumes with continuation, revalidates R_1 & R_2, skips R_1 README
    routes2: dict[str, HttpResponse | list[HttpResponse]] = {
        "https://api.github.com/repos/synth-owner/one": _ok(r1),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        "https://api.github.com/repos/synth-owner/two": _ok(r2),
        "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
        f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
            _file_item("README.md", "two")
        ),
        "https://api.github.com/repos/synth-owner/two/languages": _ok({"Python": 200}),
        f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok([]),
    }
    policy2 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=25)
    c2, t2 = _make_collector(routes2, policy2)
    batch2 = c2.collect_and_reconcile(SyncState(), continuation=batch1.continuation)
    assert batch2.complete_inventory is True
    assert batch2.reconciliation is not None
    assert len(batch2.reconciliation.state.entries) == 2
    assert set(batch2.metadata_results) == {"R_1", "R_2"}
    assert not any("synth-owner/one/readme" in u for u in t2.requested_urls)


def test_visibility_downgrade_suppresses_public_projection_via_blocked_node_ids() -> None:
    """Scenarios 40-41, 46: Public->private repo adds to blocked_node_ids and suppresses KB."""
    snap = build_synthetic_demo_snapshot()
    ts = datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
    node_id = snap.repositories[0].github_node_id

    u1 = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    priv_now = _repo_dict(
        node_id=node_id,
        full_name="example-synth/telemetry-pipeline",
        visibility="private",
    )
    base = "https://api.github.com/repos/example-synth/telemetry-pipeline"
    routes: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([priv_now]),
        f"{base}/commits/main": _ok({"sha": SHA_A}),
        f"{base}/readme?ref={SHA_A}": _ok(_file_item("README.md", "priv")),
        f"{base}/languages": _ok({}),
        f"{base}/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    policy = DiscoveryPolicy(
        owner="example-synth",
        include_public=True,
        private_allowlist=frozenset({node_id}),
    )
    collector, _ = _make_collector(routes, policy)
    result = collector.collect_and_reconcile(SyncState())
    assert result.observations[0].visibility == RepositoryVisibility.PRIVATE
    assert node_id in result.blocked_node_ids

    projected = project_public_knowledge(
        snap,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        blocked_repository_node_ids=result.blocked_node_ids,
    )
    assert projected.projects == []

    unknown_repo = RepositoryRecord(
        id="repo_unknown",
        github_node_id="R_unk",
        name="unk",
        visibility="public",
        default_branch="main",
        last_commit_sha=SHA_A,
        url="https://github.com/example-synth/unk",
        privacy_tier=PrivacyClassification.UNKNOWN,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj_unk = ProjectRecord(
        id="proj_unk",
        title="Unknown Repo Project",
        repo_ids=[unknown_repo.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    appr = ApprovalRecord(
        id="appr_unk",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=proj_unk.id,
        target_digest=record_content_digest(proj_unk),
        decision="approved",
        approved_at=ts,
        approver="owner_synth",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap2 = snap.model_copy(
        update={
            "repositories": [*snap.repositories, unknown_repo],
            "projects": [*snap.projects, proj_unk],
            "approvals": [*snap.approvals, appr],
        }
    )
    proj2 = project_public_knowledge(snap2, blocked_repository_node_ids=result.blocked_node_ids)
    assert proj2.projects == []


def _setup_two_repo_paused_batch(
    *,
    policy1: DiscoveryPolicy | None = None,
) -> tuple[CollectionContinuationState, dict[str, Any], dict[str, Any]]:
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")
    routes1: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([r1, r2]),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
        f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
            _file_item("README.md", "one")
        ),
        "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 100}),
        f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    p1 = policy1 or DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=16)
    c1, _ = _make_collector(routes1, p1)
    b1 = c1.collect_and_reconcile(SyncState())
    assert b1.continuation is not None
    return b1.continuation, r1, r2


def test_f011_revalidation_transitions_and_transient_error() -> None:
    """F-011: Staged continuation revalidates current GitHub state."""
    cont, r1, r2 = _setup_two_repo_paused_batch()
    p2 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=40)

    # 1. Public becomes private -> suppressed/blocked, never classified verified
    r1_priv = _repo_dict(node_id="R_1", full_name="synth-owner/one", visibility="private")
    c_priv, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1_priv),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p2,
    )
    res_priv = c_priv.collect_and_reconcile(SyncState(), continuation=cont)
    assert "R_1" in res_priv.blocked_node_ids
    assert all(o.node_id != "R_1" for o in res_priv.observations)

    # 2. Permissions revoked (403) between batches -> blocked/inaccessible
    c_rev, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": HttpResponse(
                status_code=403, body=b"{}"
            ),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p2,
    )
    res_rev = c_rev.collect_and_reconcile(SyncState(), continuation=cont)
    assert "R_1" in res_rev.inaccessible_node_ids
    assert "R_1" in res_rev.blocked_node_ids

    # 3. Archived between batches (include_archived=False) -> revoked
    r1_arch = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r1_arch["archived"] = True
    c_arch, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1_arch),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p2,
    )
    res_arch = c_arch.collect_and_reconcile(SyncState(), continuation=cont)
    assert "R_1" in res_arch.blocked_node_ids

    # 4. Transferred to another owner between batches -> blocked
    r1_xfer = _repo_dict(node_id="R_1", full_name="other-org/one")
    c_xfer, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1_xfer),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p2,
    )
    res_xfer = c_xfer.collect_and_reconcile(SyncState(), continuation=cont)
    assert "R_1" in res_xfer.blocked_node_ids

    # 5 & 6. Default branch + head SHA change -> invalidates staged R_1 & recollects
    r1_trunk = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r1_trunk["default_branch"] = "trunk"
    c_chg, t_chg = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1_trunk),
            "https://api.github.com/repos/synth-owner/one/commits/trunk": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "one-new")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p2,
    )
    res_chg = c_chg.collect_and_reconcile(SyncState(), continuation=cont)
    assert res_chg.complete_inventory is True
    assert res_chg.fetched_evidence["R_1"].fetched_files["README.md"] == b"one-new"
    assert any("commits/trunk" in u for u in t_chg.requested_urls)

    # 8. Temporary API error (503) during revalidation -> keeps pending_revalidation_node_ids
    p_no_retry = DiscoveryPolicy(
        owner="synth-owner", include_public=True, max_requests=40, max_retries=0
    )
    c_tmp, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": HttpResponse(
                status_code=503, body=b"{}"
            ),
        },
        p_no_retry,
    )
    # Build matching cont for max_retries=0 (policy_fingerprint excludes max_retries)
    res_tmp = c_tmp.collect_and_reconcile(SyncState(), continuation=cont)
    assert res_tmp.complete_inventory is False
    assert res_tmp.continuation is not None
    assert "R_1" in res_tmp.continuation.pending_revalidation_node_ids


def test_f012_continuation_policy_and_state_binding_and_schema_validation() -> None:
    """F-012: Policy changes, base state mismatch, malformed and unsupported schemas rejected."""
    p_base = DiscoveryPolicy(
        owner="synth-owner",
        include_public=True,
        private_allowlist=frozenset({"R_PRIV"}),
        max_requests=16,
    )
    u1 = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")
    c1, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        p_base,
    )
    b1 = c1.collect_and_reconcile(SyncState())
    cont = b1.continuation
    assert cont is not None

    # Valid JSON round-trip preserves compatibility
    roundtrip = CollectionContinuationState.model_validate_json(cont.model_dump_json())
    assert roundtrip.policy_fingerprint == cont.policy_fingerprint

    # Incompatible policies must all be rejected
    incompatible_policies = [
        p_base.model_copy(update={"private_allowlist": frozenset(), "max_requests": 25}),
        p_base.model_copy(
            update={"excluded_repos": frozenset({"synth-owner/one"}), "max_requests": 25}
        ),
        p_base.model_copy(update={"owner": "other-owner", "max_requests": 25}),
        p_base.model_copy(update={"include_public": False, "max_requests": 25}),
        p_base.model_copy(update={"max_commits_sample": 5, "max_requests": 25}),
    ]
    for bad_policy in incompatible_policies:
        c_bad, _ = _make_collector({}, bad_policy)
        with pytest.raises(InputValidationError):
            c_bad.collect_and_reconcile(SyncState(), continuation=roundtrip)

    # Different base SyncState rejected
    other_state = SyncState(
        entries=(
            RepositorySyncEntry(
                observation=RepositoryObservation(
                    node_id="R_OTHER",
                    full_name="synth-owner/other",
                    default_branch="main",
                    head_sha=SHA_A,
                    pushed_at=datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC),
                    visibility=RepositoryVisibility.PUBLIC,
                ),
                content_digest=content_digest({}),
            ),
        )
    )
    c_ok, _ = _make_collector({}, p_base.model_copy(update={"max_requests": 25}))
    with pytest.raises(InputValidationError):
        c_ok.collect_and_reconcile(other_state, continuation=roundtrip)

    # Unsupported continuation schema & malformed continuation rejected
    raw_dict = roundtrip.model_dump(mode="json")
    raw_dict["schema_version"] = "2.0.0"
    with pytest.raises(ValueError):
        CollectionContinuationState.model_validate(raw_dict)

    bad_ref = roundtrip.model_dump(mode="json")
    bad_ref["pending_evidence_node_ids"] = ["R_UNKNOWN"]
    with pytest.raises(ValueError):
        CollectionContinuationState.model_validate(bad_ref)


def test_f013_no_raw_staging_secret_canary_and_lossless_binary_roundtrip() -> None:
    """F-013: Unexpected secret canaries stripped; non-UTF8 bytes round-trip losslessly."""
    canary = "CANARY_SECRET_TOKEN_XYZ_999"
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r1["clone_url"] = f"https://x-access-token:{canary}@github.com/synth-owner/one.git"
    r1["owner"]["email"] = f"{canary}@example.invalid"
    r1["temp_clone_token"] = canary
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Non-UTF8 binary payload in README.md to verify lossless base64 staging round-trip
    binary_bytes = b"\x80\x81\xff\x00binary-readme"
    b64_payload = base64.b64encode(binary_bytes).decode("ascii")
    routes1: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([r1, r2]),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
        f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
            {
                "type": "file",
                "path": "README.md",
                "size": len(binary_bytes),
                "encoding": "base64",
                "content": b64_payload,
            }
        ),
        "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 100}),
        f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    p1 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=16)
    c1, _ = _make_collector(routes1, p1)
    b1 = c1.collect_and_reconcile(SyncState())
    assert b1.continuation is not None
    assert not hasattr(b1.continuation, "staged_raw_repos")
    dumped = b1.continuation.model_dump_json()
    assert canary not in dumped
    restored = CollectionContinuationState.model_validate_json(dumped)
    assert restored.staged_evidence["R_1"].fetched_files["README.md"] == binary_bytes


def test_f014_pending_head_lookup_not_lost_on_resume() -> None:
    """F-014: Failed or budget-stopped head lookup stays tracked and completes on resume."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Discovery (1) + R_1 head (1) -> R_2 head hits 503 -> R_2 stays pending
    p1 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=30, max_retries=0)
    c1, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": HttpResponse(
                status_code=503, body=b"{}"
            ),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        p1,
    )
    b1 = c1.collect_and_reconcile(SyncState())
    assert b1.complete_inventory is False
    assert b1.reconciliation is None
    assert b1.continuation is not None
    assert "R_1" in b1.continuation.staged_evidence
    assert "R_2" in b1.continuation.pending_head_node_ids

    # Resume resolves R_2 and completes
    c2, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p1,
    )
    b2 = c2.collect_and_reconcile(SyncState(), continuation=b1.continuation)
    assert b2.complete_inventory is True
    assert b2.reconciliation is not None
    assert {e.observation.node_id for e in b2.reconciliation.state.entries} == {"R_1", "R_2"}


def test_f015_f016_metadata_delivery_legacy_migration_and_mutable_refresh() -> None:
    """F-015 & F-016: Metadata updates deliver downstream; policy change refreshes."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(
        node_id="R_1",
        full_name="synth-owner/one",
        description="Old desc",
        topics=["b", "a"],
    )
    r1["homepage"] = "https://example.com/old"
    p1 = DiscoveryPolicy(owner="synth-owner", include_public=True, max_commits_sample=20)
    c1, _ = _make_collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 100}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        p1,
    )
    res1 = c1.collect_and_reconcile(SyncState())
    assert res1.reconciliation is not None
    assert res1.metadata_results["R_1"].description == "Old desc"
    assert res1.metadata_results["R_1"].homepage == "https://example.com/old"
    state1 = res1.reconciliation.state

    # Homepage + topics change with unchanged head -> delivers updated metadata_results
    r1_upd = _repo_dict(
        node_id="R_1",
        full_name="synth-owner/one",
        description="New desc",
        topics=["c", "a"],
    )
    r1_upd["homepage"] = "https://example.com/new"
    c2, t2 = _make_collector(
        {
            u1: _ok([r1_upd]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        },
        p1,
    )
    res2 = c2.collect_and_reconcile(state1)
    assert res2.reconciliation is not None
    assert res2.metadata_results["R_1"].description == "New desc"
    assert res2.metadata_results["R_1"].homepage == "https://example.com/new"
    assert res2.metadata_results["R_1"].topics == ("a", "c")
    assert ChangeReason.METADATA_CHANGED in res2.reconciliation.changes[0].reasons
    assert len(t2.requested_urls) == 2

    # Legacy SyncState with metadata_digest=None -> safely flags METADATA_CHANGED
    legacy_state = SyncState(
        entries=(state1.entries[0].model_copy(update={"metadata_digest": None}),)
    )
    c_leg, _ = _make_collector(
        {
            u1: _ok([r1_upd]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        },
        p1,
    )
    res_leg = c_leg.collect_and_reconcile(legacy_state)
    assert res_leg.reconciliation is not None
    assert ChangeReason.METADATA_CHANGED in res_leg.reconciliation.changes[0].reasons

    # F-016: max_commits_sample changes with unchanged SHA -> refreshes contributions
    p_sample = DiscoveryPolicy(owner="synth-owner", include_public=True, max_commits_sample=5)
    c3, t3 = _make_collector(
        {
            u1: _ok([r1_upd]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 120}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=5": _ok(
                [{"author": {"login": "synth-owner", "id": 42}}]
            ),
        },
        p_sample,
    )
    res3 = c3.collect_and_reconcile(res2.reconciliation.state)
    assert res3.reconciliation is not None
    assert "R_1" in res3.mutable_refreshes
    assert res3.mutable_refreshes["R_1"].contribution_evidence.owner_matched_commits == 1
    assert not any("readme" in u for u in t3.requested_urls)


def test_incremental_sync_unchanged_skips_content_and_rename_preserves_identity() -> None:
    """F-018 restored: Unchanged sync and rename preserve identity without fetching content."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/alpha")
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)
    c1, _ = _make_collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/alpha/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "alpha")
            ),
            "https://api.github.com/repos/synth-owner/alpha/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/alpha/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    res1 = c1.collect_and_reconcile(SyncState())
    assert res1.reconciliation is not None

    r1_renamed = _repo_dict(node_id="R_1", full_name="synth-owner/alpha-renamed")
    c2, t2 = _make_collector(
        {
            u1: _ok([r1_renamed]),
            "https://api.github.com/repos/synth-owner/alpha-renamed/commits/main": _ok(
                {"sha": SHA_A}
            ),
        },
        policy,
    )
    res2 = c2.collect_and_reconcile(res1.reconciliation.state)
    assert res2.reconciliation is not None
    assert ChangeReason.RENAMED_OR_TRANSFERRED in res2.reconciliation.changes[0].reasons
    assert len(t2.requested_urls) == 2


def test_partial_inventory_preserves_prior_entries_without_deletion() -> None:
    """F-018 restored: Partial discovery retains prior SyncState entries without marking deleted."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    prior = SyncState(
        entries=(
            RepositorySyncEntry(
                observation=RepositoryObservation(
                    node_id="R_PRIOR",
                    full_name="synth-owner/prior",
                    default_branch="main",
                    head_sha=SHA_A,
                    pushed_at=datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC),
                    visibility=RepositoryVisibility.PUBLIC,
                ),
                content_digest=content_digest({"README.md": b"prior"}),
                availability=Availability.OBSERVED,
            ),
        )
    )
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, max_retries=0)
    c, _ = _make_collector({u1: HttpResponse(status_code=503, body=b"{}")}, policy)
    res = c.collect_and_reconcile(prior)
    assert res.complete_inventory is False
    assert "R_PRIOR" in res.blocked_node_ids


def test_f019_inaccessible_continuation_preservation_and_mutable_refresh() -> None:
    """F-019: Inaccessible repos keep complete_inventory=False across batches & suppress pub."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Baseline SyncState with verified R_1 and R_2
    p_base = DiscoveryPolicy(owner="synth-owner", include_public=True, max_commits_sample=20)
    c_init, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({"Python": 20}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        p_base,
    )
    init_res = c_init.collect_and_reconcile(SyncState())
    assert init_res.complete_inventory is True
    assert init_res.reconciliation is not None
    prior_state = init_res.reconciliation.state

    # Scenario A & B: R_1 is 403 inaccessible during batch 1, R_2 pauses on transient 503
    p_retry0 = DiscoveryPolicy(
        owner="synth-owner", include_public=True, max_requests=25, max_retries=0
    )
    c_b1, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": HttpResponse(
                status_code=403, body=b"{}"
            ),
            "https://api.github.com/repos/synth-owner/two/commits/main": HttpResponse(
                status_code=503, body=b"{}"
            ),
        },
        p_retry0,
    )
    b1 = c_b1.collect_and_reconcile(prior_state)
    assert b1.complete_inventory is False
    assert b1.continuation is not None
    assert "R_1" in b1.continuation.blocked_or_inaccessible_node_ids

    # Batch 2 resumes R_2 and completes -> R_1 must keep complete_inventory=False and PARTIAL_SCAN
    c_b2, _ = _make_collector(
        {
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
        },
        p_retry0,
    )
    b2 = c_b2.collect_and_reconcile(prior_state, continuation=b1.continuation)
    assert b2.complete_inventory is False
    assert "R_1" in b2.inaccessible_node_ids
    assert "R_1" in b2.blocked_node_ids
    assert b2.reconciliation is not None
    r1_change = next(c for c in b2.reconciliation.changes if c.node_id == "R_1")
    assert ChangeReason.PARTIAL_SCAN in r1_change.reasons
    assert ChangeReason.MISSING not in r1_change.reasons
    assert r1_change.suppress_publication is True

    # Scenario C: 403 during mutable analysis refresh -> no infinite continuation loop
    p_mut = DiscoveryPolicy(
        owner="synth-owner", include_public=True, max_commits_sample=5, max_retries=0
    )
    c_mut, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/one/languages": HttpResponse(
                status_code=403, body=b"{}"
            ),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({"Python": 20}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=5": _ok([]),
        },
        p_mut,
    )
    res_mut = c_mut.collect_and_reconcile(prior_state)
    assert res_mut.complete_inventory is False
    assert res_mut.continuation is None
    assert "R_1" in res_mut.inaccessible_node_ids
    assert "R_1" in res_mut.blocked_node_ids

"""Integration tests connecting MOD-01 GitHubCollector with MOD-02 and MOD-03."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from careeros.change_detection import ChangeReason, RepositoryVisibility, SyncState
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse, RateLimitedGitHubClient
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
        client=RateLimitedGitHubClient(
            transport=t,
            credential=GitHubTokenCredential("ghp_test", scheme=TokenScheme.FINE_GRAINED_PAT),
            max_requests=policy.max_requests,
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
    assert "R_2" in batch1.continuation.pending_node_ids

    # Batch 2 resumes with continuation and completes without re-running discovery or R_1
    routes2: dict[str, HttpResponse | list[HttpResponse]] = {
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

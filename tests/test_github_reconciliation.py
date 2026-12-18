"""Integration tests connecting MOD-01 GitHubCollector with MOD-02 and MOD-03."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from careeros.change_detection import ChangeReason, RepositoryVisibility, SyncState
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential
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


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _repo_dict(
    *,
    node_id: str,
    full_name: str,
    visibility: str = "public",
    pushed_at: str = "2026-12-18T00:00:00Z",
) -> dict[str, Any]:
    owner = full_name.split("/")[0]
    return {
        "id": 1001,
        "node_id": node_id,
        "full_name": full_name,
        "owner": {"login": owner, "id": 42},
        "default_branch": "main",
        "visibility": visibility,
        "private": visibility != "public",
        "fork": False,
        "archived": False,
        "pushed_at": pushed_at,
    }


def test_incremental_sync_unchanged_skips_content_and_rename_preserves_identity() -> None:
    """Scenarios 8, 43-45, 47: Unchanged skips content; rename preserves node_id; idempotent."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    repo_v1 = _repo_dict(node_id="R_01", full_name="synth-owner/alpha")
    routes_v1: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([repo_v1]),
        "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
        f"https://api.github.com/repos/synth-owner/alpha/readme?ref={SHA_A}": _ok(
            {
                "type": "file",
                "path": "README.md",
                "size": 5,
                "encoding": "base64",
                "content": _b64("hello"),
            }
        ),
        "https://api.github.com/repos/synth-owner/alpha/languages": _ok({"Python": 100}),
        f"https://api.github.com/repos/synth-owner/alpha/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)
    c1 = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=_RouterTransport(routes_v1),
            credential=GitHubTokenCredential("ghp_test"),
            sleeper=lambda _: None,
        ),
        policy=policy,
    )
    res1 = c1.collect_and_reconcile(SyncState())
    assert res1.reconciliation is not None
    state1 = res1.reconciliation.state

    t2 = _RouterTransport(
        {
            u1: _ok([repo_v1]),
            "https://api.github.com/repos/synth-owner/alpha/commits/main": _ok({"sha": SHA_A}),
        }
    )
    c2 = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=t2, credential=GitHubTokenCredential("ghp_test"), sleeper=lambda _: None
        ),
        policy=policy,
    )
    res2 = c2.collect_and_reconcile(state1)
    assert res2.fetched_evidence == {}
    assert len(t2.requested_urls) == 2
    assert res2.reconciliation is not None
    assert res2.reconciliation.state == state1

    repo_renamed = _repo_dict(
        node_id="R_01",
        full_name="synth-owner/beta",
        pushed_at="2026-12-19T00:00:00Z",
    )
    t3 = _RouterTransport(
        {
            u1: _ok([repo_renamed]),
            "https://api.github.com/repos/synth-owner/beta/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/beta/readme?ref={SHA_B}": _ok(
                {
                    "type": "file",
                    "path": "README.md",
                    "size": 5,
                    "encoding": "base64",
                    "content": _b64("hello"),
                }
            ),
            "https://api.github.com/repos/synth-owner/beta/languages": _ok({"Python": 100}),
            f"https://api.github.com/repos/synth-owner/beta/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        }
    )
    c3 = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=t3, credential=GitHubTokenCredential("ghp_test"), sleeper=lambda _: None
        ),
        policy=policy,
    )
    res3 = c3.collect_and_reconcile(state1)
    assert res3.reconciliation is not None
    change = res3.reconciliation.changes[0]
    assert change.node_id == "R_01"
    assert ChangeReason.RENAMED_OR_TRANSFERRED in change.reasons
    assert change.invalidate_cache is True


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
        f"{base}/readme?ref={SHA_A}": _ok(
            {
                "type": "file",
                "path": "README.md",
                "size": 4,
                "encoding": "base64",
                "content": _b64("priv"),
            }
        ),
        f"{base}/languages": _ok({}),
        f"{base}/commits?sha={SHA_A}&per_page=20": _ok([]),
    }
    policy = DiscoveryPolicy(
        owner="example-synth",
        include_public=True,
        private_allowlist=frozenset({node_id}),
    )
    collector = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=_RouterTransport(routes),
            credential=GitHubTokenCredential("ghp_test"),
            sleeper=lambda _: None,
        ),
        policy=policy,
    )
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


def test_partial_inventory_preserves_prior_entries_without_deletion() -> None:
    """Scenarios 33, 48: Partial discovery failure preserves prior entries & flags incomplete."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")
    routes1: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([r1, r2]),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
    }
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)
    c1 = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=_RouterTransport(routes1),
            credential=GitHubTokenCredential("ghp_test"),
            sleeper=lambda _: None,
        ),
        policy=policy,
    )
    initial = c1.collect_and_reconcile(SyncState())
    assert initial.reconciliation is not None
    state1 = initial.reconciliation.state

    u2 = "https://api.github.com/users/synth-owner/repos?page=2"
    routes2: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([r1], headers={"link": f'<{u2}>; rel="next"'}),
        u2: HttpResponse(status_code=503, body=b"{}"),
        "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
    }
    c2 = GitHubCollector(
        client=RateLimitedGitHubClient(
            transport=_RouterTransport(routes2),
            credential=GitHubTokenCredential("ghp_test"),
            max_retries=0,
            sleeper=lambda _: None,
        ),
        policy=policy,
    )
    partial = c2.collect_and_reconcile(state1)
    assert partial.complete_inventory is False
    assert partial.reconciliation is not None
    assert len(partial.reconciliation.state.entries) == 2
    assert "R_2" in partial.blocked_node_ids

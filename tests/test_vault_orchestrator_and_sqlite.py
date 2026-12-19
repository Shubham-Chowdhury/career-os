"""Integration tests for vault orchestration, materialization, checkpoints, and SQLite."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse, RateLimitedGitHubClient
from careeros.errors import (
    InputValidationError,
    KnowledgeValidationError,
    VaultUninitializedError,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.enums import PrivacyClassification, VerificationState
from careeros.models.run import TriggerType
from careeros.vault import (
    EphemeralSQLiteIndex,
    InMemoryVaultStorage,
    VaultStateBundle,
    run_vault_collection_cycle,
)

SHA_A = "a" * 40
SHA_B = "b" * 40
T0 = datetime(2026, 12, 19, 0, 0, 0, tzinfo=UTC)


def _ok(payload: Any) -> HttpResponse:
    return HttpResponse(status_code=200, body=json.dumps(payload).encode("utf-8"))


def _file_item(path: str, text: str) -> dict[str, Any]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "path": path,
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def _repo(node_id: str, full_name: str, visibility: str = "public") -> dict[str, Any]:
    owner = full_name.split("/")[0]
    return {
        "id": 1001,
        "node_id": node_id,
        "full_name": full_name,
        "owner": {"login": owner, "id": 42},
        "description": "Synthetic repo",
        "topics": ["python"],
        "default_branch": "main",
        "visibility": visibility,
        "private": visibility != "public",
        "fork": False,
        "archived": False,
        "pushed_at": "2026-12-18T00:00:00Z",
    }


class _Router:
    def __init__(self, routes: dict[str, HttpResponse]) -> None:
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
        return self._routes.get(
            url, HttpResponse(status_code=404, body=b'{"message":"Not Found"}')
        )


def _collector(
    routes: dict[str, HttpResponse], policy: DiscoveryPolicy
) -> tuple[GitHubCollector, _Router]:
    router = _Router(routes)
    client = RateLimitedGitHubClient.from_policy(
        transport=router,
        credential=GitHubTokenCredential(
            "ghp_synthetic_secret_canary", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy), router


def test_f022_f023_evidence_materialized_across_restarts_without_redownload() -> None:
    """F-022 & F-023: Empty vault -> collect -> destroy -> reload -> unchanged skip & SQLite."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)
    storage = InMemoryVaultStorage()

    c1, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )

    # F-023: Default allow_initialize=False rejects uninitialized vault safely
    with pytest.raises(VaultUninitializedError):
        run_vault_collection_cycle(
            storage=storage,
            collector=c1,
            now=T0,
            run_id="run_no_init",
        )

    # Explicit allow_initialize=True collects and materializes evidence into KnowledgeSnapshot
    sum1 = run_vault_collection_cycle(
        storage=storage,
        collector=c1,
        now=T0,
        run_id="run_init_collect",
        allow_initialize=True,
    )
    assert sum1.status == "completed"
    del c1

    # Reload persisted state and reconcile unchanged repository -> zero README re-download
    bundle_after_1, _ = storage.load_bundle()
    assert len(bundle_after_1.knowledge.repositories) == 1
    assert len(bundle_after_1.knowledge.evidence) == 1
    assert bundle_after_1.knowledge.repositories[0].privacy_tier == PrivacyClassification.UNKNOWN

    t2 = T0 + timedelta(days=11)
    c2, router2 = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
        },
        policy,
    )
    sum2 = run_vault_collection_cycle(
        storage=storage,
        collector=c2,
        now=t2,
        run_id="run_reconcile_unchanged",
    )
    assert sum2.status == "completed"
    assert len(router2.requested_urls) == 2

    bundle_after_2, _ = storage.load_bundle()
    assert len(bundle_after_2.knowledge.evidence) == 1

    # Ephemeral SQLite query confirms persisted evidence & non-public privacy tier
    idx = EphemeralSQLiteIndex()
    try:
        idx.rebuild_from_snapshot(bundle_after_2.knowledge)
        rows = idx._conn.execute(
            "SELECT stable_source_id, privacy_tier FROM evidence_records;"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0]["stable_source_id"] == "R_1"
        assert rows[0]["privacy_tier"] == PrivacyClassification.UNKNOWN.value
    finally:
        idx.close()


def test_group_d_e_f_interrupted_reconciliation_and_checkpoints() -> None:
    """Groups D, E, F: Budget pause -> destroy collector -> fresh collector resumes."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    r2 = _repo("R_2", "synth-owner/two")

    storage = InMemoryVaultStorage()
    pub_ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    init_bundle = VaultStateBundle.empty(now=T0)
    init_bundle = VaultStateBundle.build_validated(
        knowledge=init_bundle.knowledge,
        sync_state=init_bundle.sync_state,
        continuation=None,
        checkpoint=init_bundle.checkpoint.model_copy(
            update={
                "last_successful_publication": pub_ts,
                "pending_candidate_release": "rel_cand_001",
            }
        ),
        execution_state=init_bundle.execution_state,
        revision=0,
        updated_at=T0,
    )
    storage.commit_bundle(init_bundle, expected_revision="0")

    c1, _ = _collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=16),
    )
    sum1 = run_vault_collection_cycle(
        storage=storage,
        collector=c1,
        now=T0,
        run_id="run_cycle_001",
    )
    assert sum1.executed is True
    assert sum1.status == "partial"
    assert sum1.pending_continuation is True
    assert sum1.last_successful_full_reconciliation is None
    assert sum1.last_successful_publication == pub_ts
    assert "ghp_synthetic_secret_canary" not in sum1.model_dump_json()

    del c1

    c_bad_policy, _ = _collector({}, DiscoveryPolicy(owner="other-owner", include_public=True))
    with pytest.raises(InputValidationError):
        run_vault_collection_cycle(
            storage=storage,
            collector=c_bad_policy,
            now=T0 + timedelta(hours=1),
            run_id="run_cycle_bad",
            trigger=TriggerType.WORKFLOW_DISPATCH,
        )

    t2 = T0 + timedelta(hours=1)
    c2, _ = _collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two": _ok(r2),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({"Python": 20}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True, max_requests=25),
    )
    sum2 = run_vault_collection_cycle(
        storage=storage,
        collector=c2,
        now=t2,
        run_id="run_cycle_002",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    assert sum2.status == "completed"
    assert sum2.complete_inventory is True
    assert sum2.pending_continuation is False
    assert sum2.last_successful_full_reconciliation == t2
    assert sum2.last_successful_publication == pub_ts

    sum3 = run_vault_collection_cycle(
        storage=storage,
        collector=c2,
        now=t2 + timedelta(hours=10),
        run_id="run_cycle_003",
        trigger=TriggerType.SCHEDULE,
    )
    assert sum3.executed is False
    assert sum3.status == "idle"


def test_group_g_f027_ephemeral_sqlite_queries_and_verification_rules() -> None:
    """Group G & F-027: Verified-skill filtering, FTS5/LIKE fallback, and invalid rebuild."""
    snap = build_synthetic_demo_snapshot()
    idx = EphemeralSQLiteIndex()
    try:
        idx.rebuild_from_snapshot(snap)
        idx.rebuild_from_snapshot(snap)

        proj_rows = idx.list_projects_with_repositories()
        assert len(proj_rows) == 2
        assert {r["project_id"] for r in proj_rows} == {p.id for p in snap.projects}
        assert {r["privacy_tier"] for r in proj_rows} == {
            PrivacyClassification.PUBLIC_APPROVED.value,
            PrivacyClassification.PRIVATE.value,
        }

        assert len(idx.list_verified_skills()) == len(snap.skills)
        assert len(idx.list_certifications()) == len(snap.certifications)
        assert idx.list_certifications(expiring_before="2020-01-01") == []
        assert len(idx.list_educations()) == len(snap.educations)
        assert len(idx.list_evidence_backed_claims()) == len(snap.claims)
        assert len(idx.list_pinned_and_excluded_projects()) == len(
            [p for p in snap.projects if p.pinned or p.excluded]
        )
        assert len(idx.list_approvals(destination="public_portfolio")) == len(snap.approvals)
        assert len(idx.search_projects("Telemetry")) == 1
        assert idx.search_projects("") == []

        # LIKE fallback path works cleanly when FTS5 is disabled
        idx._fts_enabled = False
        assert len(idx.search_projects("Telemetry")) == 1

        # Unverified (EXTRACTED) evidence must NOT appear in list_verified_skills()
        unverified_ev = snap.evidence[0].model_copy(
            update={"verification_state": VerificationState.EXTRACTED}
        )
        snap_unverified = snap.model_copy(update={"evidence": [unverified_ev, *snap.evidence[1:]]})
        idx.rebuild_from_snapshot(snap_unverified)
        assert idx.list_verified_skills() == []

        # Invalid snapshot rejected without corrupting prior valid index
        idx.rebuild_from_snapshot(snap)
        bad_snap = snap.model_copy(update={"projects": ["invalid-project"]})
        with pytest.raises(KnowledgeValidationError):
            idx.rebuild_from_snapshot(bad_snap)
        assert len(idx.list_projects_with_repositories()) == 2
    finally:
        idx.close()

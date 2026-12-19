"""Integration tests for vault orchestration, materialization, lifecycle, and SQLite."""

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
from careeros.knowledge.entities import ApprovalRecord, ProjectRecord, VerifiedClaim
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import project_public_knowledge, record_content_digest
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
        return self._routes.get(url, HttpResponse(status_code=404, body=b'{"message":"Not Found"}'))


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


def test_f022_f029_durable_evidence_and_secret_redaction_across_restarts() -> None:
    """F-022 & F-029: Durable excerpt/manifest facts, secret redaction, and unchanged skip."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, collect_releases=True)
    storage = InMemoryVaultStorage()

    readme_text = "Telemetry engine\nToken leak ghp_1234567890abcdef and normal docs."
    c1, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", readme_text)
            ),
            f"https://api.github.com/repos/synth-owner/one/contents/pyproject.toml?ref={SHA_A}": (
                _ok(_file_item("pyproject.toml", "[project]\nname='one'\n"))
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
            "https://api.github.com/repos/synth-owner/one/releases/latest": _ok(
                {"tag_name": "v1.0.0"}
            ),
        },
        policy,
    )

    with pytest.raises(VaultUninitializedError):
        run_vault_collection_cycle(storage=storage, collector=c1, now=T0, run_id="run_no_init")

    sum1 = run_vault_collection_cycle(
        storage=storage,
        collector=c1,
        now=T0,
        run_id="run_init_collect",
        allow_initialize=True,
    )
    assert sum1.status == "completed"
    del c1

    bundle_1, _ = storage.load_bundle()
    assert len(bundle_1.knowledge.repositories) == 1
    ev = bundle_1.knowledge.evidence[0]
    assert ev.source_path == "README.md"
    assert ev.source_commit_sha == SHA_A
    assert ev.source_file_digest is not None
    assert ev.source_file_digest != ev.source_digest
    assert ev.release_tag == "v1.0.0"
    assert ev.manifest_facts == {"pyproject.toml": "present"}
    assert ev.analysis_policy_digest is not None
    # Non-public (UNKNOWN) repo does not persist raw excerpt by default
    assert ev.excerpt is None
    assert ev.retrieval_required is True
    assert ev.privacy_tier == PrivacyClassification.UNKNOWN

    # Once owner approves repo as PUBLIC_APPROVED, sanitized excerpt is retained on next collect
    repo_pub = bundle_1.knowledge.repositories[0].model_copy(
        update={"privacy_tier": PrivacyClassification.PUBLIC_APPROVED}
    )
    snap_pub = bundle_1.knowledge.model_copy(update={"repositories": [repo_pub]})
    _, h1 = storage.load_bundle()
    storage.commit_bundle(
        VaultStateBundle.build_validated(
            knowledge=snap_pub,
            sync_state=bundle_1.sync_state,
            continuation=None,
            checkpoint=bundle_1.checkpoint,
            execution_state=bundle_1.execution_state,
            revision=bundle_1.manifest.revision,
            updated_at=T0,
        ),
        expected_revision=h1.revision_id,
    )
    c_pub, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_B}": _ok(
                _file_item("README.md", readme_text)
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
            "https://api.github.com/repos/synth-owner/one/releases/latest": _ok(
                {"tag_name": "v1.0.0"}
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage,
        collector=c_pub,
        now=T0 + timedelta(days=1),
        run_id="run_pub_collect",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    bundle_pub, _ = storage.load_bundle()
    ev_pub = [e for e in bundle_pub.knowledge.evidence if e.is_current][0]
    assert ev_pub.excerpt is not None
    assert "ghp_1234567890abcdef" not in ev_pub.excerpt
    assert "[REDACTED]" in ev_pub.excerpt

    t2 = T0 + timedelta(days=12)
    c2, router2 = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
        },
        policy,
    )
    sum2 = run_vault_collection_cycle(
        storage=storage, collector=c2, now=t2, run_id="run_reconcile_unchanged"
    )
    assert sum2.status == "completed"
    assert len(router2.requested_urls) == 2

    bundle_2, _ = storage.load_bundle()
    ev_pub_2 = [e for e in bundle_2.knowledge.evidence if e.is_current][0]
    assert ev_pub_2.excerpt == ev_pub.excerpt


def test_f030_f031_internal_visibility_and_empty_to_active_lifecycle() -> None:
    """F-030 & F-031: Internal repos stay non-public; empty repos materialize & later activate."""
    u1 = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    r_empty = _repo("R_EMPTY", "synth-owner/new-empty", visibility="public")
    r_internal = _repo("R_INT", "synth-owner/internal-lib", visibility="internal")
    policy = DiscoveryPolicy(
        owner="synth-owner",
        include_public=True,
        private_allowlist=frozenset({"R_INT"}),
    )
    storage = InMemoryVaultStorage()

    int_commits_url = (
        f"https://api.github.com/repos/synth-owner/internal-lib/commits?sha={SHA_A}&per_page=20"
    )
    c1, _ = _collector(
        {
            u1: _ok([r_empty, r_internal]),
            "https://api.github.com/repos/synth-owner/new-empty/commits/main": HttpResponse(
                status_code=409, body=b'{"message":"Git Repository is empty."}'
            ),
            "https://api.github.com/repos/synth-owner/internal-lib/commits/main": _ok(
                {"sha": SHA_A}
            ),
            f"https://api.github.com/repos/synth-owner/internal-lib/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "internal")
            ),
            "https://api.github.com/repos/synth-owner/internal-lib/languages": _ok({}),
            int_commits_url: _ok([]),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage, collector=c1, now=T0, run_id="run_empty_int", allow_initialize=True
    )
    b1, _ = storage.load_bundle()
    by_node = {r.github_node_id: r for r in b1.knowledge.repositories}
    assert by_node["R_EMPTY"].last_commit_sha is None
    assert by_node["R_INT"].visibility == "internal"
    assert all(ev.stable_source_id != "R_EMPTY" for ev in b1.knowledge.evidence)

    # Neither internal nor empty repo can become public even if approved
    proj = ProjectRecord(
        id="proj_empty_int",
        title="Blocked",
        repo_ids=[by_node["R_EMPTY"].id, by_node["R_INT"].id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    appr = ApprovalRecord(
        id="appr_empty_int",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=proj.id,
        target_digest=record_content_digest(proj),
        decision="approved",
        approved_at=T0,
        approver="owner",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    snap_chk = b1.knowledge.model_copy(update={"projects": [proj], "approvals": [appr]})
    assert project_public_knowledge(snap_chk).projects == []

    # Empty repository later receives first commit -> keeps identical RepositoryRecord.id
    t1 = T0 + timedelta(days=11)
    c2, _ = _collector(
        {
            u1: _ok([r_empty, r_internal]),
            "https://api.github.com/repos/synth-owner/new-empty/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/new-empty/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "first commit")
            ),
            "https://api.github.com/repos/synth-owner/new-empty/languages": _ok({"Python": 5}),
            f"https://api.github.com/repos/synth-owner/new-empty/commits?sha={SHA_B}&per_page=20": (
                _ok([])
            ),
            "https://api.github.com/repos/synth-owner/internal-lib/commits/main": _ok(
                {"sha": SHA_A}
            ),
        },
        policy,
    )
    run_vault_collection_cycle(storage=storage, collector=c2, now=t1, run_id="run_empty_activated")
    b2, _ = storage.load_bundle()
    by_node_2 = {r.github_node_id: r for r in b2.knowledge.repositories}
    assert by_node_2["R_EMPTY"].id == by_node["R_EMPTY"].id
    assert by_node_2["R_EMPTY"].last_commit_sha == SHA_B


def test_f032_f033_historical_evidence_claim_invalidation_and_availability() -> None:
    """F-032 & F-033: Changed content supersedes old evidence; transient block keeps approval."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, max_retries=0)
    storage = InMemoryVaultStorage()

    c1, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "v1")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage, collector=c1, now=T0, run_id="run_v001", allow_initialize=True
    )
    b1, h1 = storage.load_bundle()
    ev1 = b1.knowledge.evidence[0]
    repo1 = b1.knowledge.repositories[0].model_copy(
        update={"privacy_tier": PrivacyClassification.PUBLIC_APPROVED}
    )
    proj = ProjectRecord(
        id="proj_one",
        title="One",
        repo_ids=[repo1.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    appr = ApprovalRecord(
        id="appr_one",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=proj.id,
        target_digest=record_content_digest(proj),
        decision="approved",
        approved_at=T0,
        approver="owner",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    claim_auto = VerifiedClaim(
        id="claim_auto",
        entity_id=proj.id,
        text="Built v1",
        evidence_ids=[ev1.id],
        verification_state=VerificationState.SOURCE_SUPPORTED,
        owner_confirmed=False,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.SYSTEM,
        created_at=T0,
        updated_at=T0,
    )
    claim_owner = VerifiedClaim(
        id="claim_owner",
        entity_id=proj.id,
        text="Owner achievement",
        evidence_ids=[ev1.id],
        verification_state=VerificationState.OWNER_CONFIRMED,
        owner_confirmed=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    snap_approved = b1.knowledge.model_copy(
        update={
            "repositories": [repo1],
            "projects": [proj],
            "approvals": [appr],
            "claims": [claim_auto, claim_owner],
        }
    )
    b_app = VaultStateBundle.build_validated(
        knowledge=snap_approved,
        sync_state=b1.sync_state,
        continuation=None,
        checkpoint=b1.checkpoint,
        execution_state=b1.execution_state,
        revision=b1.manifest.revision,
        updated_at=T0,
    )
    storage.commit_bundle(b_app, expected_revision=h1.revision_id)

    # F-033: Temporary 503 rate-limit sets availability_status='inaccessible'/'unconfirmed'
    # while preserving PUBLIC_APPROVED classification, yet blocks public projection
    t_503 = T0 + timedelta(days=11)
    c_503, _ = _collector({u1: HttpResponse(status_code=503, body=b"{}")}, policy)
    run_vault_collection_cycle(storage=storage, collector=c_503, now=t_503, run_id="run_503")
    b_503, _ = storage.load_bundle()
    assert b_503.knowledge.repositories[0].privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    assert b_503.knowledge.repositories[0].availability_status == "unconfirmed"
    assert project_public_knowledge(b_503.knowledge).projects == []

    # F-032: Changed content at SHA_B supersedes ev1, invalidates claim_auto, keeps claim_owner
    t_v2 = t_503 + timedelta(days=1)
    c_v2, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "v2-changed")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage,
        collector=c_v2,
        now=t_v2,
        run_id="run_v002",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    b_v2, _ = storage.load_bundle()
    assert b_v2.knowledge.repositories[0].availability_status == "observed"
    assert len(project_public_knowledge(b_v2.knowledge).projects) == 1
    ev_by_id = {e.id: e for e in b_v2.knowledge.evidence}
    assert ev_by_id[ev1.id].is_current is False
    assert ev_by_id[ev1.id].superseded_by is not None
    claims_by_id = {c.id: c for c in b_v2.knowledge.claims}
    assert claims_by_id["claim_auto"].verification_state == VerificationState.UNKNOWN
    assert claims_by_id["claim_owner"].verification_state == VerificationState.OWNER_CONFIRMED


def test_group_d_e_f_interrupted_reconciliation_and_manual_preview_invariants() -> None:
    """Groups D, E, F & Sec 12: Budget pause, manual preview never advances full checkpoint."""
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
    sum1 = run_vault_collection_cycle(storage=storage, collector=c1, now=T0, run_id="run_cycle_001")
    assert sum1.status == "partial"
    assert sum1.pending_continuation is True
    assert sum1.last_successful_full_reconciliation is None
    assert sum1.last_successful_publication == pub_ts
    assert "ghp_synthetic_secret_canary" not in sum1.model_dump_json()

    # FIX-005.C: Pending continuation within 240h is NOT ignored on scheduled execution
    # Construct a fresh collector & client simulating an independent runner
    c_resume_sched, _ = _collector(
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
    # Policy mismatch rejected before resume
    c_bad_policy, _ = _collector({}, DiscoveryPolicy(owner="other-owner", include_public=True))
    with pytest.raises(InputValidationError):
        run_vault_collection_cycle(
            storage=storage,
            collector=c_bad_policy,
            now=T0 + timedelta(hours=1),
            run_id="run_cycle_bad",
            trigger=TriggerType.WORKFLOW_DISPATCH,
        )

    # MANUAL_PREVIEW completes collection (status='completed') without advancing full checkpoint
    t2 = T0 + timedelta(hours=2)
    sum_prev = run_vault_collection_cycle(
        storage=storage,
        collector=c_resume_sched,
        now=t2,
        run_id="run_preview_002",
        trigger=TriggerType.MANUAL_PREVIEW,
    )
    assert sum_prev.status == "completed"
    assert sum_prev.last_successful_full_reconciliation is None
    assert sum_prev.last_successful_publication == pub_ts


def test_fix005_idle_schedule_and_pending_continuation_within_240h() -> None:
    """FIX-005.B & C: Clean schedule within 240h is idle; pending continuation still runs."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    r2 = _repo("R_2", "synth-owner/two")
    storage = InMemoryVaultStorage()

    # Complete initial full reconciliation at T0
    c_init, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    sum_init = run_vault_collection_cycle(
        storage=storage,
        collector=c_init,
        now=T0,
        run_id="run_init_001",
        allow_initialize=True,
    )
    assert sum_init.last_successful_full_reconciliation == T0

    # Schedule 10h later with NO pending continuation -> genuinely idle
    c_unused, _ = _collector({}, DiscoveryPolicy(owner="synth-owner", include_public=True))
    sum_idle = run_vault_collection_cycle(
        storage=storage,
        collector=c_unused,
        now=T0 + timedelta(hours=10),
        run_id="run_idle_002",
        trigger=TriggerType.SCHEDULE,
    )
    assert sum_idle.executed is False
    assert sum_idle.status == "idle"

    # Simulate interrupted WORKFLOW_DISPATCH leaving continuation while last_full is within 240h
    c_part, _ = _collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": HttpResponse(
                status_code=503, body=b"{}"
            ),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True, max_retries=0),
    )
    sum_part = run_vault_collection_cycle(
        storage=storage,
        collector=c_part,
        now=T0 + timedelta(hours=11),
        run_id="run_part_003",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    assert sum_part.pending_continuation is True

    # Next SCHEDULE at +12h resumes pending continuation instead of sleeping 240h
    c_res, _ = _collector(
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
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    sum_res = run_vault_collection_cycle(
        storage=storage,
        collector=c_res,
        now=T0 + timedelta(hours=12),
        run_id="run_resume_004",
        trigger=TriggerType.SCHEDULE,
    )
    assert sum_res.executed is True
    assert sum_res.status == "completed"
    assert sum_res.pending_continuation is False


def test_f028_sqlite_projects_privacy_tiers_and_linked_repo_visibility() -> None:
    """F-028: Exact project privacy classifications (PUBLIC_APPROVED & CONFIDENTIAL) & repo vis."""
    snap = build_synthetic_demo_snapshot()
    idx = EphemeralSQLiteIndex()
    try:
        idx.rebuild_from_snapshot(snap)
        rows = {r["project_id"]: r for r in idx.list_projects_with_repositories()}
        assert set(rows) == {"proj_telemetry", "proj_internal_grades"}
        assert rows["proj_telemetry"]["privacy_tier"] == (
            PrivacyClassification.PUBLIC_APPROVED.value
        )
        assert rows["proj_telemetry"]["visibility"] == "public"
        assert rows["proj_internal_grades"]["privacy_tier"] == (
            PrivacyClassification.CONFIDENTIAL.value
        )
        assert rows["proj_internal_grades"]["visibility"] == "private"
    finally:
        idx.close()


def test_f028_f032_sqlite_verified_skills_claims_and_historical_exclusion() -> None:
    """F-028 & F-032: Verified skills/claims exclude unverified, disputed, revoked & historical."""
    snap = build_synthetic_demo_snapshot()
    idx = EphemeralSQLiteIndex()
    try:
        idx.rebuild_from_snapshot(snap)
        assert len(idx.list_verified_skills()) == len(snap.skills)
        assert len(idx.list_evidence_backed_claims()) == len(snap.claims)

        for bad_state in (
            VerificationState.EXTRACTED,
            VerificationState.DISPUTED,
            VerificationState.REVOKED,
        ):
            bad_ev = snap.evidence[0].model_copy(update={"verification_state": bad_state})
            idx.rebuild_from_snapshot(
                snap.model_copy(update={"evidence": [bad_ev, *snap.evidence[1:]]})
            )
            assert idx.list_verified_skills() == []

        hist_ev = snap.evidence[0].model_copy(update={"is_current": False})
        idx.rebuild_from_snapshot(
            snap.model_copy(update={"evidence": [hist_ev, *snap.evidence[1:]]})
        )
        assert idx.list_verified_skills() == []
        assert len(idx.list_historical_evidence(stable_source_id=hist_ev.stable_source_id)) == 1
    finally:
        idx.close()


def test_f028_sqlite_certs_educations_approvals_search_and_rebuild_safety() -> None:
    """F-028: Certifications expiry, educations, approvals, FTS5/LIKE, and invalid rebuild."""
    snap = build_synthetic_demo_snapshot()
    idx = EphemeralSQLiteIndex()
    try:
        idx.rebuild_from_snapshot(snap)
        idx.rebuild_from_snapshot(snap)

        assert len(idx.list_certifications()) == len(snap.certifications)
        assert idx.list_certifications(expiring_before="2020-01-01") == []
        assert len(idx.list_educations()) == len(snap.educations)
        assert len(idx.list_pinned_and_excluded_projects()) == len(
            [p for p in snap.projects if p.pinned or p.excluded]
        )
        assert len(idx.list_approvals(destination="public_portfolio")) == len(snap.approvals)
        assert idx.list_approvals(destination="public_cv") == []
        assert len(idx.search_projects("Telemetry")) == 1
        assert idx.search_projects("") == []

        idx._fts_enabled = False
        assert len(idx.search_projects("Telemetry")) == 1

        bad_snap = snap.model_copy(update={"projects": ["invalid-project"]})
        with pytest.raises(KnowledgeValidationError):
            idx.rebuild_from_snapshot(bad_snap)
        assert len(idx.list_projects_with_repositories()) == 2
    finally:
        idx.close()


def test_fix007_visible_incomplete_and_persistent_missing_block_publication() -> None:
    """FIX-007: Visible-but-incomplete & persistently missing repos stay blocked after reload."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo("R_1", "synth-owner/one")
    r2 = _repo("R_2", "synth-owner/two")
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, max_retries=0)
    storage = InMemoryVaultStorage()

    # Initial complete collection of R_1 and R_2, then approve R_1
    c1, _ = _collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage, collector=c1, now=T0, run_id="run_fix007_1", allow_initialize=True
    )
    b1, h1 = storage.load_bundle()
    repos_upd = [
        r.model_copy(update={"privacy_tier": PrivacyClassification.PUBLIC_APPROVED})
        if r.github_node_id == "R_1"
        else r
        for r in b1.knowledge.repositories
    ]
    r1_rec = next(r for r in repos_upd if r.github_node_id == "R_1")
    proj = ProjectRecord(
        id="proj_r001",
        title="One",
        repo_ids=[r1_rec.id],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    appr = ApprovalRecord(
        id="appr_r001",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=proj.id,
        target_digest=record_content_digest(proj),
        decision="approved",
        approved_at=T0,
        approver="owner",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=T0,
        updated_at=T0,
    )
    storage.commit_bundle(
        VaultStateBundle.build_validated(
            knowledge=b1.knowledge.model_copy(
                update={"repositories": repos_upd, "projects": [proj], "approvals": [appr]}
            ),
            sync_state=b1.sync_state,
            continuation=None,
            checkpoint=b1.checkpoint,
            execution_state=b1.execution_state,
            revision=b1.manifest.revision,
            updated_at=T0,
        ),
        expected_revision=h1.revision_id,
    )

    # R_1 is visible in discovery (obs_by_node) at SHA_B, but README fails 503 & R_2 is missing
    c2, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_B}": HttpResponse(
                status_code=503, body=b"{}"
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage,
        collector=c2,
        now=T0 + timedelta(days=11),
        run_id="run_fix007_2",
    )
    b2, _ = storage.load_bundle()
    by_node2 = {r.github_node_id: r for r in b2.knowledge.repositories}
    assert by_node2["R_1"].privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    assert by_node2["R_1"].availability_status == "unconfirmed"
    assert project_public_knowledge(b2.knowledge).projects == []

    # Authoritative restoration of R_1 while R_2 remains missing -> R_1 observed, R_2 missing
    c3, _ = _collector(
        {
            "https://api.github.com/repos/synth-owner/one": _ok(r1),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "one-v2")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage,
        collector=c3,
        now=T0 + timedelta(days=12),
        run_id="run_fix007_3",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    b3, _ = storage.load_bundle()
    by_node3 = {r.github_node_id: r for r in b3.knowledge.repositories}
    assert by_node3["R_1"].availability_status == "observed"
    assert by_node3["R_2"].availability_status == "missing"
    assert len(project_public_knowledge(b3.knowledge).projects) == 1

    # Scenario H & I: Subsequent scan with R_2 still absent (no new MISSING reason) keeps missing
    c4, _ = _collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_B}),
        },
        policy,
    )
    run_vault_collection_cycle(
        storage=storage,
        collector=c4,
        now=T0 + timedelta(days=13),
        run_id="run_fix007_4",
        trigger=TriggerType.WORKFLOW_DISPATCH,
    )
    b4, _ = storage.load_bundle()
    by_node4 = {r.github_node_id: r for r in b4.knowledge.repositories}
    assert by_node4["R_1"].availability_status == "observed"
    assert by_node4["R_2"].availability_status == "missing"
    pub4 = project_public_knowledge(b4.knowledge)
    assert [p.id for p in pub4.projects] == ["proj_r001"]


def test_f034_materializer_branch_coverage_and_lifecycle_edges() -> None:
    """F-034: Cover excerpt whitespace/truncation, mutable refresh, archive/403, and errors."""
    from careeros.change_detection import RepositoryObservation, RepositoryVisibility
    from careeros.collectors.models import (
        CollectedRepositoryEvidence,
        ContributionEvidence,
        GitHubCollectionResult,
        MutableAnalysisRefresh,
        RepositoryMetadataSnapshot,
    )
    from careeros.knowledge.entities import RepositoryRecord
    from careeros.knowledge.snapshot import KnowledgeSnapshot
    from careeros.vault.materializer import (
        _sanitise_excerpt,
        materialize_collection_into_knowledge,
    )

    assert _sanitise_excerpt(b"   \n\t  ") is None
    long_excerpt = _sanitise_excerpt(b"a " * 300)
    assert long_excerpt is not None
    assert len(long_excerpt) == 500
    assert long_excerpt.endswith("...")

    # Identical content at new commit + mutable refresh + public->private + archived + 403
    snap = build_synthetic_demo_snapshot()
    r_pub = snap.repositories[0]
    r_priv = snap.repositories[1]
    ev_pub = snap.evidence[0]

    r_arch = RepositoryRecord(
        id="repo_arch_001",
        github_node_id="R_ARCH",
        name="arch",
        visibility="public",
        default_branch="main",
        last_commit_sha=SHA_A,
        archived=True,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=T0,
        updated_at=T0,
    )
    snap2 = snap.model_copy(update={"repositories": [r_pub, r_priv, r_arch]})

    obs_priv = RepositoryObservation(
        node_id=r_pub.github_node_id,
        full_name="example-synth/telemetry-pipeline",
        default_branch="main",
        head_sha=SHA_B,
        pushed_at=T0,
        visibility=RepositoryVisibility.PRIVATE,
    )
    ev_same_digest = CollectedRepositoryEvidence(
        node_id=r_priv.github_node_id,
        full_name="example-synth/internal-grade-tracker",
        owner="example-synth",
        commit_sha=SHA_B,
        fetched_files={},
        content_digest=ev_pub.source_digest,
        metadata_digest=ev_pub.source_digest,
        contribution_evidence=ContributionEvidence(scope="sampled_commits"),
    )
    res_combo = GitHubCollectionResult(
        observations=(obs_priv,),
        metadata_results={
            r_pub.github_node_id: RepositoryMetadataSnapshot(
                node_id=r_pub.github_node_id,
                full_name="example-synth/telemetry-pipeline",
                owner="example-synth",
                metadata_digest=ev_pub.source_digest,
                is_empty=False,
            )
        },
        fetched_evidence={r_priv.github_node_id: ev_same_digest},
        mutable_refreshes={
            r_priv.github_node_id: MutableAnalysisRefresh(
                node_id=r_priv.github_node_id,
                commit_sha=SHA_B,
                languages={"Python": 99},
                contribution_evidence=ContributionEvidence(
                    scope="sampled_commits",
                    sampled_commits=1,
                    owner_matched_commits=1,
                ),
                analysis_policy_digest=ev_pub.source_digest,
            )
        },
        complete_inventory=False,
        requests_used=1,
        total_bytes_fetched=0,
        inaccessible_node_ids=frozenset({r_pub.github_node_id}),
        prior_node_ids=frozenset({r_arch.github_node_id}),
    )
    mat = materialize_collection_into_knowledge(snap2, res_combo, now=T0)
    by_n = {r.github_node_id: r for r in mat.repositories}
    assert by_n[r_pub.github_node_id].privacy_tier == PrivacyClassification.PRIVATE
    assert by_n[r_pub.github_node_id].availability_status == "inaccessible"
    assert by_n[r_arch.github_node_id].availability_status == "archived"
    assert by_n[r_priv.github_node_id].languages == {"Python": 99}

    # FIX-001..FIX-003: Malformed snapshots fail at entry validation without leaking canaries
    import warnings

    orig_digest = snap.compute_digest()
    empty_res = GitHubCollectionResult(
        complete_inventory=True,
        requests_used=0,
        total_bytes_fetched=0,
    )
    for field_name, canary in (
        ("claims", "SYNTHETIC_PRIVATE_CANARY_001"),
        ("repositories", "SYNTHETIC_PRIVATE_CANARY_002"),
        ("evidence", "SYNTHETIC_PRIVATE_CANARY_003"),
    ):
        bad_snap = snap.model_copy(update={field_name: [canary]})
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with pytest.raises(KnowledgeValidationError) as exc_info:
                materialize_collection_into_knowledge(bad_snap, empty_res, now=T0)
        assert caught == []
        assert canary not in str(exc_info.value)
        assert canary not in exc_info.value.message

    assert snap.compute_digest() == orig_digest

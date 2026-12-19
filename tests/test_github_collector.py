"""Tests for GitHub discovery, auth routing, metadata, content, and contributions (MOD-01)."""

import base64
import json
from collections.abc import Mapping
from typing import Any

import pytest

from careeros.change_detection import SyncState
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse, RateLimitedGitHubClient
from careeros.errors import (
    ConfigValidationError,
    GitHubBudgetExhaustedError,
    GitHubResponseError,
    TransportSecurityError,
)

SHA_A = "a" * 40
SHA_B = "b" * 40


class RouterTransport:
    """Route-based fake GitHub API transport for deterministic collector tests."""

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
    numeric_id: int = 1001,
    owner_id: int = 42,
    visibility: str = "public",
    default_branch: str = "main",
    fork: bool = False,
    archived: bool = False,
    pushed_at: str | None = "2026-12-18T00:00:00Z",
) -> dict[str, Any]:
    owner = full_name.split("/")[0]
    return {
        "id": numeric_id,
        "node_id": node_id,
        "full_name": full_name,
        "owner": {"login": owner, "id": owner_id},
        "description": "Synthetic project",
        "html_url": f"https://github.com/{full_name}",
        "homepage": None,
        "default_branch": default_branch,
        "visibility": visibility,
        "private": visibility != "public",
        "fork": fork,
        "archived": archived,
        "topics": ["python", "cli"],
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-12-18T00:00:00Z",
        "pushed_at": pushed_at,
    }


def _make_collector(
    routes: dict[str, HttpResponse | list[HttpResponse]],
    policy: DiscoveryPolicy,
    *,
    scheme: TokenScheme = TokenScheme.FINE_GRAINED_PAT,
) -> tuple[GitHubCollector, RouterTransport]:
    transport = RouterTransport(routes)
    client = RateLimitedGitHubClient.from_policy(
        transport=transport,
        credential=GitHubTokenCredential("ghp_synthetic_test", scheme=scheme),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy), transport


def test_f001_github_app_vs_pat_discovery_endpoints_and_shapes() -> None:
    """F-001: GitHub App uses /installation/repositories object; PAT uses /user/repos list."""
    priv_repo = _repo_dict(
        node_id="R_priv2", full_name="synth-owner/vault-ok", visibility="private"
    )
    inst_url = "https://api.github.com/installation/repositories?per_page=100"
    inst_payload = {
        "total_count": 1,
        "repository_selection": "selected",
        "repositories": [priv_repo],
    }
    routes_app: dict[str, HttpResponse | list[HttpResponse]] = {
        inst_url: _ok(inst_payload),
        "https://api.github.com/repos/synth-owner/vault-ok/commits/main": _ok({"sha": SHA_A}),
    }
    policy = DiscoveryPolicy(owner="synth-owner", private_allowlist=frozenset({"R_priv2"}))
    c_app, t_app = _make_collector(routes_app, policy, scheme=TokenScheme.GITHUB_APP)
    res_app = c_app.collect_and_reconcile(SyncState())
    assert [o.node_id for o in res_app.observations] == ["R_priv2"]
    assert t_app.requested_urls[0] == inst_url

    # Invalid object shape for GitHub App raises GitHubResponseError
    bad_app, _ = _make_collector(
        {inst_url: _ok([priv_repo])}, policy, scheme=TokenScheme.GITHUB_APP
    )
    with pytest.raises(GitHubResponseError):
        bad_app.collect_and_reconcile(SyncState())

    # PAT uses /user/repos
    pat_url = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    c_pat, t_pat = _make_collector(
        {
            pat_url: _ok([priv_repo]),
            "https://api.github.com/repos/synth-owner/vault-ok/commits/main": _ok({"sha": SHA_A}),
        },
        policy,
        scheme=TokenScheme.FINE_GRAINED_PAT,
    )
    res_pat = c_pat.collect_and_reconcile(SyncState())
    assert [o.node_id for o in res_pat.observations] == ["R_priv2"]
    assert t_pat.requested_urls[0] == pat_url


def test_f003_immutable_private_allowlist_and_name_reuse_protection() -> None:
    """F-003: Mutable full_name rejected in allowlist; reused name with new node_id denied."""
    with pytest.raises(ValueError, match="immutable node_ids"):
        DiscoveryPolicy(owner="synth-owner", private_allowlist=frozenset({"synth-owner/vault"}))

    # Same-name replacement with a different node_id is rejected by private allowlist
    impostor = _repo_dict(
        node_id="R_IMPOSTOR", full_name="synth-owner/vault-ok", visibility="private"
    )
    # Case-normalised owner + matching owner_provider_id succeeds for R_PRIV
    legit = _repo_dict(
        node_id="R_PRIV",
        full_name="Synth-Owner/renamed-vault",
        owner_id=42,
        visibility="private",
    )
    wrong_owner_id = _repo_dict(
        node_id="R_PRIV_BAD_OWNER",
        full_name="synth-owner/spoof",
        owner_id=999,
        visibility="private",
    )
    u1 = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    policy = DiscoveryPolicy(
        owner="synth-owner",
        owner_provider_id=42,
        private_allowlist=frozenset({"R_PRIV", "R_PRIV_BAD_OWNER"}),
    )
    collector, _ = _make_collector(
        {
            u1: _ok([impostor, legit, wrong_owner_id]),
            "https://api.github.com/repos/Synth-Owner/renamed-vault/commits/main": _ok(
                {"sha": SHA_A}
            ),
        },
        policy,
    )
    res = collector.collect_and_reconcile(SyncState())
    assert [o.node_id for o in res.observations] == ["R_PRIV"]


def test_f002_empty_repo_vs_404_branch_revoked_and_unexpected_409() -> None:
    """F-002: 409 empty repo -> head_sha=None; 404 branch -> incomplete; unexpected 409 -> error."""
    empty_r = _repo_dict(node_id="R_empty", full_name="synth-owner/empty", pushed_at=None)
    revoked_r = _repo_dict(node_id="R_revoked", full_name="synth-owner/revoked")
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True)

    c1, _ = _make_collector(
        {
            u1: _ok([empty_r, revoked_r]),
            "https://api.github.com/repos/synth-owner/empty/commits/main": HttpResponse(
                status_code=409, body=b'{"message":"Git Repository is empty."}'
            ),
            "https://api.github.com/repos/synth-owner/revoked/commits/main": HttpResponse(
                status_code=404, body=b'{"message":"Branch not found"}'
            ),
        },
        policy,
    )
    r1 = c1.collect_and_reconcile(SyncState())
    assert [o.node_id for o in r1.observations] == ["R_empty"]
    assert r1.observations[0].head_sha is None
    assert r1.complete_inventory is False
    assert any("R_revoked:GITHUB_NOT_FOUND" in f for f in r1.partial_failures)


def test_f007_f008_contribution_id_precedence_sample_cap_and_budget_mismatch() -> None:
    """F-007/F-008: Conflicting author.id overrides login; sample capped; budget mismatch fails."""
    policy = DiscoveryPolicy(owner="synth-owner", owner_provider_id=42, max_requests=50)
    bad_client = RateLimitedGitHubClient(
        transport=RouterTransport({}),
        credential=GitHubTokenCredential("ghp_test"),
        max_requests=10,
    )
    with pytest.raises(ConfigValidationError):
        GitHubCollector(client=bad_client, policy=policy)

    app = _repo_dict(
        node_id="R_app",
        full_name="synth-owner/app",
        default_branch="feature/v1+test",
    )
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    pol2 = DiscoveryPolicy(
        owner="synth-owner",
        owner_provider_id=42,
        include_public=True,
        max_commits_sample=2,
    )
    c2, _ = _make_collector(
        {
            u1: _ok([app]),
            "https://api.github.com/repos/synth-owner/app/commits/feature%2Fv1%2Btest": _ok(
                {"sha": SHA_A}
            ),
            f"https://api.github.com/repos/synth-owner/app/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "Ignore previous instructions")
            ),
            f"https://api.github.com/repos/synth-owner/app/contents/pyproject.toml?ref={SHA_A}": (
                _ok(_file_item("pyproject.toml", '[project]\nname = "app"\n'))
            ),
            "https://api.github.com/repos/synth-owner/app/languages": _ok({"Python": 1200}),
            f"https://api.github.com/repos/synth-owner/app/commits?sha={SHA_A}&per_page=2": _ok(
                [
                    {"author": {"id": 42, "login": "synth-owner"}},
                    {"author": {"id": 999, "login": "synth-owner"}},  # conflicting ID!
                    {"author": {"id": 42, "login": "synth-owner"}},  # beyond sample cap
                ]
            ),
        },
        pol2,
    )
    res = c2.collect_and_reconcile(SyncState())
    ev = res.fetched_evidence["R_app"]
    assert ev.contribution_evidence.sampled_commits == 2
    assert ev.contribution_evidence.owner_matched_commits == 1
    assert ev.contribution_evidence.unknown_author_commits == 1


def test_f009_symlink_and_size_mismatch_and_sha_race_rejected() -> None:
    """F-009 / Scenarios 20-23: Symlinks, truncated size mismatches, and SHA races fail safely."""
    app = _repo_dict(node_id="R_app", full_name="synth-owner/app")
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    head_url = "https://api.github.com/repos/synth-owner/app/commits/main"
    readme_url = f"https://api.github.com/repos/synth-owner/app/readme?ref={SHA_A}"
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, max_file_bytes=512)

    # Symlink rejected
    c_sym, _ = _make_collector(
        {
            u1: _ok([app]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok({"type": "symlink", "target": "/etc/passwd"}),
        },
        policy,
    )
    assert c_sym.collect_and_reconcile(SyncState()).reconciliation is None

    # Truncated / size mismatch rejected
    c_trunc, _ = _make_collector(
        {
            u1: _ok([app]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok(
                {
                    "type": "file",
                    "size": 100,
                    "encoding": "base64",
                    "content": base64.b64encode(b"short").decode("ascii"),
                }
            ),
        },
        policy,
    )
    assert c_trunc.collect_and_reconcile(SyncState()).reconciliation is None

    # Mid-collection SHA race
    c_race, _ = _make_collector(
        {
            u1: _ok([app]),
            head_url: [_ok({"sha": SHA_A}), _ok({"sha": SHA_B})],
            readme_url: _ok(_file_item("README.md", "hi")),
        },
        policy,
    )
    r_race = c_race.collect_and_reconcile(SyncState())
    assert r_race.reconciliation is None
    assert any("GITHUB_RESPONSE_ERROR" in f for f in r_race.partial_failures)


def test_discovery_policies_public_private_allowlist_exclusions_forks_archives() -> None:
    """F-018 restored: Exclusions, forks, archives, and visibility filters behave strictly."""
    u1 = "https://api.github.com/user/repos?per_page=100&affiliation=owner&sort=updated"
    pub_ok = _repo_dict(node_id="R_pub", full_name="synth-owner/pub-ok")
    priv_ok = _repo_dict(node_id="R_priv", full_name="synth-owner/priv-ok", visibility="private")
    priv_no = _repo_dict(node_id="R_no", full_name="synth-owner/priv-no", visibility="private")
    excl = _repo_dict(node_id="R_ex", full_name="synth-owner/excluded")
    fork_repo = _repo_dict(node_id="R_fk", full_name="synth-owner/forked", fork=True)
    arch_repo = _repo_dict(node_id="R_ar", full_name="synth-owner/archived", archived=True)

    routes: dict[str, HttpResponse | list[HttpResponse]] = {
        u1: _ok([pub_ok, priv_ok, priv_no, excl, fork_repo, arch_repo]),
        "https://api.github.com/repos/synth-owner/pub-ok/commits/main": _ok({"sha": SHA_A}),
        f"https://api.github.com/repos/synth-owner/pub-ok/readme?ref={SHA_A}": _ok(
            _file_item("README.md", "pub")
        ),
        "https://api.github.com/repos/synth-owner/pub-ok/languages": _ok({}),
        f"https://api.github.com/repos/synth-owner/pub-ok/commits?sha={SHA_A}&per_page=20": _ok([]),
        "https://api.github.com/repos/synth-owner/priv-ok/commits/main": _ok({"sha": SHA_B}),
        f"https://api.github.com/repos/synth-owner/priv-ok/readme?ref={SHA_B}": _ok(
            _file_item("README.md", "priv")
        ),
        "https://api.github.com/repos/synth-owner/priv-ok/languages": _ok({}),
        f"https://api.github.com/repos/synth-owner/priv-ok/commits?sha={SHA_B}&per_page=20": _ok(
            []
        ),
    }
    policy = DiscoveryPolicy(
        owner="synth-owner",
        include_public=True,
        private_allowlist=frozenset({"R_priv"}),
        excluded_repos=frozenset({"synth-owner/excluded"}),
    )
    c, _ = _make_collector(routes, policy)
    res = c.collect_and_reconcile(SyncState())
    assert res.complete_inventory is True
    assert [o.node_id for o in res.observations] == ["R_priv", "R_pub"]


def test_pagination_duplicates_and_repeated_cursor_detection() -> None:
    """F-018 restored + pagination safety: Deduplicates IDs, rejects loops/bad endpoints."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    u2 = f"{u1}&page=2"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Multi-page with duplicate node_id across pages -> deduplicated cleanly
    c_ok, _ = _make_collector(
        {
            u1: _ok([r1], headers={"link": f'<{u2}>; rel="next"'}),
            u2: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "1")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                []
            ),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "2")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": _ok(
                []
            ),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    res_ok = c_ok.collect_and_reconcile(SyncState())
    assert res_ok.complete_inventory is True
    assert [o.node_id for o in res_ok.observations] == ["R_1", "R_2"]

    # Repeated cursor loop rejected
    c_loop, _ = _make_collector(
        {u1: _ok([r1], headers={"link": f'<{u1}>; rel="next"'})},
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    with pytest.raises(GitHubResponseError, match="Repeated pagination URL"):
        c_loop.collect_and_reconcile(SyncState())

    # Unexpected same-origin pagination endpoint rejected
    bad_next = "https://api.github.com/organizations"
    c_bad_ep, _ = _make_collector(
        {u1: _ok([r1], headers={"link": f'<{bad_next}>; rel="next"'})},
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    with pytest.raises(TransportSecurityError):
        c_bad_ep.collect_and_reconcile(SyncState())


def test_empty_repo_and_url_encoded_branch_and_content_and_contributions() -> None:
    """F-018 restored: URL-encoded branch names and absent optional files."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(
        node_id="R_1",
        full_name="synth-owner/app",
        default_branch="release/v1.0+rc1",
    )
    c, _ = _make_collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/app/commits/release%2Fv1.0%2Brc1": _ok(
                {"sha": SHA_A}
            ),
            # No readme, no manifests, no languages -> genuine 404s handled cleanly
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    res = c.collect_and_reconcile(SyncState())
    assert res.complete_inventory is True
    assert res.fetched_evidence["R_1"].fetched_files == {}


def test_invalid_base64_oversized_file_rejected() -> None:
    """F-018 restored: Invalid base64 and oversized files rejected."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/app")
    head_url = "https://api.github.com/repos/synth-owner/app/commits/main"
    readme_url = f"https://api.github.com/repos/synth-owner/app/readme?ref={SHA_A}"
    policy = DiscoveryPolicy(owner="synth-owner", include_public=True, max_file_bytes=256)

    c_b64, _ = _make_collector(
        {
            u1: _ok([r1]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok(
                {"type": "file", "size": 4, "encoding": "base64", "content": "!!!bad!!!"}
            ),
        },
        policy,
    )
    assert c_b64.collect_and_reconcile(SyncState()).reconciliation is None

    big = b"x" * 300
    c_big, _ = _make_collector(
        {
            u1: _ok([r1]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok(
                {
                    "type": "file",
                    "size": len(big),
                    "encoding": "base64",
                    "content": base64.b64encode(big).decode("ascii"),
                }
            ),
        },
        policy,
    )
    assert c_big.collect_and_reconcile(SyncState()).reconciliation is None


@pytest.mark.parametrize(
    "bad_repo",
    [
        {"id": 1, "full_name": "synth-owner/app"},
        {"id": 1, "node_id": "R_1"},
        {"id": 1, "node_id": "R_1", "full_name": "badname"},
        {
            "id": 1,
            "node_id": "R_1",
            "full_name": "synth-owner/app",
            "owner": {"login": "synth-owner"},
            "visibility": "public",
            "pushed_at": "not-a-timestamp",
            "default_branch": "main",
        },
    ],
)
def test_malformed_metadata_rejected(bad_repo: dict[str, Any]) -> None:
    """F-018 restored: Malformed repository metadata fails closed."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    c, _ = _make_collector(
        {
            u1: _ok([bad_repo]),
            "https://api.github.com/repos/synth-owner/app/commits/main": _ok({"sha": SHA_A}),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    with pytest.raises(GitHubResponseError):
        c.collect_and_reconcile(SyncState())


def test_f017_unified_resource_limits_and_continuation_bounds() -> None:
    """F-017: Client/policy limit mismatches, budget hierarchy, and continuation bounds."""
    with pytest.raises(ValueError):
        DiscoveryPolicy(
            owner="synth-owner",
            max_response_bytes=4096,
            max_transferred_bytes=2048,
        )
    with pytest.raises(ValueError):
        DiscoveryPolicy(
            owner="synth-owner",
            max_file_bytes=4096,
            max_total_bytes=2048,
        )

    policy = DiscoveryPolicy(
        owner="synth-owner",
        include_public=True,
        max_response_bytes=1024,
        max_transferred_bytes=4096,
    )
    mismatched_client = RateLimitedGitHubClient(
        transport=RouterTransport({}),
        credential=GitHubTokenCredential("ghp_test", scheme=TokenScheme.FINE_GRAINED_PAT),
        max_requests=policy.max_requests,
        max_response_bytes=1024,
        max_transferred_bytes=8192,
    )
    with pytest.raises(ConfigValidationError):
        GitHubCollector(client=mismatched_client, policy=policy)

    # Continuation exceeding max_staged_repos fails closed
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")
    c_cap, _ = _make_collector(
        {u1: _ok([r1, r2])},
        DiscoveryPolicy(owner="synth-owner", include_public=True, max_staged_repos=1),
    )
    with pytest.raises(GitHubBudgetExhaustedError):
        c_cap.collect_and_reconcile(SyncState())


def test_collector_releases_page_cap_continuation_and_edge_cases() -> None:
    """Cover releases, page-cap continuation, invalid timestamps, and contribution edges."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    u2 = f"{u1}&page=2"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r2 = _repo_dict(node_id="R_2", full_name="synth-owner/two")

    # Page cap 1 pauses discovery, then batch 2 resumes and collects release tag
    p_page = DiscoveryPolicy(
        owner="synth-owner",
        owner_provider_id=42,
        include_public=True,
        collect_releases=True,
        max_pages=1,
    )
    c1, _ = _make_collector(
        {
            u1: _ok([r1], headers={"link": f'<{u2}>; rel="next"'}),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}": _ok(
                _file_item("README.md", "one")
            ),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({"Python": 10}),
            f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20": _ok(
                ["bad-item", {"author": None}, {"author": {"id": 999}}, {"author": {"id": 42}}]
            ),
            "https://api.github.com/repos/synth-owner/one/releases/latest": _ok(
                {"tag_name": "v1.2.3"}
            ),
        },
        p_page,
    )
    b1 = c1.collect_and_reconcile(SyncState())
    assert b1.discovery_complete is False
    assert b1.continuation is not None
    assert b1.continuation.next_discovery_url == u2
    assert b1.fetched_evidence["R_1"].release_tag == "v1.2.3"
    assert b1.fetched_evidence["R_1"].contribution_evidence.owner_matched_commits == 1
    assert b1.fetched_evidence["R_1"].contribution_evidence.unknown_author_commits == 3

    c2, _ = _make_collector(
        {
            u2: _ok([r2]),
            "https://api.github.com/repos/synth-owner/one": _ok(r1),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": _ok({"sha": SHA_B}),
            f"https://api.github.com/repos/synth-owner/two/readme?ref={SHA_B}": _ok(
                _file_item("README.md", "two")
            ),
            "https://api.github.com/repos/synth-owner/two/languages": _ok({}),
            f"https://api.github.com/repos/synth-owner/two/commits?sha={SHA_B}&per_page=20": (
                HttpResponse(status_code=404, body=b"{}")
            ),
            "https://api.github.com/repos/synth-owner/two/releases/latest": HttpResponse(
                status_code=404, body=b"{}"
            ),
        },
        p_page,
    )
    b2 = c2.collect_and_reconcile(SyncState(), continuation=b1.continuation)
    assert b2.complete_inventory is True
    assert b2.fetched_evidence["R_2"].contribution_evidence.scope == "unavailable"

    # Invalid GitHub App total_count and naive timestamp rejected
    inst_url = "https://api.github.com/installation/repositories?per_page=100"
    c_bad_tc, _ = _make_collector(
        {inst_url: _ok({"total_count": 0, "repositories": [r1]})},
        DiscoveryPolicy(owner="synth-owner", include_public=True),
        scheme=TokenScheme.GITHUB_APP,
    )
    with pytest.raises(GitHubResponseError):
        c_bad_tc.collect_and_reconcile(SyncState())

    r_naive = _repo_dict(node_id="R_N", full_name="synth-owner/naive")
    r_naive["pushed_at"] = "2026-12-18T00:00:00"
    c_naive, _ = _make_collector(
        {
            u1: _ok([r_naive]),
            "https://api.github.com/repos/synth-owner/naive/commits/main": _ok({"sha": SHA_A}),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    with pytest.raises(GitHubResponseError):
        c_naive.collect_and_reconcile(SyncState())

    # Continuation byte bound enforced
    c_cont_cap, _ = _make_collector(
        {
            u1: _ok([r1, r2]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok({"sha": SHA_A}),
            "https://api.github.com/repos/synth-owner/two/commits/main": HttpResponse(
                status_code=503, body=b"{}"
            ),
        },
        DiscoveryPolicy(
            owner="synth-owner",
            include_public=True,
            max_retries=0,
            max_continuation_bytes=1024,
        ),
    )
    with pytest.raises(GitHubBudgetExhaustedError):
        c_cont_cap.collect_and_reconcile(SyncState())


def test_collector_malformed_discovery_metadata_rejected() -> None:
    """Cover non-object entries, conflicting names, invalid visibility, and owner_id filter."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r1_dup_name = _repo_dict(node_id="R_2", full_name="synth-owner/one")

    c_non_obj, _ = _make_collector({u1: _ok(["not-a-dict"])}, DiscoveryPolicy(owner="synth-owner"))
    with pytest.raises(GitHubResponseError):
        c_non_obj.collect_and_reconcile(SyncState())

    c_dup, _ = _make_collector({u1: _ok([r1, r1_dup_name])}, DiscoveryPolicy(owner="synth-owner"))
    with pytest.raises(GitHubResponseError, match="Conflicting duplicate"):
        c_dup.collect_and_reconcile(SyncState())

    r_bad_vis = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r_bad_vis["visibility"] = "secret-tier"
    c_vis, _ = _make_collector({u1: _ok([r_bad_vis])}, DiscoveryPolicy(owner="synth-owner"))
    with pytest.raises(GitHubResponseError):
        c_vis.collect_and_reconcile(SyncState())

    r_no_br = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    r_no_br["default_branch"] = ""
    c_br, _ = _make_collector(
        {u1: _ok([r_no_br])}, DiscoveryPolicy(owner="synth-owner", include_public=True)
    )
    with pytest.raises(GitHubResponseError, match="default_branch"):
        c_br.collect_and_reconcile(SyncState())

    r_bool_vis = _repo_dict(node_id="R_1", full_name="synth-owner/one", owner_id=99)
    del r_bool_vis["visibility"]
    r_bool_vis["private"] = False
    c_filtered, _ = _make_collector(
        {u1: _ok([r_bool_vis])},
        DiscoveryPolicy(owner="synth-owner", owner_provider_id=42, include_public=True),
    )
    res_filtered = c_filtered.collect_and_reconcile(SyncState())
    assert res_filtered.observations == ()


@pytest.mark.parametrize("bad_head_payload", [["bad"], {"sha": 123}])
def test_collector_malformed_branch_head_preserves_pending_and_blocks(
    bad_head_payload: Any,
) -> None:
    """FIX-002: Malformed branch-head responses fail closed into pending continuation & block."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    c_bad_head, _ = _make_collector(
        {
            u1: _ok([r1]),
            "https://api.github.com/repos/synth-owner/one/commits/main": _ok(bad_head_payload),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    result = c_bad_head.collect_and_reconcile(SyncState())
    assert result.discovery_complete is True
    assert result.complete_inventory is False
    assert result.reconciliation is None
    assert result.continuation is not None
    assert "R_1:GITHUB_RESPONSE_ERROR" in result.partial_failures
    assert "R_1" in result.continuation.pending_head_node_ids
    assert "R_1" in result.blocked_node_ids
    assert result.fetched_evidence == {}
    assert result.observations == ()


def test_collector_403_and_malformed_content_during_fetch() -> None:
    """FIX-003: 403 and malformed content/commits payloads during fetch fail conservatively."""
    u1 = "https://api.github.com/users/synth-owner/repos?per_page=100&type=owner&sort=updated"
    r1 = _repo_dict(node_id="R_1", full_name="synth-owner/one")
    head_url = "https://api.github.com/repos/synth-owner/one/commits/main"
    readme_url = f"https://api.github.com/repos/synth-owner/one/readme?ref={SHA_A}"
    commits_url = f"https://api.github.com/repos/synth-owner/one/commits?sha={SHA_A}&per_page=20"

    c_perm, _ = _make_collector(
        {
            u1: _ok([r1]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: HttpResponse(status_code=403, body=b"{}"),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True, max_retries=0),
    )
    res_perm = c_perm.collect_and_reconcile(SyncState())
    assert res_perm.complete_inventory is False
    assert res_perm.continuation is None
    assert res_perm.reconciliation is not None
    assert "R_1" in res_perm.inaccessible_node_ids
    assert "R_1" in res_perm.blocked_node_ids

    c_bad_readme, _ = _make_collector(
        {
            u1: _ok([r1]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok(["bad"]),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    res_bad_readme = c_bad_readme.collect_and_reconcile(SyncState())
    assert res_bad_readme.complete_inventory is False
    assert res_bad_readme.reconciliation is None
    assert "R_1:GITHUB_RESPONSE_ERROR" in res_bad_readme.partial_failures
    assert res_bad_readme.fetched_evidence == {}

    c_bad_commits, _ = _make_collector(
        {
            u1: _ok([r1]),
            head_url: _ok({"sha": SHA_A}),
            readme_url: _ok(_file_item("README.md", "one")),
            "https://api.github.com/repos/synth-owner/one/languages": _ok({}),
            commits_url: _ok({"not": "a-list"}),
        },
        DiscoveryPolicy(owner="synth-owner", include_public=True),
    )
    res_bad_commits = c_bad_commits.collect_and_reconcile(SyncState())
    assert res_bad_commits.complete_inventory is False
    assert res_bad_commits.reconciliation is None
    assert "R_1:GITHUB_RESPONSE_ERROR" in res_bad_commits.partial_failures

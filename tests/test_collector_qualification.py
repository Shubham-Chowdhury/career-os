"""Synthetic regression tests for live GitHub collector qualification (`017-D`)."""

from __future__ import annotations

import ast
import json
import re
import textwrap
from collections.abc import Mapping
from pathlib import Path

import pytest

from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.qualification import (
    CollectorQualificationResult,
    qualify_live_github_collector_readonly,
    run_collector_qualification_from_env,
)
from careeros.collectors.transport import HttpResponse
from careeros.errors import (
    ConfigValidationError,
    GitHubAuthError,
    GitHubBudgetExhaustedError,
    GitHubPermissionError,
    GitHubRateLimitError,
    GitHubResponseError,
    ReleaseError,
)

_SECRET_CANARY = "ghs_canary_collector_qualify_secret_do_not_leak_999"
_PRIV_NODE = "R_kgDO_SYNTH_PRIV_001"
_PRIV_NUM_ID = 100001
_UNAUTH_PRIV_NODE = "R_kgDO_SYNTH_UNAUTH_002"
_UNAUTH_PRIV_NUM_ID = 100002
_PUB_NODE = "R_kgDO_SYNTH_PUB_003"
_PUB_NUM_ID = 100003


def _repo_payload(
    *,
    node_id: str,
    numeric_id: int,
    name: str,
    owner: str = "example-owner",
    owner_id: int = 4242,
    private: bool = True,
    fork: bool = False,
    archived: bool = False,
) -> dict[str, object]:
    return {
        "id": numeric_id,
        "node_id": node_id,
        "name": name,
        "full_name": f"{owner}/{name}",
        "owner": {"login": owner, "id": owner_id},
        "private": private,
        "visibility": "private" if private else "public",
        "default_branch": "main",
        "fork": fork,
        "archived": archived,
        "topics": ["python"],
    }


class _MockCollectorQualifyTransport:
    """Deterministic read-only GitHub REST mock transport for 017-D tests."""

    def __init__(
        self,
        *,
        repos: list[dict[str, object]] | None = None,
        total_count: int | None = None,
        user_login: str = "example-owner",
        user_id: int | bool = 4242,
        status_override: int | None = None,
        rate_limit_remaining: str = "4900",
        repo_read_node_override: str | None = None,
        paginated: bool = False,
    ) -> None:
        self._repos = (
            [
                _repo_payload(
                    node_id=_PRIV_NODE,
                    numeric_id=_PRIV_NUM_ID,
                    name="synth-private-proj",
                    private=True,
                ),
                _repo_payload(
                    node_id=_PUB_NODE,
                    numeric_id=_PUB_NUM_ID,
                    name="synth-public-proj",
                    private=False,
                ),
            ]
            if repos is None
            else repos
        )
        self._total_count = len(self._repos) if total_count is None else total_count
        self._user_login = user_login
        self._user_id = user_id
        self._status_override = status_override
        self._rate_limit_remaining = rate_limit_remaining
        self._repo_read_node_override = repo_read_node_override
        self._paginated = paginated
        self.methods: list[str] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
        body: bytes | None = None,
    ) -> HttpResponse:
        del headers, timeout_seconds, max_response_bytes, body
        self.methods.append(method)
        resp_headers = {"x-ratelimit-remaining": self._rate_limit_remaining}

        if self._status_override is not None:
            return HttpResponse(
                status_code=self._status_override,
                headers=resp_headers,
                body=b'{"message":"denied"}',
            )

        if url.endswith("/user"):
            return HttpResponse(
                status_code=200,
                headers=resp_headers,
                body=json.dumps({"login": self._user_login, "id": self._user_id}).encode("utf-8"),
            )

        if "/installation/repositories" in url:
            if self._paginated and "page=2" not in url:
                resp_headers["link"] = (
                    "<https://api.github.com/installation/repositories?per_page=100&page=2>;"
                    ' rel="next"'
                )
                page_items = self._repos[:1]
            elif self._paginated and "page=2" in url:
                page_items = self._repos[1:]
            else:
                page_items = self._repos
            return HttpResponse(
                status_code=200,
                headers=resp_headers,
                body=json.dumps(
                    {"total_count": self._total_count, "repositories": page_items}
                ).encode("utf-8"),
            )

        if "/user/repos" in url:
            return HttpResponse(
                status_code=200,
                headers=resp_headers,
                body=json.dumps(self._repos).encode("utf-8"),
            )

        if "/repos/" in url:
            name = url.rsplit("/", 1)[-1]
            for r in self._repos:
                if r["name"] == name:
                    copy = dict(r)
                    if self._repo_read_node_override is not None:
                        copy["node_id"] = self._repo_read_node_override
                    return HttpResponse(
                        status_code=200,
                        headers=resp_headers,
                        body=json.dumps(copy).encode("utf-8"),
                    )
            return HttpResponse(status_code=404, headers=resp_headers, body=b"{}")

        return HttpResponse(status_code=404, headers=resp_headers, body=b"{}")


def _policy(*, include_public: bool = False) -> DiscoveryPolicy:
    return DiscoveryPolicy(
        owner="example-owner",
        owner_provider_id=4242,
        include_public=include_public,
        private_allowlist=frozenset({_PRIV_NODE}),
        private_allowlist_numeric_ids=frozenset({_PRIV_NUM_ID}),
        max_pages=5,
        max_requests=20,
        max_retries=0,
    )


def test_collector_qualification_app_and_pat_succeed_zero_writes() -> None:
    """Both GitHub App and fine-grained PAT qualify cleanly with sanitized output."""
    t_app = _MockCollectorQualifyTransport()
    res_app = qualify_live_github_collector_readonly(
        transport=t_app,
        credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
        policy=_policy(include_public=True),
        epoch_clock=lambda: 100.0,
    )
    assert isinstance(res_app, CollectorQualificationResult)
    assert res_app.status == "qualified"
    assert res_app.credential_scheme == TokenScheme.GITHUB_APP
    assert res_app.read_only_enforced is True
    assert res_app.mutated is False
    assert res_app.authorized_private_count == 1
    assert res_app.authorized_public_count == 1
    assert res_app.excluded_private_count == 0
    assert res_app.live_collection_enabled is False
    assert res_app.production_publishing_enabled is False
    assert res_app.production_scheduling_enabled is False
    assert all(m == "GET" for m in t_app.methods)

    t_pat = _MockCollectorQualifyTransport()
    res_pat = qualify_live_github_collector_readonly(
        transport=t_pat,
        credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.FINE_GRAINED_PAT),
        policy=_policy(include_public=False),
        epoch_clock=lambda: 100.0,
    )
    assert res_pat.credential_scheme == TokenScheme.FINE_GRAINED_PAT
    assert res_pat.authorized_private_count == 1
    assert res_pat.authorized_public_count == 0
    assert all(m == "GET" for m in t_pat.methods)

    for text in (res_app.model_dump_json(), repr(res_app), res_pat.model_dump_json()):
        assert _SECRET_CANARY not in text
        assert "example-owner" not in text
        assert "synth-private-proj" not in text
        assert _PRIV_NODE not in text
        assert str(_PRIV_NUM_ID) not in text


def test_collector_qualification_excludes_and_rejects_unauthorized_private_repos() -> None:
    """Unauthorized private repos are excluded or fail closed on unexpected scope."""
    repos = [
        _repo_payload(node_id=_PRIV_NODE, numeric_id=_PRIV_NUM_ID, name="synth-private-proj"),
        _repo_payload(
            node_id=_UNAUTH_PRIV_NODE,
            numeric_id=_UNAUTH_PRIV_NUM_ID,
            name="secret-unauth-repo",
        ),
    ]
    t_unauth = _MockCollectorQualifyTransport(repos=repos)

    with pytest.raises(GitHubPermissionError) as exc_scope:
        qualify_live_github_collector_readonly(
            transport=t_unauth,
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
            fail_on_unexpected_private_scope=True,
        )
    assert "secret-unauth-repo" not in str(exc_scope.value)
    assert _SECRET_CANARY not in str(exc_scope.value)

    res_excluded = qualify_live_github_collector_readonly(
        transport=t_unauth,
        credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
        policy=_policy(),
        fail_on_unexpected_private_scope=False,
    )
    assert res_excluded.authorized_private_count == 1
    assert res_excluded.excluded_private_count == 1
    assert all(m == "GET" for m in t_unauth.methods)

    t_missing = _MockCollectorQualifyTransport(
        repos=[_repo_payload(node_id=_PUB_NODE, numeric_id=_PUB_NUM_ID, name="pub", private=False)]
    )
    with pytest.raises(GitHubPermissionError, match="missing read access"):
        qualify_live_github_collector_readonly(
            transport=t_missing,
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
        )


def test_collector_qualification_identity_and_credential_failures() -> None:
    """Missing owner_provider_id, wrong PAT user, 401/403, and bool IDs fail closed."""
    no_owner_id = DiscoveryPolicy(
        owner="example-owner",
        owner_provider_id=None,
        private_allowlist=frozenset({_PRIV_NODE}),
    )
    with pytest.raises(ConfigValidationError, match="owner_provider_id"):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=no_owner_id,
        )

    for bad_transport in (
        _MockCollectorQualifyTransport(user_login="stranger"),
        _MockCollectorQualifyTransport(user_id=9999),
        _MockCollectorQualifyTransport(user_id=True),
        _MockCollectorQualifyTransport(status_override=401),
    ):
        with pytest.raises(GitHubAuthError):
            qualify_live_github_collector_readonly(
                transport=bad_transport,
                credential=GitHubTokenCredential(
                    _SECRET_CANARY, scheme=TokenScheme.FINE_GRAINED_PAT
                ),
                policy=_policy(),
            )

    with pytest.raises(GitHubPermissionError):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(status_override=403),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
        )


def test_collector_qualification_budgets_rate_limits_and_partial_responses() -> None:
    """Rate limits, time/page budgets, partial counts, and node mismatches fail closed."""
    with pytest.raises(GitHubRateLimitError):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(rate_limit_remaining="5"),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
            min_rate_limit_remaining=10,
        )

    ticks = iter([0.0, 45.0])
    with pytest.raises(GitHubBudgetExhaustedError, match="execution-time"):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
            max_duration_seconds=30.0,
            epoch_clock=lambda: next(ticks),
        )

    with pytest.raises(GitHubBudgetExhaustedError, match="max_pages"):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(paginated=True),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy().model_copy(update={"max_pages": 1}),
        )

    with pytest.raises(GitHubResponseError, match="Incomplete"):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(total_count=5),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
        )

    with pytest.raises(GitHubResponseError, match="node_id mismatch"):
        qualify_live_github_collector_readonly(
            transport=_MockCollectorQualifyTransport(repo_read_node_override="R_OTHER"),
            credential=GitHubTokenCredential(_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP),
            policy=_policy(),
        )


def test_collector_qualification_env_lockouts_and_workflow_template() -> None:
    """Workflow entry point enforces lockouts and template stays disabled/read-only."""
    t_ok = _MockCollectorQualifyTransport()
    base_env = {
        "COLLECTOR_QUALIFICATION_ENABLED": "true",
        "PRODUCTION_PUBLISHING_ENABLED": "false",
        "PRODUCTION_SCHEDULING_ENABLED": "false",
        "LIVE_COLLECTION_ENABLED": "false",
        "EXPECTED_VAULT_OWNER": "example-owner",
        "EXPECTED_VAULT_OWNER_ACCOUNT_ID": "4242",
        "GH_COLLECTOR_TOKEN": _SECRET_CANARY,
        "GH_COLLECTOR_TOKEN_SCHEME": "github_app",
        "COLLECTOR_PRIVATE_ALLOWLIST_NODE_IDS": _PRIV_NODE,
        "COLLECTOR_PRIVATE_ALLOWLIST_NUMERIC_IDS": str(_PRIV_NUM_ID),
    }

    res = run_collector_qualification_from_env(base_env, transport=t_ok)
    assert res.status == "qualified"
    assert res.authorized_private_count == 1
    assert all(m == "GET" for m in t_ok.methods)

    for key, val, expected_code in (
        ("COLLECTOR_QUALIFICATION_ENABLED", "false", "COLLECTOR_QUALIFICATION_DISABLED"),
        ("PRODUCTION_PUBLISHING_ENABLED", "true", "PRODUCTION_PUBLISHING_MUST_REMAIN_DISABLED"),
        ("PRODUCTION_SCHEDULING_ENABLED", "true", "PRODUCTION_SCHEDULING_MUST_REMAIN_DISABLED"),
        ("LIVE_COLLECTION_ENABLED", "true", "LIVE_COLLECTION_MUST_REMAIN_DISABLED"),
        ("GH_COLLECTOR_TOKEN", "", "MISSING_GITHUB_TOKEN"),
        ("GH_COLLECTOR_TOKEN_SCHEME", "classic_pat", "INVALID_TOKEN_SCHEME"),
        ("COLLECTOR_PRIVATE_ALLOWLIST_NUMERIC_IDS", "bad", "INVALID_ALLOWLIST_CONFIG"),
    ):
        env = dict(base_env)
        env[key] = val
        with pytest.raises(ReleaseError) as exc:
            run_collector_qualification_from_env(env, transport=t_ok)
        assert exc.value.code == expected_code

    repo_root = Path(__file__).resolve().parents[1]
    active = {p.name for p in (repo_root / ".github" / "workflows").glob("*.yml")}
    assert "collector-qualify.yml" not in active
    assert "career-vault-collector-qualify.yml" not in active

    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pin = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)[0]
    checkout_pin = re.findall(r"actions/checkout@[0-9a-f]{40}", ci_yml)[0]
    tpl = (repo_root / "docs" / "templates" / "career-vault-collector-qualify.yml").read_text(
        encoding="utf-8"
    )
    assert setup_pin in tpl
    assert checkout_pin in tpl
    assert "workflow_dispatch:" in tpl
    assert "\n  schedule:" not in tpl
    assert "\n  push:" not in tpl
    assert "\n  pull_request:" not in tpl
    assert "if: false" in tpl
    assert 'COLLECTOR_QUALIFICATION_ENABLED: "false"' in tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl
    assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in tpl
    assert 'LIVE_COLLECTION_ENABLED: "false"' in tpl
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    assert "upload-artifact" not in tpl
    assert "actions/cache" not in tpl

    heredocs = re.findall(r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S)
    assert len(heredocs) == 1
    ast.parse(textwrap.dedent(heredocs[0]))

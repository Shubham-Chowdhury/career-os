"""Regression tests (Groups A-G) for live private vault initialization boundary (`017-C5`)."""

from __future__ import annotations

import ast
import base64
import json
import re
import textwrap
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from careeros.collectors.models import GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.errors import (
    GitHubCollectorError,
    GitHubResponseError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.vault.bootstrap import (
    MAX_VAULT_INIT_CLOCK_SKEW_SECONDS,
    MAX_VAULT_INIT_LIFETIME_SECONDS,
    RemoteVaultTargetPolicy,
    VaultInitializationPlan,
    build_canonical_initial_bundle,
    prepare_vault_initialization_readonly,
)
from careeros.vault.github_store import GitHubVaultStorage
from careeros.vault.live_init import (
    LIVE_VAULT_INIT_CONFIRMATION,
    GitHubExecutionContext,
    LiveVaultInitializationResult,
    LiveVaultInitPolicy,
    LiveVaultQualificationResult,
    OwnerLiveInitApproval,
    execute_live_vault_initialization,
    extract_github_execution_context,
    fetch_platform_workflow_run_evidence,
    normalize_workflow_path_from_ref,
    qualify_live_init_authorization_readonly,
    read_workflow_dispatch_event_inputs,
    reconstruct_and_verify_frozen_plan,
    run_live_init_execute_from_env,
    run_live_init_prepare_from_env,
    run_live_init_qualify_from_env,
    verify_live_vault_init_authorization,
)
from careeros.vault.models import VAULT_PATH_MANIFEST, VaultRevisionHandle

_T0 = datetime(2026, 12, 27, 2, 0, tzinfo=UTC)
_FIXED_INIT_RUN_ID = "run_live_plan_001"
_APP_SHA = "a11b015898fbcb66fb5f0815168aedd4dacfa6e3"
_BASE_SHA = "1" * 40
_WF_SHA = _BASE_SHA
_BASE_TREE_SHA = "2" * 40
_NEW_TREE_SHA = "3" * 40
_NEW_COMMIT_SHA = "4" * 40
_CONCURRENT_SHA = "5" * 40
_UNREL_SHA = "a" * 40
_SECRET_CANARY = "ghs_canary_live_init_secret_do_not_leak_555"


def _unrel_entries() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
        {"path": "OWNER_INPUTS.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
    ]


class _MockLiveGitHubTransport:
    """Deterministic GitHub REST + Actions + GraphQL mock transport for 017-C5 tests."""

    def __init__(
        self,
        *,
        owner: str = "example-owner",
        owner_id: int = 4242,
        repo: str = "synth-private-vault",
        repo_id: int = 9898,
        node_id: str = "R_live_vault_001",
        head_sha: str = _BASE_SHA,
        run_attempt: int = 1,
        event: str = "workflow_dispatch",
        workflow_path: str = ".github/workflows/vault-live-initialize.yml",
        workflow_head_sha: str = _WF_SHA,
        actor_login: str = "example-owner",
        actor_id: int = 4242,
        trig_login: str = "example-owner",
        trig_id: int = 4242,
        run_status: str = "in_progress",
        returned_run_id: int = 101,
        is_private: bool = True,
        omit_triggering_actor: bool = False,
        bool_actor_id: bool = False,
        bool_repo_id: bool = False,
        graphql_mode: str = "ok",
        readback_fail: bool = False,
        contradictory_readback: bool = False,
        bad_run_payload: bool = False,
        non_dict_run_payload: bool = False,
    ) -> None:
        self._owner = owner
        self._owner_id = owner_id
        self._repo = repo
        self._repo_id = repo_id
        self._node_id = node_id
        self.head_sha = head_sha
        self._run_attempt = run_attempt
        self._event = event
        self._workflow_path = workflow_path
        self._workflow_head_sha = workflow_head_sha
        self._actor_login = actor_login
        self._actor_id = actor_id
        self._trig_login = trig_login
        self._trig_id = trig_id
        self._run_status = run_status
        self._returned_run_id = returned_run_id
        self._is_private = is_private
        self._omit_triggering_actor = omit_triggering_actor
        self._bool_actor_id = bool_actor_id
        self._bool_repo_id = bool_repo_id
        self._graphql_mode = graphql_mode
        self._readback_fail = readback_fail
        self._contradictory_readback = contradictory_readback
        self._bad_run_payload = bad_run_payload
        self._non_dict_run_payload = non_dict_run_payload
        self._commits: dict[str, str] = {head_sha: _BASE_TREE_SHA}
        self._trees: dict[str, list[dict[str, str]]] = {_BASE_TREE_SHA: _unrel_entries()}
        self._blobs: dict[str, dict[str, str]] = {head_sha: {}}
        self.write_methods: list[str] = []
        self.graphql_calls = 0
        self.rest_patch_calls = 0
        self._ambiguous_fired = False

    def seed_initialized(self) -> None:
        bundle = build_canonical_initial_bundle(now=_T0, run_id="run_live_seed_001")
        entries = list(_unrel_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        for p in sorted(bundle.all_files()):
            entries.append({"path": p, "type": "blob", "mode": "100644", "sha": _UNREL_SHA})
        self._trees[_BASE_TREE_SHA] = entries
        self._blobs[self.head_sha] = dict(bundle.all_files())

    def seed_unexpected_managed(self) -> None:
        entries = list(_unrel_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        entries.append(
            {"path": "state/manifest.json", "type": "blob", "mode": "100644", "sha": _UNREL_SHA}
        )
        self._trees[_BASE_TREE_SHA] = entries

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
        body: bytes | None = None,
    ) -> CollectorHttpResponse:
        del headers, timeout_seconds, max_response_bytes
        if method != "GET":
            self.write_methods.append(method)
        if method == "PATCH":
            self.rest_patch_calls += 1

        if method == "GET" and url.endswith(f"/repos/{self._owner}/{self._repo}"):
            repo_id_val: int | bool = True if self._bool_repo_id else self._repo_id
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(
                    {
                        "id": repo_id_val,
                        "name": self._repo,
                        "owner": {"login": self._owner, "id": self._owner_id},
                        "node_id": self._node_id,
                        "private": self._is_private,
                        "visibility": "private" if self._is_private else "public",
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and "/actions/runs/" in url:
            if self._non_dict_run_payload:
                return CollectorHttpResponse(status_code=200, body=b"[]")
            if self._bad_run_payload:
                return CollectorHttpResponse(status_code=200, body=b"{}")
            actor_id_val: int | bool = True if self._bool_actor_id else self._actor_id
            run_payload: dict[str, object] = {
                "id": self._returned_run_id,
                "run_attempt": self._run_attempt,
                "event": self._event,
                "path": self._workflow_path,
                "head_sha": self._workflow_head_sha,
                "head_branch": "main",
                "status": self._run_status,
                "repository": {"id": self._repo_id},
                "actor": {"login": self._actor_login, "id": actor_id_val},
            }
            if not self._omit_triggering_actor:
                run_payload["triggering_actor"] = {
                    "login": self._trig_login,
                    "id": self._trig_id,
                }
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(run_payload).encode("utf-8"),
            )
        if method == "GET" and "/git/ref/heads/" in url:
            if self._ambiguous_fired and self._readback_fail:
                raise GitHubCollectorError("Readback failed.")
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"object": {"sha": self.head_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/commits/" in url:
            sha = url.rsplit("/", 1)[-1]
            tree_sha = self._commits.get(sha, _BASE_TREE_SHA)
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"sha": sha, "tree": {"sha": tree_sha}}).encode("utf-8"),
            )
        if method == "GET" and "/git/trees/" in url:
            tree_sha = url.split("/git/trees/", 1)[1].split("?", 1)[0]
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(
                    {"sha": tree_sha, "truncated": False, "tree": self._trees.get(tree_sha, [])}
                ).encode("utf-8"),
            )
        if method == "GET" and "/contents/" in url:
            rel_path = url.split("/contents/", 1)[1].split("?", 1)[0]
            ref_sha = url.split("ref=", 1)[1]
            text = self._blobs.get(ref_sha, {}).get(rel_path)
            if text is None:
                return CollectorHttpResponse(status_code=404, body=b"{}")
            b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"encoding": "base64", "content": b64}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/git/trees"):
            assert body is not None
            payload = json.loads(body.decode("utf-8"))
            entries = list(_unrel_entries())
            entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
            blobs: dict[str, str] = {}
            for item in payload["tree"]:
                entries.append(
                    {
                        "path": item["path"],
                        "type": "blob",
                        "mode": item["mode"],
                        "sha": _UNREL_SHA,
                    }
                )
                blobs[item["path"]] = item["content"]
            if self._contradictory_readback:
                blobs[VAULT_PATH_MANIFEST] = json.dumps({"schema_version": "1.0.0", "revision": 0})
            self._trees[_NEW_TREE_SHA] = entries
            self._blobs[_NEW_COMMIT_SHA] = blobs
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": _NEW_TREE_SHA}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/git/commits"):
            self._commits[_NEW_COMMIT_SHA] = _NEW_TREE_SHA
            return CollectorHttpResponse(
                status_code=201,
                body=json.dumps({"sha": _NEW_COMMIT_SHA}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/graphql"):
            self.graphql_calls += 1
            if self._graphql_mode == "ambiguous_unlanded":
                self._ambiguous_fired = True
                raise GitHubCollectorError("Timeout before updateRefs.")
            if self._graphql_mode == "ambiguous_landed":
                self._ambiguous_fired = True
                self.head_sha = _NEW_COMMIT_SHA
                raise GitHubCollectorError("Lost response after updateRefs.")
            self.head_sha = _NEW_COMMIT_SHA
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"data": {"updateRefs": {"clientMutationId": None}}}).encode(
                    "utf-8"
                ),
            )
        return CollectorHttpResponse(status_code=404, body=b"{}")


def _cred() -> GitHubTokenCredential:
    return GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)


def _live_policy(*, allow_live_execution: bool = False) -> LiveVaultInitPolicy:
    return LiveVaultInitPolicy(
        expected_owner="example-owner",
        expected_owner_account_id=4242,
        expected_repo="synth-private-vault",
        expected_repo_id=9898,
        expected_repo_node_id="R_live_vault_001",
        expected_branch="main",
        expected_workflow_path=".github/workflows/vault-live-initialize.yml",
        expected_workflow_sha=_WF_SHA,
        expected_careeros_app_sha=_APP_SHA,
        allow_live_execution=allow_live_execution,
    )


def _prepare_plan(transport: _MockLiveGitHubTransport) -> VaultInitializationPlan:
    return prepare_vault_initialization_readonly(
        transport=transport,
        credential=_cred(),
        policy=RemoteVaultTargetPolicy(
            expected_owner="example-owner",
            expected_repo="synth-private-vault",
            expected_branch="main",
            expected_repo_node_id="R_live_vault_001",
            require_private=True,
            require_exact_cas=True,
            allow_simulated_rest_mutation=False,
            for_production=True,
        ),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id=_FIXED_INIT_RUN_ID,
    )


def _approval(
    plan: VaultInitializationPlan,
    *,
    cost_recheck_verified: bool = True,
) -> OwnerLiveInitApproval:
    return OwnerLiveInitApproval(
        approval_id="appr_live_001",
        approved_plan_digest=plan.plan_digest,
        approved_base_head_sha=plan.expected_head_sha,
        approved_careeros_app_sha=plan.careeros_app_sha,
        approved_run_id=101,
        approved_run_attempt=1,
        approved_workflow_sha=_WF_SHA,
        confirmation_token=LIVE_VAULT_INIT_CONFIRMATION,
        cost_recheck_verified=cost_recheck_verified,
        issued_at=_T0,
        expires_at=_T0 + timedelta(minutes=15),
        evidence_classification="production",
    )


def _exec_ctx(*, sha: str = _BASE_SHA) -> GitHubExecutionContext:
    return GitHubExecutionContext(
        event_path="/tmp/dispatch_event.json",
        run_id=101,
        actor="example-owner",
        actor_id=4242,
        triggering_actor="example-owner",
        repository="example-owner/synth-private-vault",
        repository_id=9898,
        repository_owner_id=4242,
        ref="refs/heads/main",
        sha=sha,
        workflow_ref=(
            "example-owner/synth-private-vault/.github/workflows/vault-live-initialize.yml"
            "@refs/heads/main"
        ),
        workflow_sha=_WF_SHA,
    )


# ---------------------------------------------------------------------------
# Group A — Production trust boundary
# ---------------------------------------------------------------------------


def test_group_a_live_lockout_and_synthetic_auth_rejection() -> None:
    """Group A: default allow_live_execution=False and synthetic evidence fail closed."""
    transport = _MockLiveGitHubTransport()
    plan = _prepare_plan(transport)
    appr = _approval(plan)

    with pytest.raises(ReleaseError) as exc_disabled:
        execute_live_vault_initialization(
            transport=transport,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=False),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_disabled.value.code == "PRODUCTION_LIVE_VAULT_INIT_DISABLED"
    assert transport.write_methods == []

    platform = fetch_platform_workflow_run_evidence(
        transport=transport,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )
    verify_live_vault_init_authorization(
        policy=_live_policy(allow_live_execution=True),
        plan=plan,
        approval=appr,
        platform_evidence=platform,
        verified_now=_T0 + timedelta(minutes=1),
        execution_context=_exec_ctx(),
    )
    with pytest.raises(ReleaseError) as exc_ver_disabled:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=False),
            plan=plan,
            approval=appr,
            platform_evidence=platform,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_ver_disabled.value.code == "PRODUCTION_LIVE_VAULT_INIT_DISABLED"

    with pytest.raises(ReleaseError) as exc_synth:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr.model_copy(update={"evidence_classification": "synthetic"}),
            platform_evidence=platform,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_synth.value.code == "SYNTHETIC_AUTH_FORBIDDEN_IN_LIVE_INIT"


# ---------------------------------------------------------------------------
# Group B — Owner and workflow identity
# ---------------------------------------------------------------------------


def test_group_b_platform_evidence_fetch_and_identity_rejections() -> None:
    """Group B: malformed API payloads, re-runs, wrong actor/workflow/account/node fail."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)

    with pytest.raises(ReleaseError) as exc_run:
        fetch_platform_workflow_run_evidence(
            transport=t_ok,
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=0,
        )
    assert exc_run.value.code == "INVALID_RUN_ID"

    with pytest.raises(GitHubResponseError):
        fetch_platform_workflow_run_evidence(
            transport=_MockLiveGitHubTransport(non_dict_run_payload=True),
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )
    with pytest.raises(GitHubResponseError):
        fetch_platform_workflow_run_evidence(
            transport=_MockLiveGitHubTransport(bad_run_payload=True),
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )

    platform = fetch_platform_workflow_run_evidence(
        transport=t_ok,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )

    with pytest.raises(ReleaseError) as exc_none_plat:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            platform_evidence=None,
            verified_now=_T0 + timedelta(minutes=1),
        )
    assert exc_none_plat.value.code == "MISSING_PLATFORM_EVIDENCE"

    for update, code in (
        ({"run_attempt": 2}, "RERUN_NOT_ALLOWED"),
        ({"event": "push"}, "UNEXPECTED_TRIGGER_TYPE"),
        ({"status": "completed"}, "INACTIVE_WORKFLOW_RUN"),
        ({"workflow_path": ".github/workflows/other.yml"}, "WORKFLOW_PATH_MISMATCH"),
        ({"workflow_head_sha": "8" * 40}, "WORKFLOW_REVISION_MISMATCH"),
        ({"actor_login": "stranger"}, "UNAUTHORIZED_ACTOR"),
        ({"triggering_actor_login": "stranger"}, "UNAUTHORIZED_ACTOR"),
        ({"owner_account_id": 9999}, "OWNER_ACCOUNT_ID_MISMATCH"),
        ({"repo_node_id": "R_wrong"}, "REPO_NODE_ID_MISMATCH"),
        ({"target_branch": "dev"}, "PLATFORM_HEAD_MISMATCH"),
        ({"head_sha": _CONCURRENT_SHA}, "PLATFORM_HEAD_MISMATCH"),
    ):
        with pytest.raises(ReleaseError) as exc:
            verify_live_vault_init_authorization(
                policy=_live_policy(allow_live_execution=True),
                plan=plan,
                approval=appr,
                platform_evidence=platform.model_copy(update=update),
                verified_now=_T0 + timedelta(minutes=1),
            )
        assert exc.value.code == code


# ---------------------------------------------------------------------------
# Group C — Plan binding, freshness, and clock bounds
# ---------------------------------------------------------------------------


def test_group_c_plan_binding_freshness_and_clock_bounds() -> None:
    """Group C: approval mismatch, expired/future/excessive, naive clock, bad policy fail."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)
    platform = fetch_platform_workflow_run_evidence(
        transport=t_ok,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )

    with pytest.raises(ReleaseError) as exc_clock:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            platform_evidence=platform,
            verified_now=datetime(2026, 12, 27, 2, 1),
        )
    assert exc_clock.value.code == "INVALID_VERIFICATION_CLOCK"

    for bad_life in (0, MAX_VAULT_INIT_LIFETIME_SECONDS + 1):
        with pytest.raises(ValueError, match="max_lifetime_seconds"):
            verify_live_vault_init_authorization(
                policy=_live_policy(allow_live_execution=True),
                plan=plan,
                approval=appr,
                platform_evidence=platform,
                verified_now=_T0 + timedelta(minutes=1),
                max_lifetime_seconds=bad_life,
            )
    for bad_skew in (-1, MAX_VAULT_INIT_CLOCK_SKEW_SECONDS + 1):
        with pytest.raises(ValueError, match="max_clock_skew_seconds"):
            verify_live_vault_init_authorization(
                policy=_live_policy(allow_live_execution=True),
                plan=plan,
                approval=appr,
                platform_evidence=platform,
                verified_now=_T0 + timedelta(minutes=1),
                max_clock_skew_seconds=bad_skew,
            )

    with pytest.raises(ReleaseError) as exc_wf_oid:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True).model_copy(
                update={"expected_workflow_sha": "main"}
            ),
            plan=plan,
            approval=appr,
            platform_evidence=platform,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_wf_oid.value.code == "INVALID_WORKFLOW_REVISION"

    with pytest.raises(ReleaseError) as exc_none_appr:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=None,
            platform_evidence=platform,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_none_appr.value.code == "MISSING_LIVE_INIT_APPROVAL"

    for update, code in (
        ({"cost_recheck_verified": False}, "COST_READINESS_UNVERIFIED"),
        ({"confirmation_token": "WRONG"}, "INVALID_VAULT_INIT_CONFIRMATION"),
        ({"issued_at": _T0 + timedelta(minutes=10)}, "FUTURE_VAULT_INIT_AUTHORIZATION"),
        ({"expires_at": _T0}, "EXPIRED_VAULT_INIT_AUTHORIZATION"),
        ({"expires_at": _T0 + timedelta(hours=5)}, "EXCESSIVE_VAULT_INIT_LIFETIME"),
        ({"approved_plan_digest": f"sha256:{'0' * 64}"}, "VAULT_INIT_PLAN_MISMATCH"),
        ({"approved_base_head_sha": _CONCURRENT_SHA}, "VAULT_INIT_PLAN_MISMATCH"),
        ({"approved_careeros_app_sha": "9" * 40}, "VAULT_INIT_PLAN_MISMATCH"),
    ):
        with pytest.raises(ReleaseError) as exc:
            verify_live_vault_init_authorization(
                policy=_live_policy(allow_live_execution=True),
                plan=plan,
                approval=appr.model_copy(update=update),
                platform_evidence=platform,
                verified_now=_T0 + timedelta(minutes=1),
            )
        assert exc.value.code == code


# ---------------------------------------------------------------------------
# Group D & E — Exact 6-file mutation, recovery, and post-write verification
# ---------------------------------------------------------------------------


def test_group_d_e_1_successful_live_init() -> None:
    """Groups D & E (1): full synthetic live-init succeeds and preserves workflow HEAD."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)

    res = execute_live_vault_initialization(
        transport=t_ok,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=True),
        plan=plan,
        approval=appr,
        run_id=101,
        now_fn=lambda: _T0 + timedelta(minutes=1),
        execution_context=_exec_ctx(),
    )
    assert isinstance(res, LiveVaultInitializationResult)
    assert res.status == "initialized"
    assert res.revision == 0
    assert res.revision_id == _NEW_COMMIT_SHA
    assert res.mutated is True
    assert res.readback_verified is True
    assert res.unrelated_files_count == 2
    assert res.production_publishing_enabled is False
    assert res.production_scheduling_enabled is False
    assert t_ok.graphql_calls == 1
    assert t_ok.rest_patch_calls == 0
    assert t_ok._workflow_head_sha == _BASE_SHA
    assert t_ok.head_sha == _NEW_COMMIT_SHA


def test_group_d_e_2_reexecution_after_initialization_fails_closed() -> None:
    """Groups D & E (2): re-execution against initialized vault fails closed with zero writes."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)

    execute_live_vault_initialization(
        transport=t_ok,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=True),
        plan=plan,
        approval=appr,
        run_id=101,
        now_fn=lambda: _T0 + timedelta(minutes=1),
        execution_context=_exec_ctx(),
    )
    writes_before = len(t_ok.write_methods)
    with pytest.raises(StorageError, match="durable replay provenance is unavailable"):
        execute_live_vault_initialization(
            transport=t_ok,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=2),
            execution_context=_exec_ctx(),
        )
    assert len(t_ok.write_methods) == writes_before


def test_group_d_e_3_unexpected_managed_path_rejected() -> None:
    """Groups D & E (3): unexpected managed path is rejected with zero writes."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_unexp = _MockLiveGitHubTransport()
    t_unexp.seed_unexpected_managed()
    with pytest.raises(StorageError, match="Unexpected managed file"):
        execute_live_vault_initialization(
            transport=t_unexp,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert t_unexp.write_methods == []


def test_group_d_e_4_prewrite_head_divergence_rejected() -> None:
    """Groups D & E (4): pre-write HEAD divergence is rejected with zero writes."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_head = _MockLiveGitHubTransport(head_sha=_CONCURRENT_SHA)
    with pytest.raises(StaleRevisionError, match="HEAD changed"):
        execute_live_vault_initialization(
            transport=t_head,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert t_head.write_methods == []


def test_group_d_e_5_unrelated_entry_identity_change_rejected() -> None:
    """Groups D & E (5): unrelated entry identity change is rejected with zero writes."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_unrel = _MockLiveGitHubTransport()
    t_unrel._trees[_BASE_TREE_SHA][1]["mode"] = "100755"
    with pytest.raises(StorageError, match="unrelated entries changed"):
        execute_live_vault_initialization(
            transport=t_unrel,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert t_unrel.write_methods == []


def test_group_d_e_6_ambiguous_landed_mutation_reconciles() -> None:
    """Groups D & E (6): ambiguous landed mutation reconciles and verifies."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_landed = _MockLiveGitHubTransport(graphql_mode="ambiguous_landed")
    reconciled = execute_live_vault_initialization(
        transport=t_landed,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=True),
        plan=plan,
        approval=appr,
        run_id=101,
        now_fn=lambda: _T0 + timedelta(minutes=1),
        execution_context=_exec_ctx(),
    )
    assert reconciled.revision_id == _NEW_COMMIT_SHA
    assert reconciled.readback_verified is True
    assert reconciled.mutated is True


def test_group_d_e_7_ambiguous_unlanded_mutation_fails_closed() -> None:
    """Groups D & E (7): ambiguous unlanded mutation fails closed."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_unlanded = _MockLiveGitHubTransport(graphql_mode="ambiguous_unlanded")
    with pytest.raises(StaleRevisionError, match="HEAD unchanged"):
        execute_live_vault_initialization(
            transport=t_unlanded,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )


def test_group_d_e_8_failed_readback_after_ambiguous_write_fails_closed() -> None:
    """Groups D & E (8): failed readback after ambiguous write fails closed."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_read_fail = _MockLiveGitHubTransport(
        graphql_mode="ambiguous_unlanded",
        readback_fail=True,
    )
    with pytest.raises(StorageError, match="readback unavailable"):
        execute_live_vault_initialization(
            transport=t_read_fail,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )


def test_group_d_e_9_contradictory_readback_fails_before_graphql_ref_update() -> None:
    """Groups D & E (9): contradictory readback fails before GraphQL ref update."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)
    t_contra = _MockLiveGitHubTransport(contradictory_readback=True)
    with pytest.raises(KnowledgeValidationError):
        execute_live_vault_initialization(
            transport=t_contra,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert t_contra.graphql_calls == 0


def test_group_d_e_10_non_advancing_handle_sha_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Groups D & E (10): invalid or non-advancing handle SHA fails closed."""
    plan = _prepare_plan(_MockLiveGitHubTransport())
    appr = _approval(plan)

    def _non_advancing_init(
        self: object,
        bundle: object,
        *,
        expected_base_commit_sha: str,
        commit_message: str = "",
    ) -> VaultRevisionHandle:
        del self, bundle, expected_base_commit_sha, commit_message
        return VaultRevisionHandle(
            revision_id=_BASE_SHA,
            manifest_digest=plan.canonical_manifest_digest,
        )

    t_bad_rev = _MockLiveGitHubTransport()
    monkeypatch.setattr(
        GitHubVaultStorage,
        "initialize_empty_vault",
        _non_advancing_init,
    )
    with pytest.raises(StorageError, match="invalid or non-advancing"):
        execute_live_vault_initialization(
            transport=t_bad_rev,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )


# ---------------------------------------------------------------------------
# Group F & G — Workflow template, pins, privacy, and zero-cost readiness
# ---------------------------------------------------------------------------


def test_group_f_g_live_template_pins_isolation_and_privacy() -> None:
    """Groups F & G: live template stays disabled/isolated, pins match CI, zero secret leaks."""
    repo_root = Path(__file__).resolve().parents[1]
    active = {p.name for p in (repo_root / ".github" / "workflows").glob("*.yml")}
    assert "career-vault-live-initialize.yml" not in active
    assert "vault-live-initialize.yml" not in active

    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pin = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)[0]
    checkout_pin = re.findall(r"actions/checkout@[0-9a-f]{40}", ci_yml)[0]

    tpl = (repo_root / "docs" / "templates" / "career-vault-live-initialize.yml").read_text(
        encoding="utf-8"
    )
    assert setup_pin in tpl
    assert checkout_pin in tpl
    assert "workflow_dispatch:" in tpl
    assert "\n  schedule:" not in tpl
    assert "\n  push:" not in tpl
    assert "\n  pull_request:" not in tpl
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert 'LIVE_VAULT_INIT_ENABLED: "false"' in tpl
    assert "if: false" in tpl
    assert 'CAREEROS_APP_SHA: "REPLACE_WITH_CI_VERIFIED_40_HEX_CAREEROS_COMMIT_SHA"' in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    assert "upload-artifact" not in tpl
    assert "actions/cache" not in tpl
    assert "ACTIONS_STEP_DEBUG" not in tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl
    assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in tpl

    heredocs = re.findall(r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S)
    assert len(heredocs) == 3
    for block in heredocs:
        ast.parse(textwrap.dedent(block))
    assert "qualify_authorization:" in tpl
    assert "actions: read" in tpl
    assert "needs: [prepare_plan, qualify_authorization]" in tpl

    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    res = execute_live_vault_initialization(
        transport=t_ok,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=True),
        plan=plan,
        approval=_approval(plan),
        run_id=101,
        now_fn=lambda: _T0 + timedelta(minutes=1),
        execution_context=_exec_ctx(),
    )
    assert res.cost_verification_source == "owner_attestation_only"
    for text in (res.model_dump_json(), repr(res)):
        assert _SECRET_CANARY not in text
        assert "example-owner" not in text
        assert "synth-private-vault" not in text
        assert "R_live_vault_001" not in text


# ---------------------------------------------------------------------------
# Group H — Deterministic frozen plan, hardened platform checks & workflow entry
# ---------------------------------------------------------------------------


def test_group_h_1_frozen_plan_reconstruction_succeeds() -> None:
    """Group H (1): reconstruct_and_verify_frozen_plan matches reviewed digest exactly."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    rebuilt = reconstruct_and_verify_frozen_plan(
        transport=t_ok,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=True),
        careeros_app_sha=plan.careeros_app_sha,
        fixed_now=plan.initialization_now,
        fixed_run_id=plan.initialization_run_id,
        approved_plan_digest=plan.plan_digest,
        approved_base_head_sha=plan.expected_head_sha,
    )
    assert rebuilt.plan_digest == plan.plan_digest
    assert rebuilt.expected_head_sha == _BASE_SHA
    assert rebuilt.initialization_now == _T0
    assert rebuilt.initialization_run_id == _FIXED_INIT_RUN_ID
    assert t_ok.write_methods == []


def test_group_h_2_frozen_plan_rejects_drift() -> None:
    """Group H (2): changed timestamp, run_id, app_sha, HEAD, or plan digest fails closed."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    policy = _live_policy(allow_live_execution=True)

    drift_cases: tuple[tuple[datetime, str, str, str, str], ...] = (
        (_T0 + timedelta(seconds=1), _FIXED_INIT_RUN_ID, _APP_SHA, _BASE_SHA, plan.plan_digest),
        (_T0, "run_live_prep_999", _APP_SHA, _BASE_SHA, plan.plan_digest),
        (_T0, _FIXED_INIT_RUN_ID, "9" * 40, _BASE_SHA, plan.plan_digest),
        (_T0, _FIXED_INIT_RUN_ID, _APP_SHA, _CONCURRENT_SHA, plan.plan_digest),
        (_T0, _FIXED_INIT_RUN_ID, _APP_SHA, _BASE_SHA, f"sha256:{'0' * 64}"),
    )
    for fixed_now, fixed_run_id, app_sha, base_head, plan_digest in drift_cases:
        with pytest.raises(ReleaseError) as exc:
            reconstruct_and_verify_frozen_plan(
                transport=t_ok,
                credential=_cred(),
                policy=policy,
                careeros_app_sha=app_sha,
                fixed_now=fixed_now,
                fixed_run_id=fixed_run_id,
                approved_plan_digest=plan_digest,
                approved_base_head_sha=base_head,
            )
        assert exc.value.code == "VAULT_INIT_PLAN_MISMATCH"
    assert t_ok.write_methods == []


def test_group_h_3_frozen_plan_rejects_invalid_inputs() -> None:
    """Group H (3): naive timestamp or empty fixed_run_id fails closed."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    policy = _live_policy(allow_live_execution=True)

    with pytest.raises(ReleaseError) as exc_ts:
        reconstruct_and_verify_frozen_plan(
            transport=t_ok,
            credential=_cred(),
            policy=policy,
            careeros_app_sha=_APP_SHA,
            fixed_now=datetime(2026, 12, 27, 2, 0),
            fixed_run_id=_FIXED_INIT_RUN_ID,
            approved_plan_digest=plan.plan_digest,
            approved_base_head_sha=_BASE_SHA,
        )
    assert exc_ts.value.code == "INVALID_VAULT_INIT_TIMESTAMP"

    with pytest.raises(ReleaseError) as exc_rid:
        reconstruct_and_verify_frozen_plan(
            transport=t_ok,
            credential=_cred(),
            policy=policy,
            careeros_app_sha=_APP_SHA,
            fixed_now=_T0,
            fixed_run_id="   ",
            approved_plan_digest=plan.plan_digest,
            approved_base_head_sha=_BASE_SHA,
        )
    assert exc_rid.value.code == "INVALID_VAULT_INIT_RUN_ID"


def test_group_h_4_platform_evidence_rejects_missing_triggering_actor_and_run_id_mismatch() -> None:
    """Group H (4): missing triggering_actor, run_id mismatch, and non-private repo fail."""
    with pytest.raises(GitHubResponseError):
        fetch_platform_workflow_run_evidence(
            transport=_MockLiveGitHubTransport(omit_triggering_actor=True),
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )
    with pytest.raises(GitHubResponseError):
        fetch_platform_workflow_run_evidence(
            transport=_MockLiveGitHubTransport(returned_run_id=999),
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )
    with pytest.raises(GitHubResponseError):
        fetch_platform_workflow_run_evidence(
            transport=_MockLiveGitHubTransport(is_private=False),
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )


def _write_dispatch_event(
    tmp_path: Path,
    plan: VaultInitializationPlan,
    *,
    overrides: Mapping[str, str] | None = None,
    repo_full_name: str = "example-owner/synth-private-vault",
    repo_id: int = 9898,
    owner_id: int = 4242,
    sender_login: str = "example-owner",
    sender_id: int = 4242,
) -> Path:
    inputs: dict[str, str] = {
        "confirm_live_init": LIVE_VAULT_INIT_CONFIRMATION,
        "approved_plan_digest": plan.plan_digest,
        "approved_base_head_sha": plan.expected_head_sha,
        "fixed_init_timestamp": plan.initialization_now.isoformat(),
        "fixed_init_run_id": plan.initialization_run_id,
        "cost_recheck_attested": "true",
        "approval_issued_at": _T0.isoformat(),
        "approval_expires_at": (_T0 + timedelta(minutes=15)).isoformat(),
        "expected_workflow_sha": _WF_SHA,
    }
    if overrides:
        inputs.update(overrides)
    event_file = tmp_path / "dispatch_event.json"
    event_file.write_text(
        json.dumps(
            {
                "repository": {
                    "full_name": repo_full_name,
                    "id": repo_id,
                    "owner": {"id": owner_id},
                },
                "sender": {"login": sender_login, "id": sender_id},
                "inputs": inputs,
            }
        ),
        encoding="utf-8",
    )
    return event_file


def _workflow_env(plan: VaultInitializationPlan, event_path: Path | None = None) -> dict[str, str]:
    return {
        "LIVE_VAULT_INIT_ENABLED": "true",
        "PRODUCTION_PUBLISHING_ENABLED": "false",
        "PRODUCTION_SCHEDULING_ENABLED": "false",
        "TARGET_REPO": "example-owner/synth-private-vault",
        "EXPECTED_VAULT_OWNER": "example-owner",
        "EXPECTED_VAULT_OWNER_ACCOUNT_ID": "4242",
        "EXPECTED_VAULT_REPO_ID": "9898",
        "EXPECTED_VAULT_NODE_ID": "R_live_vault_001",
        "EXPECTED_WORKFLOW_PATH": ".github/workflows/vault-live-initialize.yml",
        "TRUSTED_EXPECTED_WORKFLOW_SHA": _WF_SHA,
        "CAREEROS_APP_SHA": _APP_SHA,
        "CONFIRM_LIVE_INIT": LIVE_VAULT_INIT_CONFIRMATION,
        "APPROVED_PLAN_DIGEST": plan.plan_digest,
        "APPROVED_BASE_HEAD_SHA": plan.expected_head_sha,
        "FIXED_INIT_TIMESTAMP": plan.initialization_now.isoformat(),
        "FIXED_INIT_RUN_ID": plan.initialization_run_id,
        "COST_RECHECK_ATTESTED": "true",
        "APPROVAL_ISSUED_AT": _T0.isoformat(),
        "APPROVAL_EXPIRES_AT": (_T0 + timedelta(minutes=15)).isoformat(),
        "GH_TOKEN": _SECRET_CANARY,
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_EVENT_PATH": str(event_path) if event_path is not None else "",
        "GITHUB_RUN_ID": "101",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_ACTOR": "example-owner",
        "GITHUB_ACTOR_ID": "4242",
        "GITHUB_TRIGGERING_ACTOR": "example-owner",
        "GITHUB_REPOSITORY": "example-owner/synth-private-vault",
        "GITHUB_REPOSITORY_ID": "9898",
        "GITHUB_REPOSITORY_OWNER_ID": "4242",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": _BASE_SHA,
        "GITHUB_WORKFLOW_REF": (
            "example-owner/synth-private-vault/.github/workflows/vault-live-initialize.yml"
            "@refs/heads/main"
        ),
        "GITHUB_WORKFLOW_SHA": _WF_SHA,
    }


def test_group_h_5_workflow_prepare_from_env() -> None:
    """Group H (5): workflow prepare entry point builds frozen plan and rejects drift."""
    t_ok = _MockLiveGitHubTransport()
    expected_plan = _prepare_plan(t_ok)
    env = _workflow_env(expected_plan)

    prepared = run_live_init_prepare_from_env(env, transport=t_ok)
    assert prepared.plan_digest == expected_plan.plan_digest
    assert t_ok.write_methods == []

    bad_head = dict(env)
    bad_head["APPROVED_BASE_HEAD_SHA"] = _CONCURRENT_SHA
    with pytest.raises(ReleaseError) as exc_head:
        run_live_init_prepare_from_env(bad_head, transport=t_ok)
    assert exc_head.value.code == "VAULT_INIT_PLAN_MISMATCH"

    bad_owner = dict(env)
    bad_owner["EXPECTED_VAULT_OWNER"] = "other-owner"
    with pytest.raises(ReleaseError) as exc_owner:
        run_live_init_prepare_from_env(bad_owner, transport=t_ok)
    assert exc_owner.value.code == "UNAUTHORIZED_ACTOR"


def test_group_h_6_workflow_execute_lockouts_and_cost_attestation(tmp_path: Path) -> None:
    """Group H (6): workflow execute entry point enforces lockouts & cost attestation."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    event_ok = _write_dispatch_event(tmp_path, plan)
    base_env = _workflow_env(plan, event_ok)

    for key, val, expected_code in (
        ("LIVE_VAULT_INIT_ENABLED", "false", "PRODUCTION_LIVE_VAULT_INIT_DISABLED"),
        ("PRODUCTION_PUBLISHING_ENABLED", "true", "PRODUCTION_PUBLISHING_MUST_REMAIN_DISABLED"),
        ("PRODUCTION_SCHEDULING_ENABLED", "true", "PRODUCTION_SCHEDULING_MUST_REMAIN_DISABLED"),
    ):
        env = dict(base_env)
        env[key] = val
        with pytest.raises(ReleaseError) as exc:
            run_live_init_execute_from_env(
                env,
                transport=t_ok,
                now_fn=lambda: _T0 + timedelta(minutes=1),
            )
        assert exc.value.code == expected_code

    event_no_cost = _write_dispatch_event(
        tmp_path,
        plan,
        overrides={"cost_recheck_attested": "false"},
    )
    env_no_cost = _workflow_env(plan, event_no_cost)
    env_no_cost["COST_RECHECK_ATTESTED"] = "false"
    with pytest.raises(ReleaseError) as exc_cost:
        run_live_init_execute_from_env(
            env_no_cost,
            transport=t_ok,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert exc_cost.value.code == "COST_READINESS_UNVERIFIED"
    assert t_ok.write_methods == []


def test_group_h_7_workflow_execute_end_to_end_mocked(tmp_path: Path) -> None:
    """Group H (7): workflow execute entry point runs full engine with mocked transport."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    event_file = _write_dispatch_event(tmp_path, plan)
    env = _workflow_env(plan, event_file)

    res = run_live_init_execute_from_env(
        env,
        transport=t_ok,
        now_fn=lambda: _T0 + timedelta(minutes=1),
    )
    assert res.status == "initialized"
    assert res.revision == 0
    assert res.revision_id == _NEW_COMMIT_SHA
    assert res.plan_digest == plan.plan_digest
    assert res.readback_verified is True
    assert res.cost_verification_source == "owner_attestation_only"
    assert res.production_publishing_enabled is False
    assert res.production_scheduling_enabled is False
    assert t_ok.graphql_calls == 1
    assert t_ok.rest_patch_calls == 0


def test_group_h_8_workflow_execute_invalid_env_inputs(tmp_path: Path) -> None:
    """Group H (8): workflow execute entry point rejects malformed env IDs & timestamps."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    event_file = _write_dispatch_event(tmp_path, plan)
    base_env = _workflow_env(plan, event_file)

    for key, val, expected_code in (
        ("EXPECTED_VAULT_OWNER_ACCOUNT_ID", "0", "OWNER_ACCOUNT_ID_MISMATCH"),
        ("EXPECTED_VAULT_REPO_ID", "0", "REPO_ID_MISMATCH"),
        ("GITHUB_RUN_ID", "abc", "INVALID_RUN_ID"),
        ("FIXED_INIT_TIMESTAMP", "2026-12-27T02:00:00", "INVALID_VAULT_INIT_TIMESTAMP"),
        ("APPROVAL_EXPIRES_AT", "not-a-timestamp", "INVALID_VERIFICATION_CLOCK"),
    ):
        env = dict(base_env)
        env[key] = val
        with pytest.raises(ReleaseError) as exc:
            run_live_init_execute_from_env(
                env,
                transport=t_ok,
                now_fn=lambda: _T0 + timedelta(minutes=1),
            )
        assert exc.value.code == expected_code
    assert t_ok.write_methods == []


def test_group_i_1_immutable_actor_and_repo_id_verification() -> None:
    """Group I (1): matching login with wrong numeric ID or bool IDs fail closed."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)
    policy = _live_policy(allow_live_execution=True)

    for bad_transport, expected_code in (
        (_MockLiveGitHubTransport(actor_id=9999), "OWNER_ACCOUNT_ID_MISMATCH"),
        (_MockLiveGitHubTransport(trig_id=9999), "OWNER_ACCOUNT_ID_MISMATCH"),
        (_MockLiveGitHubTransport(repo_id=7777), "REPO_ID_MISMATCH"),
    ):
        plat = fetch_platform_workflow_run_evidence(
            transport=bad_transport,
            credential=_cred(),
            owner="example-owner",
            repo="synth-private-vault",
            run_id=101,
        )
        with pytest.raises(ReleaseError) as exc:
            verify_live_vault_init_authorization(
                policy=policy,
                plan=plan,
                approval=appr,
                platform_evidence=plat,
                verified_now=_T0 + timedelta(minutes=1),
                execution_context=_exec_ctx(),
            )
        assert exc.value.code == expected_code

    for malformed in (
        _MockLiveGitHubTransport(bool_actor_id=True),
        _MockLiveGitHubTransport(bool_repo_id=True),
    ):
        with pytest.raises(GitHubResponseError):
            fetch_platform_workflow_run_evidence(
                transport=malformed,
                credential=_cred(),
                owner="example-owner",
                repo="synth-private-vault",
                run_id=101,
            )


def test_group_i_2_execution_context_extraction_and_cross_checks(tmp_path: Path) -> None:
    """Group I (2): GitHubExecutionContext rejects non-hosted, reruns, and mismatches."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)
    policy = _live_policy(allow_live_execution=True)
    plat = fetch_platform_workflow_run_evidence(
        transport=t_ok,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )
    event_file = _write_dispatch_event(tmp_path, plan)
    base_env = _workflow_env(plan, event_file)
    ctx_ok = extract_github_execution_context(base_env)
    assert isinstance(ctx_ok, GitHubExecutionContext)

    verify_live_vault_init_authorization(
        policy=policy,
        plan=plan,
        approval=appr,
        platform_evidence=plat,
        verified_now=_T0 + timedelta(minutes=1),
        execution_context=ctx_ok,
    )

    for key, val, expected_code in (
        ("GITHUB_ACTIONS", "false", "INVALID_EXECUTION_CONTEXT"),
        ("RUNNER_ENVIRONMENT", "self-hosted", "NON_HOSTED_RUNNER_FORBIDDEN"),
        ("GITHUB_EVENT_NAME", "push", "UNEXPECTED_TRIGGER_TYPE"),
        ("GITHUB_RUN_ATTEMPT", "2", "RERUN_NOT_ALLOWED"),
        ("GITHUB_SHA", "main", "PLATFORM_HEAD_MISMATCH"),
        ("GITHUB_WORKFLOW_SHA", "bad", "WORKFLOW_REVISION_MISMATCH"),
        ("GITHUB_EVENT_PATH", "", "INVALID_EXECUTION_CONTEXT"),
    ):
        bad_env = dict(base_env)
        bad_env[key] = val
        with pytest.raises(ReleaseError) as exc:
            extract_github_execution_context(bad_env)
        assert exc.value.code == expected_code

    for update, expected_code in (
        ({"run_id": 999}, "EXECUTION_CONTEXT_RUN_MISMATCH"),
        ({"repository": "other/repo"}, "UNAUTHORIZED_ACTOR"),
        ({"actor": "stranger"}, "UNAUTHORIZED_ACTOR"),
        ({"actor_id": 9999}, "OWNER_ACCOUNT_ID_MISMATCH"),
        ({"repository_id": 1111}, "REPO_ID_MISMATCH"),
        ({"ref": "refs/heads/other"}, "PLATFORM_HEAD_MISMATCH"),
        ({"sha": _CONCURRENT_SHA}, "PLATFORM_HEAD_MISMATCH"),
        (
            {"workflow_ref": "example-owner/synth-private-vault/other.yml@refs/heads/main"},
            "WORKFLOW_PATH_MISMATCH",
        ),
        ({"workflow_sha": "8" * 40}, "WORKFLOW_REVISION_MISMATCH"),
    ):
        with pytest.raises(ReleaseError) as exc_auth:
            verify_live_vault_init_authorization(
                policy=policy,
                plan=plan,
                approval=appr,
                platform_evidence=plat,
                verified_now=_T0 + timedelta(minutes=1),
                execution_context=ctx_ok.model_copy(update=update),
            )
        assert exc_auth.value.code == expected_code

    with pytest.raises(ReleaseError) as exc_norm:
        normalize_workflow_path_from_ref("other/repo/.github/w.yml@main", "example-owner/vault")
    assert exc_norm.value.code == "WORKFLOW_PATH_MISMATCH"


def test_group_i_3_dispatch_event_binding_and_replay_isolation(tmp_path: Path) -> None:
    """Group I (3): event payload validation, contradiction detection, and run-bound replay."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)

    missing_path = tmp_path / "missing.json"
    with pytest.raises(ReleaseError) as exc_miss:
        read_workflow_dispatch_event_inputs(
            str(missing_path),
            expected_repo="example-owner/synth-private-vault",
            expected_repo_id=9898,
            expected_owner_id=4242,
            expected_sender_login="example-owner",
            expected_sender_id=4242,
        )
    assert exc_miss.value.code == "INVALID_WORKFLOW_EVENT_PAYLOAD"

    oversized = tmp_path / "big.json"
    oversized.write_bytes(b"{" + b" " * 70_000 + b"}")
    with pytest.raises(ReleaseError) as exc_big:
        read_workflow_dispatch_event_inputs(
            str(oversized),
            expected_repo="example-owner/synth-private-vault",
            expected_repo_id=9898,
            expected_owner_id=4242,
            expected_sender_login="example-owner",
            expected_sender_id=4242,
        )
    assert exc_big.value.code == "INVALID_WORKFLOW_EVENT_PAYLOAD"

    bad_sender = _write_dispatch_event(tmp_path, plan, sender_id=9999)
    with pytest.raises(ReleaseError) as exc_sender:
        read_workflow_dispatch_event_inputs(
            str(bad_sender),
            expected_repo="example-owner/synth-private-vault",
            expected_repo_id=9898,
            expected_owner_id=4242,
            expected_sender_login="example-owner",
            expected_sender_id=4242,
        )
    assert exc_sender.value.code == "DISPATCH_EVENT_IDENTITY_MISMATCH"

    ev_mismatch = _write_dispatch_event(
        tmp_path,
        plan,
        overrides={"expected_workflow_sha": "8" * 40},
    )
    with pytest.raises(ReleaseError) as exc_contra:
        run_live_init_execute_from_env(
            _workflow_env(plan, ev_mismatch),
            transport=t_ok,
            now_fn=lambda: _T0 + timedelta(minutes=1),
        )
    assert exc_contra.value.code == "DISPATCH_EVENT_INPUT_MISMATCH"

    plat = fetch_platform_workflow_run_evidence(
        transport=t_ok,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )
    with pytest.raises(ReleaseError) as exc_run_bind:
        verify_live_vault_init_authorization(
            policy=_live_policy(allow_live_execution=True),
            plan=plan,
            approval=_approval(plan).model_copy(update={"approved_run_id": 999}),
            platform_evidence=plat,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_run_bind.value.code == "APPROVAL_RUN_MISMATCH"
    assert t_ok.write_methods == []


# ---------------------------------------------------------------------------
# Group J — Mandatory execution context & read-only authorization qualification
# ---------------------------------------------------------------------------


def test_group_j_1_mandatory_execution_context_and_non_production_rejection() -> None:
    """Group J (1): missing execution_context, non-production auth, queued run fail closed."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    appr = _approval(plan)
    policy = _live_policy(allow_live_execution=True)
    plat = fetch_platform_workflow_run_evidence(
        transport=t_ok,
        credential=_cred(),
        owner="example-owner",
        repo="synth-private-vault",
        run_id=101,
    )

    with pytest.raises(ReleaseError) as exc_no_ctx:
        verify_live_vault_init_authorization(
            policy=policy,
            plan=plan,
            approval=appr,
            platform_evidence=plat,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=None,
        )
    assert exc_no_ctx.value.code == "MISSING_EXECUTION_CONTEXT"

    with pytest.raises(ReleaseError) as exc_exec_no_ctx:
        execute_live_vault_initialization(
            transport=t_ok,
            credential=_cred(),
            policy=policy,
            plan=plan,
            approval=appr,
            run_id=101,
            now_fn=lambda: _T0 + timedelta(minutes=1),
            execution_context=None,
        )
    assert exc_exec_no_ctx.value.code == "MISSING_EXECUTION_CONTEXT"

    with pytest.raises(ReleaseError) as exc_hosted_ci:
        verify_live_vault_init_authorization(
            policy=policy,
            plan=plan,
            approval=appr.model_copy(update={"evidence_classification": "hosted_ci"}),
            platform_evidence=plat,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_hosted_ci.value.code == "NON_PRODUCTION_AUTH_FORBIDDEN_IN_LIVE_INIT"

    with pytest.raises(ReleaseError) as exc_wf_sha:
        verify_live_vault_init_authorization(
            policy=policy,
            plan=plan,
            approval=appr.model_copy(update={"approved_workflow_sha": "8" * 40}),
            platform_evidence=plat,
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_wf_sha.value.code == "WORKFLOW_REVISION_MISMATCH"

    with pytest.raises(ReleaseError) as exc_queued:
        verify_live_vault_init_authorization(
            policy=policy,
            plan=plan,
            approval=appr,
            platform_evidence=plat.model_copy(update={"status": "queued"}),
            verified_now=_T0 + timedelta(minutes=1),
            execution_context=_exec_ctx(),
        )
    assert exc_queued.value.code == "INACTIVE_WORKFLOW_RUN"
    assert t_ok.write_methods == []


def test_group_j_2_readonly_qualification_succeeds_with_zero_writes(tmp_path: Path) -> None:
    """Group J (2): read-only qualification verifies all metadata with zero mutations."""
    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    res = qualify_live_init_authorization_readonly(
        transport=t_ok,
        credential=_cred(),
        policy=_live_policy(allow_live_execution=False),
        execution_context=_exec_ctx(),
        careeros_app_sha=_APP_SHA,
        fixed_now=_T0,
        fixed_run_id=_FIXED_INIT_RUN_ID,
        approved_base_head_sha=_BASE_SHA,
    )
    assert isinstance(res, LiveVaultQualificationResult)
    assert res.status == "qualified_uninitialized"
    assert res.read_only_qualified is True
    assert res.live_mutation_authorized is False
    assert res.mutated is False
    assert res.graphql_readonly_checked is False
    assert res.production_publishing_enabled is False
    assert res.production_scheduling_enabled is False
    assert res.canonical_bundle_revision == 0
    assert res.canonical_file_count == 6
    assert res.plan_digest == plan.plan_digest
    assert t_ok.write_methods == []

    event_file = _write_dispatch_event(tmp_path, plan)
    env_res = run_live_init_qualify_from_env(_workflow_env(plan, event_file), transport=t_ok)
    assert env_res.plan_digest == plan.plan_digest
    assert env_res.live_mutation_authorized is False
    assert t_ok.write_methods == []


def test_group_j_3_readonly_qualification_rejects_invalid_state_and_metadata(
    tmp_path: Path,
) -> None:
    """Group J (3): read-only qualification fails closed on initialized vault & bad env."""
    t_init = _MockLiveGitHubTransport()
    t_init.seed_initialized()
    with pytest.raises(StorageError, match="already initialized"):
        qualify_live_init_authorization_readonly(
            transport=t_init,
            credential=_cred(),
            policy=_live_policy(allow_live_execution=False),
            execution_context=_exec_ctx(),
            careeros_app_sha=_APP_SHA,
            fixed_now=_T0,
            fixed_run_id=_FIXED_INIT_RUN_ID,
            approved_base_head_sha=_BASE_SHA,
        )
    assert t_init.write_methods == []

    t_ok = _MockLiveGitHubTransport()
    plan = _prepare_plan(t_ok)
    event_file = _write_dispatch_event(tmp_path, plan)
    base_env = _workflow_env(plan, event_file)

    for key, val, expected_code in (
        ("PRODUCTION_PUBLISHING_ENABLED", "true", "PRODUCTION_PUBLISHING_MUST_REMAIN_DISABLED"),
        ("PRODUCTION_SCHEDULING_ENABLED", "true", "PRODUCTION_SCHEDULING_MUST_REMAIN_DISABLED"),
        ("APPROVED_BASE_HEAD_SHA", _CONCURRENT_SHA, "VAULT_INIT_PLAN_MISMATCH"),
        ("TRUSTED_EXPECTED_WORKFLOW_SHA", "8" * 40, "WORKFLOW_REVISION_MISMATCH"),
        ("GITHUB_ACTOR", "stranger", "UNAUTHORIZED_ACTOR"),
    ):
        env = dict(base_env)
        env[key] = val
        with pytest.raises(ReleaseError) as exc:
            run_live_init_qualify_from_env(env, transport=t_ok)
        assert exc.value.code == expected_code
    assert t_ok.write_methods == []

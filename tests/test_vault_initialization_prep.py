"""Independent tests (Groups A-F) for private vault initialization preparation (`017-C2`)."""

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
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.errors import (
    GitHubCollectorError,
    KnowledgeValidationError,
    ReleaseError,
    StaleRevisionError,
    StorageError,
)
from careeros.vault.bootstrap import (
    PrivateVaultQualificationReport,
    RemoteVaultTargetPolicy,
    VaultInitializationAuthorization,
    VaultInitializationPlan,
    bootstrap_remote_vault_guarded,
    build_canonical_initial_bundle,
    prepare_vault_initialization_readonly,
    qualify_private_vault_readonly,
    verify_vault_initialization_authorization,
)
from careeros.vault.models import (
    ALLOWED_VAULT_WRITE_PATHS,
    VAULT_PATH_MANIFEST,
    VAULT_SCHEMA_VERSION,
)

_T0 = datetime(2026, 12, 26, 15, 0, tzinfo=UTC)
_APP_SHA = "7699bd1f71d10bc91d417657c8f1edb683649ce6"
_BASE_SHA = "1" * 40
_BASE_TREE_SHA = "2" * 40
_NEW_TREE_SHA = "3" * 40
_NEW_COMMIT_SHA = "4" * 40
_CONCURRENT_SHA = "5" * 40
_UNREL_SHA = "a" * 40
_SECRET_CANARY = "ghs_canary_init_prep_secret_do_not_leak_987654321"
_PRIVATE_FILE_CANARY = "PRIVATE_OWNER_CONTENT_CANARY_DO_NOT_EXPOSE"


def _uninitialized_tree_entries() -> list[dict[str, str]]:
    return [
        {"path": "README.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
        {"path": "OWNER_INPUTS.md", "type": "blob", "mode": "100644", "sha": _UNREL_SHA},
    ]


class _PrepExactCasTransport:
    """Self-contained synthetic GitHub transport for init preparation and exact-CAS tests."""

    def __init__(
        self,
        *,
        owner: str = "example-synth",
        repo: str = "synth-vault",
        node_id: str = "R_vault_prep_001",
        private: bool = True,
        visibility: str = "private",
        head_sha: str = _BASE_SHA,
        truncated: bool = False,
        ref_status: int = 200,
        graphql_mode: str = "ok",
        readback_fail_after_ambiguous: bool = False,
        corrupt_state: bool = False,
    ) -> None:
        self._owner = owner
        self._repo = repo
        self._node_id = node_id
        self._private = private
        self._visibility = visibility
        self._head_sha = head_sha
        self._truncated = truncated
        self._ref_status = ref_status
        self._graphql_mode = graphql_mode
        self._readback_fail_after_ambiguous = readback_fail_after_ambiguous
        self._corrupt_state = corrupt_state
        self._commits: dict[str, str] = {head_sha: _BASE_TREE_SHA}
        self._trees: dict[str, list[dict[str, str]]] = {
            _BASE_TREE_SHA: _uninitialized_tree_entries()
        }
        self._blobs_by_commit: dict[str, dict[str, str]] = {head_sha: {}}
        self._ambiguous_triggered = False

    def seed_initialized(self) -> None:
        bundle = build_canonical_initial_bundle(now=_T0, run_id="run_seed_init_001")
        files = bundle.all_files()
        entries = list(_uninitialized_tree_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        for path in sorted(files):
            entries.append({"path": path, "type": "blob", "mode": "100644", "sha": _UNREL_SHA})
        self._trees[_BASE_TREE_SHA] = entries
        if self._corrupt_state:
            files = dict(files)
            files[VAULT_PATH_MANIFEST] = "{corrupt-json"
        self._blobs_by_commit[self._head_sha] = files

    def seed_partial(self) -> None:
        entries = list(_uninitialized_tree_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        entries.append(
            {
                "path": VAULT_PATH_MANIFEST,
                "type": "blob",
                "mode": "100644",
                "sha": _UNREL_SHA,
            }
        )
        self._trees[_BASE_TREE_SHA] = entries

    def seed_unexpected_state_file(self, unexpected_path: str = "state/manifest.json") -> None:
        entries = list(_uninitialized_tree_entries())
        entries.append({"path": "state", "type": "tree", "mode": "040000", "sha": _UNREL_SHA})
        entries.append(
            {
                "path": unexpected_path,
                "type": "blob",
                "mode": "100644",
                "sha": _UNREL_SHA,
            }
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
        if method == "GET" and url.endswith(f"/repos/{self._owner}/{self._repo}"):
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps(
                    {
                        "name": self._repo,
                        "owner": {"login": self._owner},
                        "node_id": self._node_id,
                        "private": self._private,
                        "visibility": self._visibility,
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and "/git/ref/heads/" in url:
            if self._ref_status != 200:
                return CollectorHttpResponse(status_code=self._ref_status, body=b"{}")
            if self._ambiguous_triggered and self._readback_fail_after_ambiguous:
                raise GitHubCollectorError("Readback failed after ambiguous write.")
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"object": {"sha": self._head_sha}}).encode("utf-8"),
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
                    {
                        "sha": tree_sha,
                        "truncated": self._truncated,
                        "tree": self._trees.get(tree_sha, []),
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and "/contents/" in url:
            rel_path = url.split("/contents/", 1)[1].split("?", 1)[0]
            ref_sha = url.split("ref=", 1)[1]
            text = self._blobs_by_commit.get(ref_sha, {}).get(rel_path)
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
            entries = list(_uninitialized_tree_entries())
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
            self._trees[_NEW_TREE_SHA] = entries
            self._blobs_by_commit[_NEW_COMMIT_SHA] = blobs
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
            if self._graphql_mode == "conflict":
                return CollectorHttpResponse(
                    status_code=200,
                    body=json.dumps(
                        {"errors": [{"message": "beforeOid mismatch conflict"}]}
                    ).encode("utf-8"),
                )
            if self._graphql_mode == "ambiguous_unlanded":
                self._ambiguous_triggered = True
                raise GitHubCollectorError("Simulated 502/timeout before ref update.")
            if self._graphql_mode == "ambiguous_landed":
                self._ambiguous_triggered = True
                self._head_sha = _NEW_COMMIT_SHA
                raise GitHubCollectorError("Simulated lost response after ref update.")
            self._head_sha = _NEW_COMMIT_SHA
            return CollectorHttpResponse(
                status_code=200,
                body=json.dumps({"data": {"updateRefs": {"clientMutationId": None}}}).encode(
                    "utf-8"
                ),
            )
        return CollectorHttpResponse(status_code=404, body=b"{}")


class _StaticTrustVerifier:
    def __init__(self, *, valid: bool = True) -> None:
        self._valid = valid

    def verify_initialization_authorization(
        self,
        authorization: VaultInitializationAuthorization,
        *,
        plan: VaultInitializationPlan,
        now: datetime,
    ) -> bool:
        del authorization, plan, now
        return self._valid


def _policy(
    *,
    owner: str = "example-synth",
    repo: str = "synth-vault",
    node_id: str | None = "R_vault_prep_001",
    branch: str = "main",
    require_private: bool = True,
    for_production: bool = True,
) -> RemoteVaultTargetPolicy:
    return RemoteVaultTargetPolicy(
        expected_owner=owner,
        expected_repo=repo,
        expected_branch=branch,
        expected_repo_node_id=node_id,
        require_private=require_private,
        require_exact_cas=True,
        allow_simulated_rest_mutation=False,
        for_production=for_production,
    )


def _auth_from_plan(plan: VaultInitializationPlan) -> VaultInitializationAuthorization:
    return VaultInitializationAuthorization(
        authorization_id="auth_init_001",
        operation_purpose="runtime_vault_initialization",
        owner_scope=plan.expected_owner,
        expected_owner=plan.expected_owner,
        expected_repo=plan.expected_repo,
        expected_repo_node_id=plan.expected_repo_node_id,
        expected_branch=plan.expected_branch,
        expected_head_sha=plan.expected_head_sha,
        careeros_app_sha=plan.careeros_app_sha,
        canonical_bundle_digest=plan.canonical_bundle_digest,
        plan_digest=plan.plan_digest,
        issued_at=_T0 - timedelta(minutes=5),
        expires_at=_T0 + timedelta(minutes=25),
        confirmation_token="CONFIRM_PRIVATE_VAULT_INITIALIZATION",
    )


# ---------------------------------------------------------------------------
# Group A — Workflow template integrity
# ---------------------------------------------------------------------------


def test_group_a_initialize_and_bootstrap_templates_match_ci_pins_and_stay_disabled() -> None:
    """Group A: both templates match CI setup-python/checkout pins and stay isolated & disabled."""
    repo_root = Path(__file__).resolve().parents[1]
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pins = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)
    checkout_pins = re.findall(r"actions/checkout@[0-9a-f]{40}", ci_yml)
    assert setup_pins and checkout_pins

    active_workflows = {p.name for p in (repo_root / ".github" / "workflows").glob("*.yml")}
    assert "career-vault-bootstrap.yml" not in active_workflows
    assert "career-vault-initialize.yml" not in active_workflows
    assert "vault-initialize.yml" not in active_workflows

    for rel in (
        "docs/templates/career-vault-bootstrap.yml",
        "docs/templates/career-vault-initialize.yml",
    ):
        tpl = (repo_root / rel).read_text(encoding="utf-8")
        assert setup_pins[0] in tpl
        assert checkout_pins[0] in tpl
        assert "workflow_dispatch:" in tpl
        assert "\n  schedule:" not in tpl
        assert "\n  push:" not in tpl
        assert "\n  pull_request:" not in tpl
        assert "contents: read" in tpl
        assert "contents: write" not in tpl
        assert 'CAREEROS_APP_SHA: "REPLACE_WITH_CI_VERIFIED_40_HEX_CAREEROS_COMMIT_SHA"' in tpl
        assert "persist-credentials: false" in tpl
        assert "--require-hashes" in tpl
        assert "upload-artifact" not in tpl
        assert "actions/cache" not in tpl
        assert "ACTIONS_STEP_DEBUG" not in tpl
        assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl
        assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in tpl
        heredocs = re.findall(
            r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S
        )
        assert len(heredocs) == 1
        ast.parse(textwrap.dedent(heredocs[0]))

    init_tpl = (repo_root / "docs" / "templates" / "career-vault-initialize.yml").read_text(
        encoding="utf-8"
    )
    assert 'VAULT_INIT_ACTIVATION_ENABLED: "false"' in init_tpl
    assert "CONFIRM_PREACTIVATION_READONLY_QUALIFICATION" in init_tpl
    assert "qualify_pre_activation_readonly" in init_tpl


# ---------------------------------------------------------------------------
# Group B — Repository identity
# ---------------------------------------------------------------------------


def test_group_b1_prepare_valid_private_repository_succeeds() -> None:
    """Group B1: valid private uninitialized repository produces a read-only plan."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    plan = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_prep_ok_001",
    )
    assert isinstance(plan, VaultInitializationPlan)
    assert plan.operation_purpose == "runtime_vault_initialization"
    assert plan.expected_head_sha == _BASE_SHA
    assert plan.careeros_app_sha == _APP_SHA
    assert plan.read_only_prepared is True
    assert plan.authorized_for_execution is False
    assert plan.mutated is False


@pytest.mark.parametrize(
    ("transport", "policy", "match"),
    [
        (_PrepExactCasTransport(owner="other-owner"), _policy(owner="example-synth"), "not found"),
        (_PrepExactCasTransport(repo="other-repo"), _policy(repo="synth-vault"), "not found"),
        (_PrepExactCasTransport(node_id="R_wrong_999"), _policy(), "node_id mismatch"),
        (
            _PrepExactCasTransport(private=False, visibility="public"),
            _policy(),
            "not private",
        ),
        (
            _PrepExactCasTransport(ref_status=404),
            _policy(branch="nonexistent"),
            "branch was not found",
        ),
        (_PrepExactCasTransport(truncated=True), _policy(), "truncated"),
    ],
)
def test_group_b2_prepare_rejects_invalid_repository_identity_and_tree(
    transport: _PrepExactCasTransport,
    policy: RemoteVaultTargetPolicy,
    match: str,
) -> None:
    """Group B2: wrong owner/repo/node_id/visibility/branch/truncated tree fail closed."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    with pytest.raises(StorageError, match=match):
        prepare_vault_initialization_readonly(
            transport=transport,
            credential=cred,
            policy=policy,
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_prep_bad_001",
        )


def test_group_b3_bootstrap_rejects_stale_expected_head() -> None:
    """Group B3: stale expected_base_commit_sha raises StaleRevisionError."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    client = RateLimitedGitHubClient(transport=_PrepExactCasTransport(), credential=cred)
    with pytest.raises(StaleRevisionError, match="Initialization base conflict"):
        bootstrap_remote_vault_guarded(
            client=client,
            policy=_policy(for_production=False),
            now=_T0,
            run_id="run_stale_001",
            expected_base_commit_sha=_CONCURRENT_SHA,
        )


# ---------------------------------------------------------------------------
# Group C — Canonical initialization
# ---------------------------------------------------------------------------


def test_group_c_canonical_bundle_inventory_determinism_and_unrelated_count() -> None:
    """Group C: canonical 6-file rev-0 bundle is deterministic with 0 career/reconciliation data."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    b1 = build_canonical_initial_bundle(now=_T0, run_id="run_canon_001")
    b2 = build_canonical_initial_bundle(now=_T0, run_id="run_canon_001")
    assert b1.canonical_data_files() == b2.canonical_data_files()
    assert frozenset(b1.all_files()) == ALLOWED_VAULT_WRITE_PATHS
    assert b1.manifest.schema_version == VAULT_SCHEMA_VERSION
    assert b1.manifest.revision == 0
    assert b1.checkpoint.last_successful_full_reconciliation is None
    assert not b1.knowledge.profiles
    assert not b1.knowledge.repositories
    assert not b1.knowledge.projects

    plan1 = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_canon_001",
    )
    plan2 = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_canon_001",
    )
    assert plan1.canonical_manifest_digest == plan2.canonical_manifest_digest
    assert plan1.canonical_bundle_digest == plan2.canonical_bundle_digest
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", plan1.canonical_bundle_digest) is not None
    assert frozenset(plan1.canonical_file_paths) == ALLOWED_VAULT_WRITE_PATHS
    assert plan1.unrelated_files_count == 2

    plan_later = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0 + timedelta(seconds=1),
        run_id="run_canon_002",
    )
    assert plan_later.canonical_bundle_digest != plan1.canonical_bundle_digest


def test_group_b4_prepare_rejects_invalid_policy_and_app_sha() -> None:
    """Group B4: prepare rejects require_private=False, missing/empty node_id, and bad OID."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    with pytest.raises(StorageError, match="require_private"):
        prepare_vault_initialization_readonly(
            transport=_PrepExactCasTransport(),
            credential=cred,
            policy=_policy(require_private=False),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_prep_priv_001",
        )
    for bad_node in (None, "   "):
        with pytest.raises(StorageError, match="expected_repo_node_id"):
            prepare_vault_initialization_readonly(
                transport=_PrepExactCasTransport(),
                credential=cred,
                policy=_policy(node_id=bad_node),
                careeros_app_sha=_APP_SHA,
                now=_T0,
                run_id="run_prep_node_001",
            )
    with pytest.raises(StorageError, match="careeros_app_sha"):
        prepare_vault_initialization_readonly(
            transport=_PrepExactCasTransport(),
            credential=cred,
            policy=_policy(),
            careeros_app_sha="main",
            now=_T0,
            run_id="run_prep_oid_001",
        )


# ---------------------------------------------------------------------------
# Group D — Authorization boundary
# ---------------------------------------------------------------------------


def test_group_d1_authorization_clock_presence_purpose_and_timestamps() -> None:
    """Group D1: clock, missing auth, wrong purpose, naive/expired timestamps fail closed."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    plan = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_auth_d1",
    )
    valid_auth = _auth_from_plan(plan)
    verifier = _StaticTrustVerifier(valid=True)

    with pytest.raises(ReleaseError) as exc_clock:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=valid_auth,
            verifier=verifier,
            policy=_policy(for_production=False),
            verified_now=datetime(2026, 12, 26, 15, 0),
        )
    assert exc_clock.value.code == "INVALID_VERIFICATION_CLOCK"

    with pytest.raises(ReleaseError) as exc_missing:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=None,
            verifier=verifier,
            policy=_policy(for_production=False),
            verified_now=_T0,
        )
    assert exc_missing.value.code == "MISSING_VAULT_INIT_AUTHORIZATION"

    with pytest.raises(ReleaseError) as exc_purpose:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=valid_auth.model_copy(update={"operation_purpose": "other_op"}),
            verifier=verifier,
            policy=_policy(for_production=False),
            verified_now=_T0,
        )
    assert exc_purpose.value.code == "INVALID_VAULT_INIT_PURPOSE"

    for bad_ts in (
        {"issued_at": datetime(2026, 12, 26, 14, 55)},
        {"expires_at": datetime(2026, 12, 26, 15, 25)},
    ):
        with pytest.raises(ReleaseError) as exc_ts:
            verify_vault_initialization_authorization(
                plan=plan,
                authorization=valid_auth.model_copy(update=bad_ts),
                verifier=verifier,
                policy=_policy(for_production=False),
                verified_now=_T0,
            )
        assert exc_ts.value.code == "INVALID_VAULT_INIT_TIMESTAMPS"

    for exp_update, now_check in (
        ({"expires_at": valid_auth.issued_at}, _T0),
        ({}, _T0 + timedelta(minutes=30)),
    ):
        with pytest.raises(ReleaseError) as exc_exp:
            verify_vault_initialization_authorization(
                plan=plan,
                authorization=valid_auth.model_copy(update=exp_update),
                verifier=verifier,
                policy=_policy(for_production=False),
                verified_now=now_check,
            )
        assert exc_exp.value.code == "EXPIRED_VAULT_INIT_AUTHORIZATION"


@pytest.mark.parametrize(
    "bad_field",
    [
        {"owner_scope": "wrong-owner"},
        {"expected_owner": "wrong-owner"},
        {"expected_repo": "wrong-repo"},
        {"expected_repo_node_id": "R_wrong_999"},
        {"expected_branch": "develop"},
        {"expected_head_sha": _CONCURRENT_SHA},
        {"careeros_app_sha": "9" * 40},
    ],
)
def test_group_d2_authorization_rejects_target_or_revision_mismatch(
    bad_field: dict[str, str],
) -> None:
    """Group D2: any owner/repo/node/branch/HEAD/app-SHA mismatch fails closed."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    plan = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_auth_d2",
    )
    valid_auth = _auth_from_plan(plan)
    with pytest.raises(ReleaseError) as exc_mismatch:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=valid_auth.model_copy(update=bad_field),
            verifier=_StaticTrustVerifier(valid=True),
            policy=_policy(for_production=False),
            verified_now=_T0,
        )
    assert exc_mismatch.value.code == "VAULT_INIT_TARGET_MISMATCH"


def test_group_d3_authorization_digest_verifier_lockout_and_synthetic_pass() -> None:
    """Group D3: digest mismatch, missing/failed verifier, and production lockout fail closed."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    plan = prepare_vault_initialization_readonly(
        transport=_PrepExactCasTransport(),
        credential=cred,
        policy=_policy(),
        careeros_app_sha=_APP_SHA,
        now=_T0,
        run_id="run_auth_d3",
    )
    valid_auth = _auth_from_plan(plan)
    verifier = _StaticTrustVerifier(valid=True)

    wrong_digest = f"sha256:{'f' * 64}"
    if wrong_digest == plan.canonical_bundle_digest:
        wrong_digest = f"sha256:{'0' * 64}"
    with pytest.raises(ReleaseError) as exc_digest:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=valid_auth.model_copy(update={"canonical_bundle_digest": wrong_digest}),
            verifier=verifier,
            policy=_policy(for_production=False),
            verified_now=_T0,
        )
    assert exc_digest.value.code == "VAULT_INIT_DIGEST_MISMATCH"

    for bad_verifier in (None, _StaticTrustVerifier(valid=False)):
        with pytest.raises(ReleaseError) as exc_unverified:
            verify_vault_initialization_authorization(
                plan=plan,
                authorization=valid_auth,
                verifier=bad_verifier,
                policy=_policy(for_production=False),
                verified_now=_T0,
            )
        assert exc_unverified.value.code == "UNVERIFIED_VAULT_INIT_RECEIPT"

    with pytest.raises(ReleaseError) as exc_lockout:
        verify_vault_initialization_authorization(
            plan=plan,
            authorization=valid_auth,
            verifier=verifier,
            policy=_policy(for_production=True),
            verified_now=_T0,
        )
    assert exc_lockout.value.code == "PRODUCTION_VAULT_BOOTSTRAP_DISABLED"

    verify_vault_initialization_authorization(
        plan=plan,
        authorization=valid_auth,
        verifier=verifier,
        policy=_policy(for_production=False),
        verified_now=_T0,
    )


# ---------------------------------------------------------------------------
# Group E — Concurrency and recovery
# ---------------------------------------------------------------------------


def test_group_e1a_prepare_rejects_already_initialized_vault() -> None:
    """Group E1a: preparation refuses already initialized vault."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    init_t = _PrepExactCasTransport()
    init_t.seed_initialized()
    with pytest.raises(StorageError, match="already initialized"):
        prepare_vault_initialization_readonly(
            transport=init_t,
            credential=cred,
            policy=_policy(),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_e1_init",
        )


def test_group_e1b_prepare_rejects_partial_vault_state() -> None:
    """Group E1b: preparation refuses genuinely partial vault containing VAULT_PATH_MANIFEST."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    part_t = _PrepExactCasTransport()
    part_t.seed_partial()
    with pytest.raises(StorageError, match="Partially initialized"):
        prepare_vault_initialization_readonly(
            transport=part_t,
            credential=cred,
            policy=_policy(),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_e1_part",
        )


def test_group_e1c_qualify_rejects_corrupt_canonical_manifest() -> None:
    """Group E1c: qualification rejects corrupted canonical VAULT_PATH_MANIFEST."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    corrupt_t = _PrepExactCasTransport(corrupt_state=True)
    corrupt_t.seed_initialized()
    with pytest.raises(KnowledgeValidationError, match="Corrupt JSON"):
        qualify_private_vault_readonly(
            transport=corrupt_t,
            credential=cred,
            policy=_policy(),
            now=_T0,
            run_id="run_e1_corrupt",
        )


def test_group_e1d_prepare_rejects_unexpected_state_file() -> None:
    """Group E1d: unexpected state/manifest.json path is rejected as unexpected managed file."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    unexp_t = _PrepExactCasTransport()
    unexp_t.seed_unexpected_state_file("state/manifest.json")
    with pytest.raises(StorageError, match="Unexpected managed file"):
        prepare_vault_initialization_readonly(
            transport=unexp_t,
            credential=cred,
            policy=_policy(),
            careeros_app_sha=_APP_SHA,
            now=_T0,
            run_id="run_e1_unexpected",
        )


def test_group_e2_exact_cas_conflict_and_ambiguous_outcomes() -> None:
    """Group E2: exact-CAS conflict, ambiguous unlanded/landed, and readback failure."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)

    conflict_client = RateLimitedGitHubClient(
        transport=_PrepExactCasTransport(graphql_mode="conflict"),
        credential=cred,
    )
    with pytest.raises(StaleRevisionError, match="revision conflict"):
        bootstrap_remote_vault_guarded(
            client=conflict_client,
            policy=_policy(for_production=False),
            now=_T0,
            run_id="run_e2_conflict",
            expected_base_commit_sha=_BASE_SHA,
        )

    unlanded_client = RateLimitedGitHubClient(
        transport=_PrepExactCasTransport(graphql_mode="ambiguous_unlanded"),
        credential=cred,
    )
    with pytest.raises(StaleRevisionError, match="HEAD unchanged"):
        bootstrap_remote_vault_guarded(
            client=unlanded_client,
            policy=_policy(for_production=False),
            now=_T0,
            run_id="run_e2_unlanded",
            expected_base_commit_sha=_BASE_SHA,
        )

    landed_client = RateLimitedGitHubClient(
        transport=_PrepExactCasTransport(graphql_mode="ambiguous_landed"),
        credential=cred,
    )
    reconciled = bootstrap_remote_vault_guarded(
        client=landed_client,
        policy=_policy(for_production=False),
        now=_T0,
        run_id="run_e2_landed",
        expected_base_commit_sha=_BASE_SHA,
    )
    assert reconciled.status == "initialized"
    assert reconciled.revision_id == _NEW_COMMIT_SHA

    unconfirmed_client = RateLimitedGitHubClient(
        transport=_PrepExactCasTransport(
            graphql_mode="ambiguous_unlanded",
            readback_fail_after_ambiguous=True,
        ),
        credential=cred,
    )
    with pytest.raises(StorageError, match="readback unavailable"):
        bootstrap_remote_vault_guarded(
            client=unconfirmed_client,
            policy=_policy(for_production=False),
            now=_T0,
            run_id="run_e2_readback_fail",
            expected_base_commit_sha=_BASE_SHA,
        )


# ---------------------------------------------------------------------------
# Group F — Privacy and cost
# ---------------------------------------------------------------------------


def test_group_f_privacy_redaction_and_zero_cost_lockout() -> None:
    """Group F: no secrets/private contents leak in reports or exceptions; lockouts hold."""
    cred = GitHubTokenCredential(token=_SECRET_CANARY, scheme=TokenScheme.GITHUB_APP)
    transport = _PrepExactCasTransport()
    report = qualify_private_vault_readonly(
        transport=transport,
        credential=cred,
        policy=_policy(),
        now=_T0,
        run_id="run_f_privacy",
    )
    assert isinstance(report, PrivateVaultQualificationReport)
    assert report.production_publishing_enabled is False
    assert report.production_scheduling_enabled is False
    assert report.mutated is False

    for text in (report.model_dump_json(), repr(report), repr(cred), str(cred)):
        assert _SECRET_CANARY not in text
        assert _PRIVATE_FILE_CANARY not in text
    assert "example-synth" not in report.model_dump_json()
    assert "synth-vault" not in report.model_dump_json()
    assert "R_vault_prep_001" not in report.model_dump_json()
